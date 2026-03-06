"""Core audit orchestrator.

Coordinates all analysis components:
1. Language/chain detection
2. Static vulnerability analysis (100+ checks)
3. AI-powered deep analysis (Claude)
4. Attack simulation
5. Risk scoring
6. Report generation
"""

from __future__ import annotations

import asyncio
import logging
import time
import uuid
from collections import Counter

from auditor.ai.engine import AIAnalysisEngine
from auditor.analyzers.base import AnalysisContext
from auditor.analyzers.registry import AnalyzerRegistry
from auditor.chains.detector import ChainDetector, ContractTypeDetector, LanguageDetector
from auditor.models import (
    AuditReport,
    Chain,
    ComplianceResult,
    ContractInput,
    ContractType,
    Language,
    RiskScore,
    Severity,
    Vulnerability,
)
from auditor.report.generator import ReportGenerator
from auditor.simulation.engine import AttackSimulationEngine

logger = logging.getLogger(__name__)


class SmartContractAuditor:
    """Main entry point for smart contract auditing.

    Usage:
        auditor = SmartContractAuditor()
        contract = ContractInput(name="MyToken", source_code="...solidity...")
        report = await auditor.audit(contract)
        auditor.report_generator.print_summary(report)
    """

    def __init__(
        self,
        registry: AnalyzerRegistry | None = None,
        ai_engine: AIAnalysisEngine | None = None,
        output_dir: str = "./reports",
        enable_ai: bool = True,
        enable_attack_simulation: bool = True,
    ) -> None:
        self.registry = registry or AnalyzerRegistry.default()
        self.ai_engine = ai_engine or (AIAnalysisEngine() if enable_ai else None)
        self.simulation_engine = AttackSimulationEngine() if enable_attack_simulation else None
        self.report_generator = ReportGenerator(output_dir=output_dir)
        self._lang_detector = LanguageDetector()
        self._chain_detector = ChainDetector()
        self._type_detector = ContractTypeDetector()

    async def audit(self, contract: ContractInput) -> AuditReport:
        """Perform a full security audit of the given contract.

        Args:
            contract: ContractInput with source code and metadata.

        Returns:
            AuditReport with all findings.
        """
        start_time = time.monotonic()
        logger.info("Starting audit of contract: %s", contract.name)

        # --- Auto-detect missing fields ---
        contract = self._enrich_contract(contract)

        # --- Build analysis context ---
        ctx = AnalysisContext(contract=contract)

        # --- Run static analysis ---
        logger.info("Running static analyzers...")
        vulnerabilities, gas_optimizations = self.registry.run_all(ctx)

        # --- Run AI analysis (async) ---
        ai_insights = []
        if self.ai_engine:
            logger.info("Running AI analysis with Claude...")
            try:
                ai_insights = await self.ai_engine.analyze(contract)
            except Exception as exc:
                logger.error("AI analysis error: %s", exc)

        # --- Run attack simulations ---
        attack_results = []
        if self.simulation_engine:
            logger.info("Running attack simulations...")
            attack_results = self.simulation_engine.simulate_all(contract)

        # --- Compute risk score ---
        risk_score = self._compute_risk_score(vulnerabilities, gas_optimizations)

        # --- Build vulnerability count by severity ---
        vuln_count = dict(Counter(v.severity.value for v in vulnerabilities))

        # --- Build compliance results (from AI if available) ---
        compliance_results = []
        if self.ai_engine and self.ai_engine.available:
            try:
                compliance_data = await self.ai_engine.analyze_compliance(contract)
                compliance_results = self._parse_compliance(compliance_data)
            except Exception as exc:
                logger.error("Compliance analysis error: %s", exc)

        # --- Assemble report ---
        duration = time.monotonic() - start_time

        report = AuditReport(
            report_id=f"SAR-{uuid.uuid4().hex[:12].upper()}",
            contract_name=contract.name,
            contract_address=contract.address,
            chain=contract.chain,
            language=contract.language,
            contract_type=contract.contract_type,
            risk_score=risk_score,
            vulnerability_count=vuln_count,
            vulnerabilities=sorted(
                vulnerabilities,
                key=lambda v: list(Severity).index(v.severity),
            ),
            gas_optimizations=gas_optimizations,
            attack_simulations=attack_results,
            ai_insights=ai_insights,
            compliance_results=compliance_results,
            lines_of_code=len(contract.source_code.splitlines()),
            analysis_duration_seconds=round(duration, 3),
            functions_analyzed=self._count_functions(contract.source_code),
            contracts_analyzed=self._count_contracts(contract.source_code),
        )

        logger.info(
            "Audit complete: %d vulnerabilities found in %.2fs",
            sum(vuln_count.values()),
            duration,
        )
        return report

    def audit_sync(self, contract: ContractInput) -> AuditReport:
        """Synchronous wrapper around audit()."""
        return asyncio.run(self.audit(contract))

    # ------------------------------------------------------------------
    # Private helpers
    # ------------------------------------------------------------------

    def _enrich_contract(self, contract: ContractInput) -> ContractInput:
        """Auto-detect language, chain, and contract type if not specified."""
        data = contract.model_copy()

        # Detect language from source if not specified
        if data.language == Language.SOLIDITY:
            detected = self._lang_detector.detect(data.source_code, data.name)
            if detected != Language.SOLIDITY or not data.name.endswith(".sol"):
                data = data.model_copy(update={"language": detected})

        # Detect chain if unknown/default
        if data.chain == Chain.ETHEREUM:
            detected_chain = self._chain_detector.detect(data.source_code, data.language)
            data = data.model_copy(update={"chain": detected_chain})

        # Detect contract type if unknown
        if data.contract_type == ContractType.UNKNOWN:
            detected_type = self._type_detector.detect(data.source_code, data.language)
            data = data.model_copy(update={"contract_type": detected_type})

        return data

    def _compute_risk_score(
        self,
        vulnerabilities: list[Vulnerability],
        gas_optimizations: list,
    ) -> RiskScore:
        """Compute a normalized risk score (0-100, higher = safer)."""
        severity_penalties = {
            Severity.CRITICAL: 25,
            Severity.HIGH: 12,
            Severity.MEDIUM: 5,
            Severity.LOW: 2,
            Severity.INFORMATIONAL: 0.5,
        }

        # Security score
        security = 100.0
        for v in vulnerabilities:
            security -= severity_penalties.get(v.severity, 0)
        security = max(0.0, security)

        # Gas efficiency score (penalize for each gas issue)
        gas_efficiency = max(0.0, 100.0 - len(gas_optimizations) * 10)

        # Code quality (based on low/info findings)
        low_info_count = sum(
            1 for v in vulnerabilities
            if v.severity in (Severity.LOW, Severity.INFORMATIONAL)
        )
        code_quality = max(0.0, 100.0 - low_info_count * 5)

        # Upgrade safety (based on upgrade-related findings)
        upgrade_issues = sum(
            1 for v in vulnerabilities
            if "upgrade" in v.category.value or "storage" in v.category.value
        )
        upgrade_safety = max(0.0, 100.0 - upgrade_issues * 20)

        # Overall: weighted average
        overall = (
            security * 0.60
            + gas_efficiency * 0.15
            + code_quality * 0.15
            + upgrade_safety * 0.10
        )
        overall = round(min(100.0, overall), 1)

        score = RiskScore(
            overall=overall,
            security=round(security, 1),
            code_quality=round(code_quality, 1),
            gas_efficiency=round(gas_efficiency, 1),
            upgrade_safety=round(upgrade_safety, 1),
        )
        score.label = score.compute_label()
        return score

    def _parse_compliance(self, compliance_data: list[dict]) -> list[ComplianceResult]:
        """Parse compliance data from AI engine into ComplianceResult objects."""
        results = []
        if not compliance_data:
            return results

        data = compliance_data[0] if compliance_data else {}

        for item in data.get("owasp_sc_top10", []):
            results.append(ComplianceResult(
                standard=f"OWASP {item.get('id', '')} – {item.get('name', '')}",
                compliant=item.get("compliant", True),
                violations=item.get("violations", []),
                notes=item.get("notes", ""),
            ))

        for item in data.get("swc_critical", []):
            results.append(ComplianceResult(
                standard=f"{item.get('swc_id', '')} – {item.get('name', '')}",
                compliant=item.get("status", "pass") == "pass",
                violations=[],
                notes=item.get("notes", ""),
            ))

        return results

    def _count_functions(self, source: str) -> int:
        import re
        return len(re.findall(r"\bfunction\s+\w+|def\s+\w+|fn\s+\w+|func\s+\w+", source))

    def _count_contracts(self, source: str) -> int:
        import re
        return max(1, len(re.findall(r"\bcontract\s+\w+|\bmodule\s+\w+", source)))

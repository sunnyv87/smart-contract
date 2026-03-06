"""AI-powered analysis engine using Claude (claude-opus-4-6).

Provides deep semantic analysis beyond what regex-based detectors can find:
- Logic vulnerability detection
- Unusual transaction flow analysis
- Secure code pattern suggestions
- Exploit scenario generation
- Economic attack vector analysis
"""

from __future__ import annotations

import json
import logging
from typing import TYPE_CHECKING

import anthropic

from auditor.config import get_settings
from auditor.models import AIInsight, AuditReport, ContractInput

if TYPE_CHECKING:
    pass

logger = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# System prompt for the security analyst persona
# ---------------------------------------------------------------------------

SYSTEM_PROMPT = """\
You are an expert smart contract security auditor with deep knowledge of:
- EVM (Ethereum Virtual Machine) internals and Solidity/Vyper
- Solana programs (Rust), Move (Aptos/Sui), and Go (Hyperledger Fabric)
- DeFi protocols: AMMs, lending, yield farming, stablecoins, bridges
- Known attack patterns: reentrancy, flash loans, oracle manipulation, MEV
- Common vulnerability databases: SWC Registry, OWASP Smart Contract Top 10

Your task is to deeply analyze smart contract source code and identify:
1. Security vulnerabilities (logic errors, access control, arithmetic)
2. Economic attack vectors (flash loan, sandwich, governance takeover)
3. Unusual or suspicious transaction flow patterns
4. Best-practice violations
5. Specific, actionable remediation guidance with code examples

Be thorough, precise, and provide ONLY JSON responses in the exact schema requested.
Do not add markdown formatting or explanation outside the JSON.
"""

# ---------------------------------------------------------------------------
# Prompt templates
# ---------------------------------------------------------------------------

VULN_ANALYSIS_PROMPT = """\
Analyze this smart contract for security vulnerabilities.

Contract Name: {name}
Chain: {chain}
Language: {language}
Contract Type: {contract_type}

Source Code:
```{language}
{source_code}
```

Respond with a JSON object matching this schema exactly:
{{
  "logic_vulnerabilities": [
    {{
      "title": "string",
      "description": "string",
      "severity": "critical|high|medium|low|informational",
      "category": "string",
      "line_reference": "string",
      "impact": "string",
      "recommendation": "string",
      "code_fix": "string"
    }}
  ],
  "transaction_flow_issues": [
    {{
      "title": "string",
      "description": "string",
      "severity": "critical|high|medium|low|informational",
      "scenario": "string",
      "recommendation": "string"
    }}
  ],
  "secure_code_patterns": [
    {{
      "current_pattern": "string",
      "secure_pattern": "string",
      "explanation": "string"
    }}
  ],
  "exploit_scenarios": [
    {{
      "attack_name": "string",
      "feasibility": "high|medium|low",
      "steps": ["string"],
      "estimated_profit": "string",
      "prerequisites": "string"
    }}
  ],
  "economic_attack_vectors": [
    {{
      "vector_type": "string",
      "description": "string",
      "severity": "critical|high|medium|low",
      "mitigation": "string"
    }}
  ],
  "overall_risk_summary": "string",
  "critical_findings_count": 0,
  "high_findings_count": 0
}}

Focus on REAL vulnerabilities in THIS specific code. Do not hallucinate issues that don't exist.
"""

COMPLIANCE_ANALYSIS_PROMPT = """\
Analyze this smart contract for compliance with security standards.

Contract: {name} ({language} on {chain})

Source Code:
```{language}
{source_code}
```

Check compliance with:
1. OWASP Smart Contract Top 10 (SC-01 through SC-10)
2. SWC Registry critical items
3. ERC standard compliance (if applicable)
4. General Web3 security guidelines

Respond with JSON:
{{
  "owasp_sc_top10": [
    {{
      "id": "SC-01",
      "name": "string",
      "compliant": true,
      "violations": ["string"],
      "notes": "string"
    }}
  ],
  "swc_critical": [
    {{
      "swc_id": "SWC-XXX",
      "name": "string",
      "status": "pass|fail|not_applicable",
      "notes": "string"
    }}
  ],
  "erc_compliance": {{
    "applicable_standards": ["string"],
    "compliant": true,
    "violations": ["string"]
  }},
  "web3_security_guidelines": [
    {{
      "guideline": "string",
      "status": "pass|fail|warning",
      "notes": "string"
    }}
  ]
}}
"""


# ---------------------------------------------------------------------------
# AI Engine Class
# ---------------------------------------------------------------------------


class AIAnalysisEngine:
    """Uses Claude to perform deep semantic analysis of smart contracts."""

    def __init__(self) -> None:
        settings = get_settings()
        if not settings.anthropic_api_key:
            logger.warning(
                "ANTHROPIC_API_KEY not set. AI analysis will return empty results."
            )
            self._client: anthropic.Anthropic | None = None
        else:
            self._client = anthropic.Anthropic(api_key=settings.anthropic_api_key)

        self._model = get_settings().ai_model
        self._max_tokens = get_settings().ai_max_tokens

    @property
    def available(self) -> bool:
        return self._client is not None

    async def analyze(self, contract: ContractInput) -> list[AIInsight]:
        """Run full AI analysis and return a list of insights."""
        if not self.available:
            return self._mock_insights(contract)

        insights: list[AIInsight] = []

        # Truncate very large contracts to avoid context limit issues
        source = contract.source_code
        if len(source) > 60_000:
            source = source[:60_000] + "\n// ... (truncated for analysis)"
            logger.info("Contract source truncated to 60K chars for AI analysis.")

        try:
            vuln_insights = await self._analyze_vulnerabilities(contract, source)
            insights.extend(vuln_insights)
        except anthropic.APIError as exc:
            logger.error("AI vulnerability analysis failed: %s", exc)

        return insights

    async def analyze_compliance(
        self, contract: ContractInput
    ) -> list[dict]:
        """Analyze contract compliance with security standards."""
        if not self.available:
            return []

        source = contract.source_code[:60_000]

        prompt = COMPLIANCE_ANALYSIS_PROMPT.format(
            name=contract.name,
            language=contract.language.value,
            chain=contract.chain.value,
            source_code=source,
        )

        try:
            response = self._client.messages.create(  # type: ignore[union-attr]
                model=self._model,
                max_tokens=self._max_tokens,
                thinking={"type": "adaptive"},
                system=SYSTEM_PROMPT,
                messages=[{"role": "user", "content": prompt}],
            )
            raw = self._extract_text(response)
            data = self._safe_parse_json(raw)
            return [data] if data else []
        except anthropic.APIError as exc:
            logger.error("AI compliance analysis failed: %s", exc)
            return []

    # ------------------------------------------------------------------
    # Internal helpers
    # ------------------------------------------------------------------

    async def _analyze_vulnerabilities(
        self, contract: ContractInput, source: str
    ) -> list[AIInsight]:
        prompt = VULN_ANALYSIS_PROMPT.format(
            name=contract.name,
            chain=contract.chain.value,
            language=contract.language.value,
            contract_type=contract.contract_type.value,
            source_code=source,
        )

        # Use streaming for large contracts
        with self._client.messages.stream(  # type: ignore[union-attr]
            model=self._model,
            max_tokens=self._max_tokens,
            thinking={"type": "adaptive"},
            system=SYSTEM_PROMPT,
            messages=[{"role": "user", "content": prompt}],
        ) as stream:
            final = stream.get_final_message()

        raw_text = self._extract_text(final)
        data = self._safe_parse_json(raw_text)

        if not data:
            return []

        return self._parse_insights(data)

    def _extract_text(self, response: anthropic.types.Message) -> str:
        """Extract text from response, skipping thinking blocks."""
        parts = []
        for block in response.content:
            if hasattr(block, "text"):
                parts.append(block.text)
        return "\n".join(parts)

    def _safe_parse_json(self, text: str) -> dict | None:
        """Attempt to extract and parse JSON from the response."""
        # Strip markdown code fences if present
        text = text.strip()
        if text.startswith("```"):
            lines = text.split("\n")
            # Remove first and last fence lines
            text = "\n".join(lines[1:-1] if lines[-1].strip() == "```" else lines[1:])

        try:
            return json.loads(text)
        except json.JSONDecodeError:
            # Try to find JSON object within the text
            import re
            match = re.search(r"\{[\s\S]*\}", text)
            if match:
                try:
                    return json.loads(match.group())
                except json.JSONDecodeError:
                    pass
            logger.warning("Failed to parse AI response as JSON")
            return None

    def _parse_insights(self, data: dict) -> list[AIInsight]:
        insights: list[AIInsight] = []

        # Logic vulnerabilities
        for item in data.get("logic_vulnerabilities", []):
            insights.append(AIInsight(
                category="Logic Vulnerability",
                finding=(
                    f"[{item.get('severity', 'unknown').upper()}] {item.get('title', '')}: "
                    f"{item.get('description', '')}"
                ),
                confidence=self._severity_to_confidence(item.get("severity", "medium")),
                recommendation=item.get("recommendation", ""),
                code_suggestion=item.get("code_fix", ""),
            ))

        # Transaction flow issues
        for item in data.get("transaction_flow_issues", []):
            insights.append(AIInsight(
                category="Transaction Flow",
                finding=(
                    f"[{item.get('severity', 'unknown').upper()}] {item.get('title', '')}: "
                    f"{item.get('description', '')}"
                ),
                confidence=self._severity_to_confidence(item.get("severity", "medium")),
                recommendation=item.get("recommendation", ""),
            ))

        # Economic attack vectors
        for item in data.get("economic_attack_vectors", []):
            insights.append(AIInsight(
                category="Economic Attack",
                finding=(
                    f"[{item.get('severity', 'unknown').upper()}] {item.get('vector_type', '')}: "
                    f"{item.get('description', '')}"
                ),
                confidence=self._severity_to_confidence(item.get("severity", "medium")),
                recommendation=item.get("mitigation", ""),
            ))

        # Exploit scenarios
        for item in data.get("exploit_scenarios", []):
            feasibility = item.get("feasibility", "medium")
            insights.append(AIInsight(
                category="Exploit Scenario",
                finding=(
                    f"[Feasibility: {feasibility.upper()}] {item.get('attack_name', '')}: "
                    + " → ".join(item.get("steps", []))
                ),
                confidence={"high": 0.9, "medium": 0.7, "low": 0.5}.get(feasibility, 0.7),
                recommendation=f"Prerequisites: {item.get('prerequisites', '')}",
            ))

        # Secure code pattern suggestions
        for item in data.get("secure_code_patterns", []):
            insights.append(AIInsight(
                category="Secure Code Pattern",
                finding=f"Pattern improvement: {item.get('explanation', '')}",
                confidence=0.9,
                recommendation=(
                    f"Current: {item.get('current_pattern', '')}\n"
                    f"Secure: {item.get('secure_pattern', '')}"
                ),
            ))

        return insights

    def _severity_to_confidence(self, severity: str) -> float:
        return {
            "critical": 0.95,
            "high": 0.85,
            "medium": 0.75,
            "low": 0.65,
            "informational": 0.55,
        }.get(severity.lower(), 0.75)

    def _mock_insights(self, contract: ContractInput) -> list[AIInsight]:
        """Return placeholder insights when API key is not configured."""
        return [
            AIInsight(
                category="AI Analysis Unavailable",
                finding=(
                    "AI analysis requires a valid ANTHROPIC_API_KEY. "
                    "Static analysis results are still available above."
                ),
                confidence=1.0,
                recommendation=(
                    "Set ANTHROPIC_API_KEY environment variable to enable deep AI analysis "
                    "using Claude claude-opus-4-6."
                ),
            )
        ]

"""Vyper language vulnerability analyzer."""

from __future__ import annotations

import re
import uuid

from auditor.analyzers.base import AnalysisContext, BaseAnalyzer
from auditor.models import CodeLocation, Language, Severity, Vulnerability, VulnerabilityCategory


class VyperAnalyzer(BaseAnalyzer):
    """Analyzes Vyper smart contracts for common vulnerabilities."""

    name = "VyperAnalyzer"
    description = "Vyper-specific vulnerability detection"
    supported_languages = [Language.VYPER.value]

    def analyze(self, ctx: AnalysisContext) -> list[Vulnerability]:
        findings: list[Vulnerability] = []
        source = ctx.contract.source_code

        # 1. Reentrancy in Vyper (older versions lack @nonreentrant)
        has_external_call = bool(re.search(r"send\(|raw_call\(|transfer\(", source))
        has_nonreentrant = bool(re.search(r"@nonreentrant|nonreentrant", source))
        has_state_after_call = bool(
            re.search(r"(?:send|raw_call|transfer)\([^)]+\)\n[^#\n]*\w+:\s*\w+", source, re.DOTALL)
        )

        if has_external_call and not has_nonreentrant:
            m = re.search(r"send\(|raw_call\(", source)
            if m:
                findings.append(self._make_vuln(
                    title="Potential Reentrancy – @nonreentrant Missing",
                    description=(
                        "Vyper function makes external calls without @nonreentrant decorator. "
                        "Without reentrancy guard, functions may be vulnerable."
                    ),
                    severity=Severity.HIGH,
                    category=VulnerabilityCategory.REENTRANCY,
                    location=self._loc(ctx, m),
                    recommendation="Add @nonreentrant('lock') decorator to functions with external calls.",
                    swc_id="SWC-107",
                ))

        # 2. Vyper storage overflow in older versions (< 0.3.0)
        version_match = re.search(r"#\s*@version\s+([\d.]+)", source)
        if version_match:
            ver = version_match.group(1)
            parts = ver.split(".")
            if len(parts) >= 2 and int(parts[0]) == 0 and int(parts[1]) < 3:
                if re.search(r"\bfor\s+\w+\s+in\s+range\(", source):
                    m = re.search(r"\bfor\s+\w+\s+in\s+range\(", source)
                    if m:
                        findings.append(self._make_vuln(
                            title="Vyper < 0.3.0 Loop Range Vulnerability",
                            description=(
                                "Vyper versions < 0.3.0 have a known bug with for loops using range(). "
                                "Loop bounds may not be properly enforced."
                            ),
                            severity=Severity.MEDIUM,
                            category=VulnerabilityCategory.LOGIC_ERROR,
                            location=self._loc(ctx, m),
                            recommendation="Upgrade to Vyper >= 0.3.0 and audit all loop bounds.",
                        ))

        # 3. Unsafe default function
        has_default = bool(re.search(r"@external\s+@payable\s+def\s+__default__", source))
        if has_default:
            m = re.search(r"def\s+__default__", source)
            if m:
                findings.append(self._make_vuln(
                    title="Payable Fallback Function",
                    description=(
                        "Contract has a payable __default__ function. "
                        "Unintended ETH can be sent to the contract."
                    ),
                    severity=Severity.LOW,
                    category=VulnerabilityCategory.LOGIC_ERROR,
                    location=self._loc(ctx, m),
                    recommendation=(
                        "Remove @payable from __default__ if ETH receipt is not intended. "
                        "Add logic to handle unexpected ETH deposits."
                    ),
                ))

        # 4. Integer truncation
        truncation = re.search(r"convert\(\w+,\s*(?:uint8|uint16|uint32|int8)\)", source)
        if truncation:
            findings.append(self._make_vuln(
                title="Integer Truncation via convert()",
                description=(
                    "Converting to a smaller integer type may truncate the value, "
                    "causing unexpected behavior."
                ),
                severity=Severity.MEDIUM,
                category=VulnerabilityCategory.INTEGER_OVERFLOW,
                location=self._loc(ctx, truncation),
                recommendation=(
                    "Validate that the value fits in the target type before converting."
                ),
                confidence=0.75,
            ))

        return findings

    def _make_vuln(
        self,
        title: str,
        description: str,
        severity: Severity,
        category: VulnerabilityCategory,
        location: CodeLocation,
        recommendation: str = "",
        swc_id: str = "",
        confidence: float = 0.85,
    ) -> Vulnerability:
        return Vulnerability(
            id=f"VYPER-{uuid.uuid4().hex[:8].upper()}",
            title=title,
            description=description,
            severity=severity,
            category=category,
            location=location,
            recommendation=recommendation,
            swc_id=swc_id,
            confidence=confidence,
        )

    def _loc(self, ctx: AnalysisContext, match: re.Match) -> CodeLocation:
        line = ctx.contract.source_code[: match.start()].count("\n") + 1
        return CodeLocation(
            file=ctx.contract.name,
            line_start=line,
            snippet=ctx.get_snippet(line, line),
        )

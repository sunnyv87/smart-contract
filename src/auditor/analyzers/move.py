"""Move language (Aptos/Sui) vulnerability analyzer."""

from __future__ import annotations

import re
import uuid

from auditor.analyzers.base import AnalysisContext, BaseAnalyzer
from auditor.models import CodeLocation, Language, Severity, Vulnerability, VulnerabilityCategory


class MoveAnalyzer(BaseAnalyzer):
    """Analyzes Move (Aptos/Sui) smart contracts for vulnerabilities."""

    name = "MoveAnalyzer"
    description = "Move language vulnerability detection for Aptos/Sui"
    supported_languages = [Language.MOVE.value]

    def analyze(self, ctx: AnalysisContext) -> list[Vulnerability]:
        findings: list[Vulnerability] = []
        source = ctx.contract.source_code

        findings.extend(self._check_capability_abuse(ctx, source))
        findings.extend(self._check_arithmetic(ctx, source))
        findings.extend(self._check_resource_access(ctx, source))
        findings.extend(self._check_public_entry(ctx, source))

        return findings

    def _check_capability_abuse(self, ctx: AnalysisContext, source: str) -> list[Vulnerability]:
        """Detect unrestricted capability creation."""
        findings = []

        cap_create = re.search(r"Capability\s*\{|MintCapability|BurnCapability|FreezeCapability", source)
        if cap_create:
            # Check if capability is accessible publicly
            surrounding = source[cap_create.start() : cap_create.start() + 200]
            is_public_create = bool(re.search(r"public\s+fun.*[Cc]ap", surrounding))
            if is_public_create:
                findings.append(self._vuln(
                    title="Public Capability Creation",
                    description=(
                        "Capability (Mint/Burn/Freeze) creation is publicly accessible. "
                        "Any account can create privileged capabilities."
                    ),
                    severity=Severity.CRITICAL,
                    location=self._loc(ctx, cap_create),
                    impact="Unauthorized minting or burning of tokens.",
                    recommendation=(
                        "Restrict capability creation to module initialization only. "
                        "Store capabilities in signer's account using move_to."
                    ),
                ))

        return findings

    def _check_arithmetic(self, ctx: AnalysisContext, source: str) -> list[Vulnerability]:
        """Move arithmetic overflow detection."""
        findings = []

        # Move aborts on overflow by default, but check for explicit wrapping
        wrapping = re.search(r"wrapping_add|overflowing_add|unchecked", source)
        if wrapping:
            findings.append(self._vuln(
                title="Unsafe Arithmetic Operation",
                description="Move module uses unsafe arithmetic that may overflow.",
                severity=Severity.MEDIUM,
                location=self._loc(ctx, wrapping),
                impact="Token balance overflow possible.",
                recommendation="Use checked arithmetic functions from the standard library.",
            ))

        return findings

    def _check_resource_access(self, ctx: AnalysisContext, source: str) -> list[Vulnerability]:
        """Unauthorized resource access."""
        findings = []

        # borrow_global without signer check
        borrow_global = re.finditer(r"borrow_global_mut<[^>]+>\s*\(", source)
        for match in borrow_global:
            surrounding = source[max(0, match.start() - 300) : match.end()]
            has_signer = bool(re.search(r"&signer|signer::address_of|Signer", surrounding))
            if not has_signer:
                findings.append(self._vuln(
                    title="borrow_global_mut Without Signer Validation",
                    description=(
                        "borrow_global_mut is called without verifying the signer owns the resource. "
                        "Resource may be modified by unauthorized callers."
                    ),
                    severity=Severity.HIGH,
                    location=self._loc(ctx, match),
                    impact="Unauthorized mutation of global resources.",
                    recommendation=(
                        "Validate signer::address_of(signer) matches the resource owner "
                        "before borrowing mutable references."
                    ),
                    confidence=0.7,
                ))

        return findings

    def _check_public_entry(self, ctx: AnalysisContext, source: str) -> list[Vulnerability]:
        """Overly exposed entry functions."""
        findings = []

        public_entry_no_auth = re.finditer(
            r"public\s+entry\s+fun\s+(\w+)\s*\([^)]*\)(?![^{]*acquires)[^{]*\{",
            source,
        )
        sensitive_names = re.compile(
            r"mint|burn|transfer|withdraw|admin|upgrade|freeze", re.IGNORECASE
        )

        for match in public_entry_no_auth:
            func_name = match.group(1)
            if sensitive_names.search(func_name):
                body_start = source.find("{", match.end() - 1)
                body_snippet = source[body_start : body_start + 200] if body_start != -1 else ""
                has_auth = bool(re.search(r"assert!.*signer|only_owner|is_admin", body_snippet))
                if not has_auth:
                    findings.append(self._vuln(
                        title=f"Unguarded Public Entry: {func_name}",
                        description=(
                            f"Public entry function '{func_name}' appears to lack authorization checks. "
                            "Any account may call it."
                        ),
                        severity=Severity.HIGH,
                        location=self._loc(ctx, match),
                        impact="Unauthorized execution of privileged operations.",
                        recommendation=(
                            "Add assert!(signer::address_of(account) == @admin, error::permission_denied(E_NOT_ADMIN))."
                        ),
                        confidence=0.7,
                    ))

        return findings

    def _vuln(
        self,
        title: str,
        description: str,
        severity: Severity,
        location: CodeLocation,
        impact: str = "",
        recommendation: str = "",
        confidence: float = 0.85,
    ) -> Vulnerability:
        return Vulnerability(
            id=f"MOVE-{uuid.uuid4().hex[:8].upper()}",
            title=title,
            description=description,
            severity=severity,
            category=VulnerabilityCategory.ACCESS_CONTROL,
            location=location,
            impact=impact,
            recommendation=recommendation,
            confidence=confidence,
        )

    def _loc(self, ctx: AnalysisContext, match: re.Match) -> CodeLocation:
        line = ctx.contract.source_code[: match.start()].count("\n") + 1
        return CodeLocation(
            file=ctx.contract.name,
            line_start=line,
            snippet=ctx.get_snippet(line, line),
        )

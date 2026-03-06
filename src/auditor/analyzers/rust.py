"""Rust / Solana program vulnerability analyzer."""

from __future__ import annotations

import re
import uuid

from auditor.analyzers.base import AnalysisContext, BaseAnalyzer
from auditor.models import CodeLocation, Language, Severity, Vulnerability, VulnerabilityCategory


class RustAnalyzer(BaseAnalyzer):
    """Analyzes Solana Rust programs for common vulnerabilities."""

    name = "RustAnalyzer"
    description = "Solana Rust program vulnerability detection"
    supported_languages = [Language.RUST.value]

    def analyze(self, ctx: AnalysisContext) -> list[Vulnerability]:
        findings: list[Vulnerability] = []
        source = ctx.contract.source_code

        findings.extend(self._check_owner_check(ctx, source))
        findings.extend(self._check_signer_check(ctx, source))
        findings.extend(self._check_arithmetic(ctx, source))
        findings.extend(self._check_account_validation(ctx, source))
        findings.extend(self._check_pda_bump(ctx, source))

        return findings

    def _check_owner_check(self, ctx: AnalysisContext, source: str) -> list[Vulnerability]:
        """Missing owner/program check on accounts."""
        findings = []

        # Anchor: missing account constraint
        has_account_info = bool(re.search(r"AccountInfo", source))
        has_owner_check = bool(
            re.search(r"\.owner\s*==|check_id\(|assert_eq!.*owner|owner_program", source)
        )

        if has_account_info and not has_owner_check:
            m = re.search(r"AccountInfo", source)
            if m:
                findings.append(self._vuln(
                    title="Missing Owner Check on Account",
                    description=(
                        "Solana program uses AccountInfo without verifying the account owner. "
                        "An attacker can pass an account owned by a different program."
                    ),
                    severity=Severity.CRITICAL,
                    location=self._loc(ctx, m),
                    impact="Attacker can substitute malicious accounts to bypass program logic.",
                    recommendation=(
                        "Always verify account.owner == program_id or use Anchor's "
                        "Account<'info, T> type which enforces ownership automatically."
                    ),
                ))

        return findings

    def _check_signer_check(self, ctx: AnalysisContext, source: str) -> list[Vulnerability]:
        """Missing signer verification."""
        findings = []

        has_privileged_op = bool(
            re.search(r"transfer|withdraw|update.*authority|set_authority", source, re.IGNORECASE)
        )
        has_signer_check = bool(
            re.search(r"is_signer|require_signer|Signer<|\.is_signer\s*==\s*true", source)
        )

        if has_privileged_op and not has_signer_check:
            m = re.search(r"transfer|withdraw", source, re.IGNORECASE)
            if m:
                findings.append(self._vuln(
                    title="Missing Signer Verification",
                    description=(
                        "Privileged operation does not verify the authority account is a signer. "
                        "Anyone can impersonate the authority."
                    ),
                    severity=Severity.CRITICAL,
                    location=self._loc(ctx, m),
                    impact="Unauthorized users can execute privileged operations.",
                    recommendation=(
                        "Check account.is_signer before executing privileged operations. "
                        "In Anchor, use Signer<'info> account type."
                    ),
                ))

        return findings

    def _check_arithmetic(self, ctx: AnalysisContext, source: str) -> list[Vulnerability]:
        """Integer overflow in Rust."""
        findings = []

        # Rust panics on debug overflow but wraps in release
        unchecked_arith = re.search(
            r"\.wrapping_(?:add|sub|mul)|Wrapping\(|as\s+u\d+\b", source
        )
        if unchecked_arith:
            findings.append(self._vuln(
                title="Potential Integer Overflow (Wrapping Arithmetic)",
                description=(
                    "Program uses wrapping arithmetic or unsafe integer casting. "
                    "In release builds, Rust wraps on overflow by default."
                ),
                severity=Severity.MEDIUM,
                location=self._loc(ctx, unchecked_arith),
                impact="Token balance calculations may overflow, causing incorrect amounts.",
                recommendation=(
                    "Use checked_add(), checked_sub(), checked_mul() variants and handle None. "
                    "Or use saturating_* variants with explicit bounds checking."
                ),
            ))

        return findings

    def _check_account_validation(self, ctx: AnalysisContext, source: str) -> list[Vulnerability]:
        """Missing account data validation."""
        findings = []

        # Loading account data without discriminator check
        has_try_from = bool(re.search(r"try_from_slice|deserialize|from_account_info", source))
        has_discriminator = bool(
            re.search(r"discriminator|DISCRIMINATOR|account_type|AccountType", source)
        )

        if has_try_from and not has_discriminator:
            m = re.search(r"try_from_slice|from_account_info", source)
            if m:
                findings.append(self._vuln(
                    title="Missing Account Discriminator Check",
                    description=(
                        "Account data deserialization does not verify account type discriminator. "
                        "An attacker can substitute a different account type."
                    ),
                    severity=Severity.HIGH,
                    location=self._loc(ctx, m),
                    impact="Type confusion: attacker passes wrong account type to bypass checks.",
                    recommendation=(
                        "Use Anchor's Account<'info, T> which automatically validates discriminators. "
                        "Or manually check the account discriminator bytes before deserialization."
                    ),
                    confidence=0.7,
                ))

        return findings

    def _check_pda_bump(self, ctx: AnalysisContext, source: str) -> list[Vulnerability]:
        """PDA bump seed stored insecurely."""
        findings = []

        has_pda = bool(re.search(r"find_program_address|create_program_address", source))
        has_bump_stored = bool(re.search(r"bump\s*:\s*u8|bump_seed", source))

        if has_pda and not has_bump_stored:
            m = re.search(r"find_program_address", source)
            if m:
                findings.append(self._vuln(
                    title="PDA Bump Seed Not Cached",
                    description=(
                        "Program derives PDA using find_program_address() on every call "
                        "instead of caching the canonical bump seed."
                    ),
                    severity=Severity.LOW,
                    location=self._loc(ctx, m),
                    impact="Unnecessary compute unit usage; potential inconsistency with canonical bump.",
                    recommendation=(
                        "Store the canonical bump seed in account data on initialization "
                        "and use create_program_address with the cached bump."
                    ),
                    confidence=0.65,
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
            id=f"RUST-{uuid.uuid4().hex[:8].upper()}",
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

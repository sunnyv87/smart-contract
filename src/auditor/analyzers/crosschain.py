"""Cross-chain bridge vulnerability analyzer."""

from __future__ import annotations

import re

from auditor.analyzers.base import AnalysisContext, BaseAnalyzer
from auditor.models import CodeLocation, Severity, Vulnerability, VulnerabilityCategory


class CrossChainBridgeAnalyzer(BaseAnalyzer):
    """Detects cross-chain bridge specific vulnerabilities.

    Covers: message replay, relayer trust, validator signature bypass,
    liquidity theft vectors.
    """

    name = "CrossChainBridgeAnalyzer"
    description = "Detects cross-chain bridge security vulnerabilities"

    def analyze(self, ctx: AnalysisContext) -> list[Vulnerability]:
        findings: list[Vulnerability] = []
        source = ctx.contract.source_code

        is_bridge = bool(
            re.search(
                r"bridge|relay|crossChain|LayerZero|Wormhole|IMessageReceiver|"
                r"sendMessage|receiveMessage|MessageLib|endpoint",
                source,
                re.IGNORECASE,
            )
        )
        if not is_bridge:
            return findings

        # 1. Message replay attack
        has_message_id_tracking = bool(
            re.search(r"processedMessages|usedNonces|messageNonce|executedMessages", source)
        )
        has_receive_message = bool(
            re.search(r"function.*receive.*[Mm]essage|lzReceive|execute\(", source)
        )

        if has_receive_message and not has_message_id_tracking:
            m = re.search(r"function.*receive.*[Mm]essage|lzReceive|execute\(", source)
            if m:
                loc = _loc_simple(ctx, m)
                findings.append(
                    _vuln(
                        title="Bridge Message Replay Attack",
                        description=(
                            "Bridge message handler does not track processed message IDs. "
                            "The same cross-chain message can be replayed multiple times."
                        ),
                        severity=Severity.CRITICAL,
                        category=VulnerabilityCategory.BRIDGE_VULNERABILITY,
                        location=loc,
                        impact=(
                            "Attacker can replay a bridge message (e.g., 'mint 1000 tokens') "
                            "multiple times, draining the bridge or inflating token supply."
                        ),
                        recommendation=(
                            "Track all processed message IDs in a mapping. "
                            "Reject any message with an already-used ID."
                        ),
                    )
                )

        # 2. Unrestricted message source
        has_source_check = bool(
            re.search(
                r"trustedRemote|allowedSenders|validSource|_isTrustedRemote|"
                r"require.*srcChain|require.*srcAddress",
                source,
            )
        )

        if has_receive_message and not has_source_check:
            m = re.search(r"function.*receive.*[Mm]essage|lzReceive", source)
            if m:
                loc = _loc_simple(ctx, m)
                findings.append(
                    _vuln(
                        title="Bridge Message Source Not Validated",
                        description=(
                            "Bridge receiver does not validate the source chain or sender address. "
                            "Any contract on any chain can send malicious messages."
                        ),
                        severity=Severity.CRITICAL,
                        category=VulnerabilityCategory.BRIDGE_VULNERABILITY,
                        location=loc,
                        impact="Attacker can mint unlimited tokens or drain bridge liquidity by sending forged messages.",
                        recommendation=(
                            "Maintain a mapping of trusted remote addresses per chain. "
                            "Validate (srcChainId, srcAddress) before processing any bridge message."
                        ),
                    )
                )

        # 3. Validator signature threshold
        has_multisig_validation = bool(
            re.search(r"threshold|minSignatures|requiredSignatures|quorum", source)
        )
        has_sig_verify = bool(re.search(r"ecrecover|ECDSA|signature", source, re.IGNORECASE))

        if has_sig_verify and not has_multisig_validation:
            m = re.search(r"ecrecover|ECDSA\.recover", source)
            if m:
                loc = _loc_simple(ctx, m)
                findings.append(
                    _vuln(
                        title="Single Validator Signature – No Multi-sig Threshold",
                        description=(
                            "Bridge validates messages with a single validator signature. "
                            "Compromising one validator key allows complete bridge control."
                        ),
                        severity=Severity.HIGH,
                        category=VulnerabilityCategory.BRIDGE_VULNERABILITY,
                        location=loc,
                        impact="Single key compromise allows arbitrary bridge message approval.",
                        recommendation=(
                            "Require a threshold of M-of-N validator signatures. "
                            "Use a decentralized validator set with slashing conditions."
                        ),
                    )
                )

        # 4. Liquidity theft via underflow
        has_withdraw = bool(re.search(r"function.*withdraw|unlock|release", source, re.IGNORECASE))
        has_balance_check = bool(
            re.search(r"require.*balance.*>=|require.*amount.*<=", source)
        )

        if has_withdraw and not has_balance_check:
            m = re.search(r"function.*withdraw|unlock", source, re.IGNORECASE)
            if m:
                loc = _loc_simple(ctx, m)
                findings.append(
                    _vuln(
                        title="Bridge Liquidity Theft – Missing Balance Check",
                        description=(
                            "Bridge withdrawal function does not verify sufficient liquidity. "
                            "Attacker may drain more than their deposited amount."
                        ),
                        severity=Severity.HIGH,
                        category=VulnerabilityCategory.BRIDGE_VULNERABILITY,
                        location=loc,
                        impact="Protocol insolvency: bridge runs out of liquidity.",
                        recommendation=(
                            "Add require(lockedBalance[token] >= amount) before any withdrawal. "
                            "Track locked amounts per token per user."
                        ),
                        confidence=0.7,
                    )
                )

        return findings


def _loc_simple(ctx: AnalysisContext, match: re.Match) -> CodeLocation:
    text = ctx.contract.source_code
    line = text[: match.start()].count("\n") + 1
    return CodeLocation(
        file=ctx.contract.name,
        line_start=line,
        snippet=ctx.get_snippet(line, line),
    )


def _vuln(
    title: str,
    description: str,
    severity: Severity,
    category: VulnerabilityCategory,
    location: CodeLocation,
    impact: str = "",
    recommendation: str = "",
    confidence: float = 0.85,
) -> Vulnerability:
    import uuid

    return Vulnerability(
        id=f"BRIDGE-{uuid.uuid4().hex[:8].upper()}",
        title=title,
        description=description,
        severity=severity,
        category=category,
        location=location,
        impact=impact,
        recommendation=recommendation,
        confidence=confidence,
    )

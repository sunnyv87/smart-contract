"""Economic attack vector analyzer.

Covers: sandwich attacks, liquidity drain, yield farming exploits,
stablecoin peg manipulation, and insurance claim fraud.
"""

from __future__ import annotations

import re
import uuid

from auditor.analyzers.base import AnalysisContext, BaseAnalyzer
from auditor.models import CodeLocation, Severity, Vulnerability, VulnerabilityCategory


def _v(
    title: str,
    description: str,
    severity: Severity,
    location: CodeLocation,
    impact: str = "",
    recommendation: str = "",
    confidence: float = 0.8,
    exploit_scenario: str = "",
) -> Vulnerability:
    return Vulnerability(
        id=f"ECON-{uuid.uuid4().hex[:8].upper()}",
        title=title,
        description=description,
        severity=severity,
        category=VulnerabilityCategory.ECONOMIC_ATTACK,
        location=location,
        impact=impact,
        recommendation=recommendation,
        confidence=confidence,
        exploit_scenario=exploit_scenario,
    )


def _loc(ctx: AnalysisContext, match: re.Match) -> CodeLocation:
    line = ctx.contract.source_code[: match.start()].count("\n") + 1
    return CodeLocation(
        file=ctx.contract.name,
        line_start=line,
        snippet=ctx.get_snippet(line, line),
    )


class EconomicAttackAnalyzer(BaseAnalyzer):
    """Analyzes contracts for economic attack vectors."""

    name = "EconomicAttackAnalyzer"
    description = "Detects economic attack vectors including sandwich, MEV, and liquidity attacks"

    def analyze(self, ctx: AnalysisContext) -> list[Vulnerability]:
        findings: list[Vulnerability] = []
        source = ctx.contract.source_code

        findings.extend(self._check_sandwich_attack(ctx, source))
        findings.extend(self._check_liquidity_drain(ctx, source))
        findings.extend(self._check_reward_distribution(ctx, source))
        findings.extend(self._check_stablecoin_peg(ctx, source))
        findings.extend(self._check_insurance_fraud(ctx, source))
        findings.extend(self._check_pool_drain(ctx, source))

        return findings

    def _check_sandwich_attack(self, ctx: AnalysisContext, source: str) -> list[Vulnerability]:
        findings = []
        is_dex = bool(
            re.search(r"swap|AMM|liquidity|addLiquidity|removeLiquidity", source, re.IGNORECASE)
        )
        if not is_dex:
            return findings

        has_slippage = bool(
            re.search(r"minAmountOut|amountOutMin|slippage|maxSlippage|deadline", source)
        )

        if not has_slippage:
            m = re.search(r"function\s+swap", source, re.IGNORECASE)
            if m:
                findings.append(
                    _v(
                        title="No Slippage Protection – Sandwich Attack Risk",
                        description=(
                            "DEX swap function does not enforce minimum output amount (slippage). "
                            "Transactions are vulnerable to sandwich attacks."
                        ),
                        severity=Severity.HIGH,
                        location=_loc(ctx, m),
                        impact=(
                            "MEV bots can sandwich user swaps: front-run to move price, "
                            "let user trade at bad price, then back-run to profit."
                        ),
                        recommendation=(
                            "Add amountOutMin parameter and deadline to swap functions. "
                            "Revert if actual output < amountOutMin."
                        ),
                        exploit_scenario=(
                            "1. User submits swap tx with no slippage limit. "
                            "2. MEV bot sees tx in mempool. "
                            "3. Bot front-runs with large buy, moving price up. "
                            "4. User buys at inflated price. "
                            "5. Bot back-runs with sell at higher price. "
                            "6. Bot profits from price difference."
                        ),
                    )
                )

        return findings

    def _check_liquidity_drain(self, ctx: AnalysisContext, source: str) -> list[Vulnerability]:
        findings = []
        is_pool = bool(
            re.search(r"LiquidityPool|reserve|totalLiquidity|lpToken", source, re.IGNORECASE)
        )
        if not is_pool:
            return findings

        has_withdrawal_limit = bool(
            re.search(r"maxWithdraw|withdrawLimit|withdrawalCap|cooldown|timelock", source)
        )

        if not has_withdrawal_limit:
            m = re.search(r"function\s+(?:remove|withdraw)Liquidity", source, re.IGNORECASE)
            if m:
                findings.append(
                    _v(
                        title="No Withdrawal Limits – Liquidity Drain Risk",
                        description=(
                            "Liquidity pool has no withdrawal limits or cooldown periods. "
                            "Large withdrawals can drain pool reserves and destabilize pricing."
                        ),
                        severity=Severity.MEDIUM,
                        location=_loc(ctx, m),
                        impact="Large LP can drain pool in one transaction causing price collapse.",
                        recommendation=(
                            "Implement withdrawal limits, cooldown periods, or exit fees "
                            "to protect against sudden liquidity exits."
                        ),
                        confidence=0.65,
                    )
                )

        return findings

    def _check_reward_distribution(self, ctx: AnalysisContext, source: str) -> list[Vulnerability]:
        findings = []
        is_yield = bool(
            re.search(r"reward|staking|yield|harvest|claim", source, re.IGNORECASE)
        )
        if not is_yield:
            return findings

        # Flash deposit for rewards
        has_deposit_reward = bool(
            re.search(r"stake.*reward|deposit.*reward|addLiquidity.*earn", source, re.IGNORECASE)
        )
        has_snapshot_guard = bool(
            re.search(r"snapshot|lastDeposit|depositBlock|lockPeriod|vestingPeriod", source)
        )

        if has_deposit_reward and not has_snapshot_guard:
            m = re.search(r"function\s+(?:stake|deposit)", source, re.IGNORECASE)
            if m:
                findings.append(
                    _v(
                        title="Reward Sniping – Flash Deposit Exploit",
                        description=(
                            "Yield farming contract distributes rewards based on current balance "
                            "without requiring a minimum holding period. "
                            "Attacker can deposit large amount right before reward distribution."
                        ),
                        severity=Severity.HIGH,
                        location=_loc(ctx, m),
                        impact=(
                            "Attacker can steal disproportionate share of rewards by depositing "
                            "and withdrawing within the same block."
                        ),
                        recommendation=(
                            "Implement reward vesting periods or use block.number snapshots. "
                            "Distribute rewards based on time-weighted average balance."
                        ),
                        exploit_scenario=(
                            "1. Attacker monitors for reward distribution timing. "
                            "2. Deposits large amount in tx before reward tx. "
                            "3. Claims majority of rewards. "
                            "4. Immediately withdraws principal."
                        ),
                    )
                )

        # Emergency withdrawal bypasses rewards
        has_emergency = bool(
            re.search(r"emergencyWithdraw|emergencyExit", source, re.IGNORECASE)
        )
        if has_emergency:
            m = re.search(r"emergencyWithdraw|emergencyExit", source, re.IGNORECASE)
            if m:
                # Check if it resets rewards
                surrounding = source[m.start() : m.start() + 300]
                if not re.search(r"reward.*=.*0|pending.*=.*0|_harvest", surrounding):
                    findings.append(
                        _v(
                            title="Emergency Withdrawal Pool Draining",
                            description=(
                                "Emergency withdrawal function does not clear pending rewards. "
                                "Users can exploit this to receive both principal and pending rewards."
                            ),
                            severity=Severity.MEDIUM,
                            location=_loc(ctx, m),
                            impact="Protocol loses token supply faster than expected.",
                            recommendation=(
                                "Ensure emergencyWithdraw forfeits or properly handles pending rewards."
                            ),
                            confidence=0.7,
                        )
                    )

        return findings

    def _check_stablecoin_peg(self, ctx: AnalysisContext, source: str) -> list[Vulnerability]:
        findings = []
        is_stablecoin = bool(
            re.search(r"peg|collateral|mint.*stable|DAI|USDC|stablecoin", source, re.IGNORECASE)
        )
        if not is_stablecoin:
            return findings

        # Collateral ratio check
        has_collateral_ratio = bool(
            re.search(r"collateralRatio|minCollateral|CR\s*>=|healthFactor", source)
        )
        has_mint = bool(re.search(r"function\s+mint", source, re.IGNORECASE))

        if has_mint and not has_collateral_ratio:
            m = re.search(r"function\s+mint", source, re.IGNORECASE)
            if m:
                findings.append(
                    _v(
                        title="Stablecoin Peg Manipulation – Insufficient Collateral Check",
                        description=(
                            "Stablecoin minting does not verify sufficient collateral ratio. "
                            "Protocol can become undercollateralized."
                        ),
                        severity=Severity.CRITICAL,
                        location=_loc(ctx, m),
                        impact=(
                            "Protocol can be drained by minting unbacked stablecoins. "
                            "Peg breaks when collateral < outstanding supply."
                        ),
                        recommendation=(
                            "Enforce minimum collateralization ratio (e.g., 150%) before minting. "
                            "Use reliable price oracles for collateral valuation."
                        ),
                    )
                )

        return findings

    def _check_insurance_fraud(self, ctx: AnalysisContext, source: str) -> list[Vulnerability]:
        findings = []
        is_insurance = bool(
            re.search(r"insurance|claim|coverage|payout|Nexus", source, re.IGNORECASE)
        )
        if not is_insurance:
            return findings

        has_claim_verification = bool(
            re.search(r"claimValidator|oracle.*claim|dispute|arbitrat", source, re.IGNORECASE)
        )

        if not has_claim_verification:
            m = re.search(r"function\s+(?:file|submit)?[Cc]laim", source, re.IGNORECASE)
            if m:
                findings.append(
                    _v(
                        title="Insurance Claim Fraud – No Independent Verification",
                        description=(
                            "Insurance claim payout does not require independent verification. "
                            "Claimant can self-certify fraudulent claims."
                        ),
                        severity=Severity.HIGH,
                        location=_loc(ctx, m),
                        impact="Protocol funds can be drained via fraudulent insurance claims.",
                        recommendation=(
                            "Implement claim dispute period with community voting or "
                            "independent oracle verification before payouts."
                        ),
                        confidence=0.65,
                    )
                )

        return findings

    def _check_pool_drain(self, ctx: AnalysisContext, source: str) -> list[Vulnerability]:
        findings = []

        # Detect price impact without protection
        is_amm = bool(re.search(r"k\s*==\s*x.*y|invariant|reserve0.*reserve1", source))
        if not is_amm:
            return findings

        has_min_liquidity = bool(re.search(r"MINIMUM_LIQUIDITY|minimumLiquidity|MIN_LIQ", source))
        if not has_min_liquidity:
            m = re.search(r"addLiquidity|mint\(", source)
            if m:
                findings.append(
                    _v(
                        title="AMM Missing Minimum Liquidity Lock",
                        description=(
                            "AMM pool does not lock minimum liquidity on first deposit. "
                            "First LP can manipulate the initial price and drain later depositors."
                        ),
                        severity=Severity.HIGH,
                        location=_loc(ctx, m),
                        impact=(
                            "First liquidity provider can set extreme initial prices, "
                            "causing all subsequent deposits to receive near-zero LP tokens."
                        ),
                        recommendation=(
                            "Lock MINIMUM_LIQUIDITY (e.g., 1000 wei) to dead address on first mint, "
                            "as done in Uniswap V2."
                        ),
                    )
                )

        return findings

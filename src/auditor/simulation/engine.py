"""Attack simulation engine.

Simulates common DeFi attack vectors against analyzed contracts:
- Flash loan exploits
- Price manipulation attacks
- Governance takeover
- Reentrancy attacks
- Sandwich attacks
- Oracle manipulation
- Bridge exploits
- Upgrade exploits
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any

from auditor.models import AttackSimulationResult, AttackType, ContractInput


@dataclass
class SimulationContext:
    """Context for attack simulation."""
    contract: ContractInput
    source: str
    # Detected contract features
    has_lending: bool = False
    has_amm: bool = False
    has_governance: bool = False
    has_bridge: bool = False
    has_proxy: bool = False
    has_eth_transfer: bool = False
    has_oracle: bool = False
    has_stablecoin: bool = False
    has_nft: bool = False


class AttackSimulationEngine:
    """Simulates attack vectors against smart contracts.

    Each simulation method analyzes contract code for attack feasibility
    and returns a detailed AttackSimulationResult.
    """

    def simulate_all(self, contract: ContractInput) -> list[AttackSimulationResult]:
        """Run all applicable attack simulations."""
        ctx = self._build_context(contract)
        results: list[AttackSimulationResult] = []

        simulators = [
            self._simulate_flash_loan,
            self._simulate_reentrancy,
            self._simulate_price_manipulation,
            self._simulate_governance_takeover,
            self._simulate_sandwich_attack,
            self._simulate_oracle_manipulation,
            self._simulate_bridge_exploit,
            self._simulate_upgrade_exploit,
        ]

        for sim in simulators:
            result = sim(ctx)
            if result is not None:
                results.append(result)

        return results

    # ------------------------------------------------------------------
    # Context building
    # ------------------------------------------------------------------

    def _build_context(self, contract: ContractInput) -> SimulationContext:
        source = contract.source_code
        ctx = SimulationContext(contract=contract, source=source)

        ctx.has_lending = bool(
            re.search(r"borrow|collateral|liquidat|repay", source, re.IGNORECASE)
        )
        ctx.has_amm = bool(
            re.search(r"swap|getReserves|addLiquidity|removeLiquidity|AMM", source, re.IGNORECASE)
        )
        ctx.has_governance = bool(
            re.search(r"vote|proposal|governance|quorum|timelock", source, re.IGNORECASE)
        )
        ctx.has_bridge = bool(
            re.search(r"bridge|crossChain|lzReceive|relayer|validator", source, re.IGNORECASE)
        )
        ctx.has_proxy = bool(
            re.search(r"upgradeTo|delegatecall|implementation|proxy", source, re.IGNORECASE)
        )
        ctx.has_eth_transfer = bool(
            re.search(r"\.transfer\(|\.send\(|\.call\{value", source)
        )
        ctx.has_oracle = bool(
            re.search(r"oracle|getPrice|latestRoundData|getReserves", source, re.IGNORECASE)
        )
        ctx.has_stablecoin = bool(
            re.search(r"peg|collateral.*mint|stablecoin|USDC|DAI", source, re.IGNORECASE)
        )
        ctx.has_nft = bool(
            re.search(r"ERC721|NFT|tokenId|ownerOf", source, re.IGNORECASE)
        )

        return ctx

    # ------------------------------------------------------------------
    # Individual attack simulations
    # ------------------------------------------------------------------

    def _simulate_flash_loan(self, ctx: SimulationContext) -> AttackSimulationResult | None:
        """Simulate flash loan attack."""
        source = ctx.source

        # Check if vulnerable to flash loan
        has_spot_price = bool(
            re.search(r"getReserves\(\)|getAmountsOut|spotPrice", source)
        )
        has_flash_protection = bool(
            re.search(r"TWAP|twap|consult\(|observe\(|require.*block\.number", source)
        )

        if not ctx.has_lending and not has_spot_price:
            return AttackSimulationResult(
                attack_type=AttackType.FLASH_LOAN_EXPLOIT,
                success=False,
                description="Contract does not appear to be vulnerable to flash loan attacks. No lending or unprotected price oracle detected.",
                mitigation="No immediate action required for flash loan attacks.",
            )

        success = has_spot_price and not has_flash_protection
        estimated_profit = "Variable: 1-100x depending on liquidity" if success else "Not feasible"

        return AttackSimulationResult(
            attack_type=AttackType.FLASH_LOAN_EXPLOIT,
            success=success,
            description=(
                "Flash loan attack simulation: "
                + (
                    "Contract uses unprotected spot prices. Flash loan attack is feasible."
                    if success
                    else "Contract uses TWAP or other flash loan protection. Direct flash loan manipulation is difficult."
                )
            ),
            steps=[
                "1. Identify flash loan provider (Aave, dYdX, Uniswap V3)",
                "2. Borrow large amount of target token (e.g., $10M DAI)",
                "3. Execute large swap on target DEX pool to move spot price",
                "4. Interact with vulnerable contract using manipulated price",
                "5. Extract profit (undercollateralized borrow, incorrect liquidation, etc.)",
                "6. Swap back to original token at current (manipulated) price",
                "7. Repay flash loan + fee",
                "8. Pocket the difference",
            ],
            estimated_profit=estimated_profit,
            prerequisites=[
                "Flash loan liquidity > $500K",
                "Sufficient gas for complex transaction",
                "Contract pool has significant TVL to make attack profitable",
            ],
            mitigation=(
                "Use TWAP oracle (Uniswap V3 30-min TWAP or Chainlink) instead of spot price. "
                "Add flash loan guard using block.number checks."
            ),
        )

    def _simulate_reentrancy(self, ctx: SimulationContext) -> AttackSimulationResult | None:
        """Simulate reentrancy attack."""
        source = ctx.source

        has_external_call = bool(
            re.search(r"\.call\{value|\.transfer\(|\.send\(", source)
        )
        has_reentrancy_guard = bool(
            re.search(r"nonReentrant|ReentrancyGuard|_status\s*==", source)
        )
        has_withdraw = bool(re.search(r"function\s+withdraw", source, re.IGNORECASE))

        if not has_external_call:
            return None

        # Check for CEI violation
        has_cei_violation = False
        func_pattern = re.compile(
            r"function\s+\w+[^{]*\{(.*?)\}",
            re.DOTALL,
        )
        for func_match in func_pattern.finditer(source):
            body = func_match.group(1)
            call_pos = body.find(".call{") if ".call{" in body else body.find(".transfer(")
            if call_pos == -1:
                continue
            after_call = body[call_pos:]
            if re.search(r"\b\w+\s*[\+\-]?=", after_call):
                has_cei_violation = True
                break

        success = has_withdraw and has_external_call and has_cei_violation and not has_reentrancy_guard

        return AttackSimulationResult(
            attack_type=AttackType.REENTRANCY_ATTACK,
            success=success,
            description=(
                "Reentrancy attack simulation: "
                + (
                    "Contract is vulnerable. CEI pattern violated without reentrancy guard."
                    if success
                    else (
                        "Reentrancy guard detected. Direct reentrancy is blocked."
                        if has_reentrancy_guard
                        else "No obvious CEI violation found. Low reentrancy risk."
                    )
                )
            ),
            steps=[
                "1. Deploy attacker contract with malicious receive()/fallback() function",
                "2. Call vulnerable contract's withdraw() or similar function",
                "3. When ETH is sent, attacker's receive() is triggered",
                "4. receive() re-calls withdraw() before state is updated",
                "5. Balance check passes (state not yet updated)",
                "6. Repeat until contract is drained",
                "7. Complete original call; all stolen ETH stays in attacker contract",
            ],
            estimated_profit="Up to 100% of contract ETH balance" if success else "Not feasible",
            prerequisites=[
                "Contract has ETH balance",
                "External call before state update (CEI violation)",
                "No reentrancy guard modifier",
            ],
            mitigation=(
                "Apply Checks-Effects-Interactions pattern. "
                "Use OpenZeppelin ReentrancyGuard on all state-changing functions with external calls."
            ),
        )

    def _simulate_price_manipulation(self, ctx: SimulationContext) -> AttackSimulationResult | None:
        """Simulate price manipulation attack."""
        if not ctx.has_oracle and not ctx.has_amm:
            return None

        source = ctx.source
        has_twap = bool(re.search(r"TWAP|twap|consult\(|observe\(", source))
        has_chainlink = bool(re.search(r"latestRoundData|AggregatorV3", source))

        well_protected = has_twap or has_chainlink
        success = not well_protected

        return AttackSimulationResult(
            attack_type=AttackType.PRICE_MANIPULATION,
            success=success,
            description=(
                "Price manipulation attack simulation: "
                + (
                    "Spot price oracle can be manipulated within a single block."
                    if success
                    else "Contract uses time-delayed or decentralized price feed. Manipulation is expensive/impractical."
                )
            ),
            steps=[
                "1. Identify price oracle type (spot vs TWAP)",
                "2. Calculate manipulation cost based on pool liquidity",
                "3. Execute large trade to shift price by desired amount",
                "4. Call target function using manipulated price",
                "5. Extract profit from price discrepancy",
                "6. Unwind position to restore price",
            ],
            estimated_profit="10-1000% of protocol TVL depending on manipulation severity" if success else "Minimal",
            prerequisites=[
                "Access to large capital (via flash loan if needed)",
                "Low-liquidity price oracle",
                "Profitable action at manipulated price",
            ],
            mitigation=(
                "Use Chainlink price feeds or Uniswap V3 TWAP (minimum 30 minutes). "
                "Implement price circuit breakers for extreme price movements."
            ),
        )

    def _simulate_governance_takeover(self, ctx: SimulationContext) -> AttackSimulationResult | None:
        """Simulate governance takeover attack."""
        if not ctx.has_governance:
            return None

        source = ctx.source
        has_snapshot = bool(re.search(r"getPastVotes|snapshot", source))
        has_timelock = bool(re.search(r"TimelockController|timelock|MIN_DELAY", source))
        has_quorum = bool(re.search(r"quorum|_quorumReached", source, re.IGNORECASE))

        well_protected = has_snapshot and has_timelock and has_quorum
        partial_protection = has_snapshot or has_timelock

        if well_protected:
            success = False
            desc = "Governance has snapshot voting, timelock, and quorum requirements. Takeover is impractical."
        elif partial_protection:
            success = False  # Difficult but not impossible
            desc = "Partial governance protection. Flash loan governance attack is difficult but not impossible with large capital."
        else:
            success = True
            desc = "No snapshot voting or timelock. Flash loan governance takeover is feasible."

        return AttackSimulationResult(
            attack_type=AttackType.GOVERNANCE_TAKEOVER,
            success=success,
            description=f"Governance takeover simulation: {desc}",
            steps=[
                "1. Acquire large token holdings via flash loan or purchase",
                "2. Create malicious proposal (e.g., transfer all treasury funds)",
                "3. Use flash-loaned tokens to vote with supermajority",
                "4. Execute proposal immediately (no timelock delay)",
                "5. Drain protocol treasury",
                "6. Repay tokens/flash loan",
            ],
            estimated_profit="Up to 100% of DAO treasury" if success else "Not feasible",
            prerequisites=[
                "No vote snapshot (current balance used for voting)",
                "Sufficient token supply available to flash loan",
                "No timelock or very short delay",
                "No quorum requirement or low quorum threshold",
            ],
            mitigation=(
                "Implement ERC20Votes with getPastVotes() for snapshot voting. "
                "Add TimelockController with minimum 48-hour delay. "
                "Set meaningful quorum requirements (e.g., 4% of total supply)."
            ),
        )

    def _simulate_sandwich_attack(self, ctx: SimulationContext) -> AttackSimulationResult | None:
        """Simulate sandwich (MEV) attack."""
        if not ctx.has_amm:
            return None

        source = ctx.source
        # Strip single-line comments to avoid false positives from "// No amountOutMin check"
        source_no_comments = re.sub(r"//[^\n]*", "", source)
        has_slippage = bool(
            re.search(r"amountOutMin|minAmountOut|maxSlippage|deadline", source_no_comments)
        )
        has_deadline = bool(re.search(r"deadline|block\.timestamp.*deadline", source_no_comments))

        success = not has_slippage

        return AttackSimulationResult(
            attack_type=AttackType.SANDWICH_ATTACK,
            success=success,
            description=(
                "Sandwich attack simulation: "
                + (
                    "Contract has no slippage protection. MEV bots can sandwich user transactions."
                    if success
                    else "Slippage protection detected. Sandwich attacks are limited by slippage tolerance."
                )
            ),
            steps=[
                "1. MEV bot monitors mempool for target swap transaction",
                "2. Bot front-runs: submits buy tx with higher gas, moving price up",
                "3. Victim's tx executes at inflated price",
                "4. Bot back-runs: immediately sells at new higher price",
                "5. Bot profits from the price difference minus gas costs",
            ],
            estimated_profit=(
                "0.1-5% of swap value (typical MEV extraction)" if success else
                "Limited by user's slippage tolerance"
            ),
            prerequisites=[
                "Access to mempool monitoring infrastructure",
                "Fast transaction submission capability",
                "Sufficient capital for front/back-run trades",
            ],
            mitigation=(
                "Add amountOutMin parameter for all swaps. "
                "Implement transaction deadline. "
                "Consider using private mempool (Flashbots Protect) for large swaps."
            ),
        )

    def _simulate_oracle_manipulation(self, ctx: SimulationContext) -> AttackSimulationResult | None:
        """Simulate oracle manipulation attack."""
        if not ctx.has_oracle:
            return None

        source = ctx.source
        has_freshness = bool(re.search(r"updatedAt|staleness|maxAge", source))
        has_multi_oracle = bool(
            re.search(r"oracle.*\[\d+\]|oracles\[|IOracle\[\]", source)
        )

        stale_risk = bool(re.search(r"latestRoundData", source)) and not has_freshness

        return AttackSimulationResult(
            attack_type=AttackType.ORACLE_MANIPULATION,
            success=stale_risk,
            description=(
                "Oracle manipulation simulation: "
                + (
                    "Chainlink oracle used without staleness check. Stale prices may be exploitable."
                    if stale_risk
                    else "Oracle appears properly validated."
                )
            ),
            steps=[
                "1. Monitor Chainlink oracle for periods of inactivity (stale price)",
                "2. During stale period, interact with protocol using outdated price",
                "3. Alternatively, if single oracle, compromise oracle key",
                "4. Submit incorrect price data",
                "5. Exploit protocol with wrong price (under-collateralize, wrong liquidations)",
            ],
            estimated_profit="Depends on protocol TVL and price deviation",
            prerequisites=[
                "Single oracle with no staleness check",
                "Protocol action dependent on oracle price",
                "Stale price period (oracle heartbeat delay)",
            ],
            mitigation=(
                "Check updatedAt timestamp: require(block.timestamp - updatedAt <= heartbeat). "
                "Use multiple oracle sources (Chainlink + TWAP) with median aggregation."
            ),
        )

    def _simulate_bridge_exploit(self, ctx: SimulationContext) -> AttackSimulationResult | None:
        """Simulate cross-chain bridge exploit."""
        if not ctx.has_bridge:
            return None

        source = ctx.source
        has_replay_protection = bool(
            re.search(r"processedMessages|usedNonces|messageId.*mapping", source)
        )
        has_threshold = bool(re.search(r"threshold|minSignatures", source))

        success = not has_replay_protection or not has_threshold

        return AttackSimulationResult(
            attack_type=AttackType.BRIDGE_EXPLOIT,
            success=success,
            description=(
                "Bridge exploit simulation: "
                + (
                    "Bridge lacks replay protection or multi-sig validation. Exploit is feasible."
                    if success
                    else "Bridge has replay protection and threshold validation."
                )
            ),
            steps=[
                "1. Identify bridge message format and validation logic",
                "2. Craft malicious cross-chain message (e.g., 'mint 1M tokens')",
                "3. Submit message without validator signatures (if no threshold check)",
                "4. OR replay a legitimate past message (if no replay protection)",
                "5. Collect minted/released tokens on destination chain",
            ],
            estimated_profit="Up to 100% of bridge TVL",
            prerequisites=[
                "No message replay protection",
                "Single validator or no threshold signature requirement",
                "Access to bridge API/contracts",
            ],
            mitigation=(
                "Implement message ID tracking to prevent replays. "
                "Require M-of-N validator signatures (minimum 5-of-9). "
                "Add rate limiting on bridge withdrawals."
            ),
        )

    def _simulate_upgrade_exploit(self, ctx: SimulationContext) -> AttackSimulationResult | None:
        """Simulate upgrade/proxy exploit."""
        if not ctx.has_proxy:
            return None

        source = ctx.source
        has_upgrade_auth = bool(
            re.search(
                r"onlyOwner.*upgradeTo|upgradeTo.*onlyOwner|_authorizeUpgrade",
                source,
            )
        )
        has_timelock = bool(re.search(r"timelock|TimelockController|delay", source))

        success = not has_upgrade_auth

        return AttackSimulationResult(
            attack_type=AttackType.UPGRADE_EXPLOIT,
            success=success,
            description=(
                "Upgrade exploit simulation: "
                + (
                    "Upgrade function lacks proper authorization. Attacker can replace implementation."
                    if success
                    else (
                        "Upgrade requires owner authorization. "
                        + ("No timelock found - owner can upgrade instantly." if not has_timelock else "Timelock detected.")
                    )
                )
            ),
            steps=[
                "1. Deploy malicious implementation contract with backdoor",
                "2. Call upgradeTo() with malicious implementation address",
                "3. New implementation has backdoor allowing arbitrary storage writes",
                "4. Call backdoor to drain funds or take ownership",
            ],
            estimated_profit="Up to 100% of protocol TVL" if success else "Not feasible without owner key",
            prerequisites=[
                "Access to upgrade function (no access control)" if success else "Compromise owner private key",
                "Malicious implementation contract ready",
            ],
            mitigation=(
                "Add onlyOwner or multi-sig requirement to upgradeTo/upgradeToAndCall. "
                "Use TimelockController with 48h delay for upgrades. "
                "Consider immutable proxy admin address."
            ),
        )

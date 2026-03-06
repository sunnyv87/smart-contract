"""Solidity / EVM smart contract vulnerability analyzers.

Covers 80+ vulnerability patterns across all severity levels.
"""

from __future__ import annotations

import re
import uuid
from typing import TYPE_CHECKING

from auditor.analyzers.base import AnalysisContext, BaseAnalyzer, BaseGasAnalyzer
from auditor.models import (
    CodeLocation,
    GasOptimization,
    Severity,
    Vulnerability,
    VulnerabilityCategory,
)

if TYPE_CHECKING:
    pass

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _make_vuln(
    title: str,
    description: str,
    severity: Severity,
    category: VulnerabilityCategory,
    location: CodeLocation,
    impact: str = "",
    recommendation: str = "",
    exploit_scenario: str = "",
    references: list[str] | None = None,
    cwe_id: str = "",
    swc_id: str = "",
    confidence: float = 0.85,
) -> Vulnerability:
    return Vulnerability(
        id=f"SC-{uuid.uuid4().hex[:8].upper()}",
        title=title,
        description=description,
        severity=severity,
        category=category,
        location=location,
        impact=impact,
        recommendation=recommendation,
        exploit_scenario=exploit_scenario,
        references=references or [],
        cwe_id=cwe_id,
        swc_id=swc_id,
        confidence=confidence,
    )


def _loc(ctx: AnalysisContext, match: re.Match) -> CodeLocation:
    start_pos = match.start()
    end_pos = match.end()
    text = ctx.contract.source_code
    line_start = text[:start_pos].count("\n") + 1
    line_end = text[:end_pos].count("\n") + 1
    snippet = ctx.get_snippet(line_start, line_end)
    return CodeLocation(
        file=ctx.contract.name,
        line_start=line_start,
        line_end=line_end,
        snippet=snippet,
    )


def _solidity_only(fn):
    """Decorator: skip if not Solidity/Vyper."""
    def wrapper(self, ctx: AnalysisContext):
        if ctx.contract.language.value not in ("solidity", "vyper"):
            return []
        return fn(self, ctx)
    return wrapper


def _extract_function_bodies(source: str) -> list[tuple[str, str, int]]:
    """Extract (func_name, func_body, body_start_pos) using brace counting."""
    results = []
    func_header = re.compile(r"function\s+(\w+)[^{]*\{")
    for match in func_header.finditer(source):
        func_name = match.group(1)
        body_start = match.end()
        # Count braces to find the end of the function body
        depth = 1
        i = body_start
        while i < len(source) and depth > 0:
            if source[i] == "{":
                depth += 1
            elif source[i] == "}":
                depth -= 1
            i += 1
        body = source[body_start : i - 1]
        results.append((func_name, body, body_start))
    return results


# ===========================================================================
# CRITICAL Vulnerabilities
# ===========================================================================


class ReentrancyAnalyzer(BaseAnalyzer):
    """Detects classic single-function reentrancy (SWC-107)."""

    name = "ReentrancyAnalyzer"
    description = "Detects reentrancy vulnerabilities via CEI pattern violations"

    def analyze(self, ctx: AnalysisContext) -> list[Vulnerability]:
        findings: list[Vulnerability] = []
        source = ctx.contract.source_code

        call_pattern = re.compile(
            r"(\.call\s*[\({]|\.transfer\s*\(|\.send\s*\(|payable\([^)]+\)\.transfer)",
            re.IGNORECASE,
        )
        state_write_pattern = re.compile(r"\b\w+(\[\w[^\]]*\])?\s*[\+\-\*\/]?=(?!=)")

        for func_name, func_body, body_start in _extract_function_bodies(source):
            calls = list(call_pattern.finditer(func_body))
            if not calls:
                continue

            for call in calls:
                after_call = func_body[call.end():]
                if state_write_pattern.search(after_call):
                    # Locate in source
                    abs_pos = body_start + call.start()
                    line = source[:abs_pos].count("\n") + 1
                    loc = CodeLocation(
                        file=ctx.contract.name,
                        line_start=line,
                        snippet=ctx.get_snippet(line, line),
                    )
                    findings.append(
                        _make_vuln(
                            title="Reentrancy Vulnerability",
                            description=(
                                f"Function '{func_name}' makes an external call "
                                "before updating state variables, enabling reentrancy attacks."
                            ),
                            severity=Severity.CRITICAL,
                            category=VulnerabilityCategory.REENTRANCY,
                            location=loc,
                            impact=(
                                "An attacker can re-enter the function before state is updated, "
                                "potentially draining all ETH from the contract."
                            ),
                            recommendation=(
                                "Apply the Checks-Effects-Interactions pattern: update all state "
                                "variables before making external calls. Consider using "
                                "OpenZeppelin's ReentrancyGuard."
                            ),
                            exploit_scenario=(
                                "1. Attacker deploys malicious contract with fallback/receive. "
                                "2. Calls vulnerable function. "
                                "3. During ETH transfer, attacker's fallback re-enters the function. "
                                "4. State not yet updated, so balance check passes again. "
                                "5. Repeat until contract is drained."
                            ),
                            references=[
                                "https://swcregistry.io/docs/SWC-107",
                                "https://consensys.github.io/smart-contract-best-practices/attacks/reentrancy/",
                            ],
                            cwe_id="CWE-841",
                            swc_id="SWC-107",
                        )
                    )
                    break  # one finding per function

        return findings


class CrossFunctionReentrancyAnalyzer(BaseAnalyzer):
    """Detects cross-function reentrancy where state is shared between functions."""

    name = "CrossFunctionReentrancyAnalyzer"
    description = "Detects cross-function reentrancy vulnerabilities"

    def analyze(self, ctx: AnalysisContext) -> list[Vulnerability]:
        findings: list[Vulnerability] = []
        source = ctx.contract.source_code

        # Detect withdraw + transfer pattern without mutex
        has_withdraw = bool(re.search(r"function\s+withdraw", source, re.IGNORECASE))
        has_transfer = bool(re.search(r"\.transfer\(|\.call\{value", source))
        has_reentrancy_guard = bool(
            re.search(r"nonReentrant|ReentrancyGuard|_status\s*==", source)
        )
        has_mutex = bool(re.search(r"bool\s+\w*lock\w*\s*=", source, re.IGNORECASE))

        if has_withdraw and has_transfer and not has_reentrancy_guard and not has_mutex:
            # Find the withdraw function location
            m = re.search(r"function\s+withdraw", source, re.IGNORECASE)
            if m:
                loc = _loc(ctx, m)
                findings.append(
                    _make_vuln(
                        title="Cross-Function Reentrancy Risk",
                        description=(
                            "Contract has withdrawal functionality with ETH transfers but no "
                            "reentrancy guard. Multiple functions sharing state may be vulnerable "
                            "to cross-function reentrancy."
                        ),
                        severity=Severity.HIGH,
                        category=VulnerabilityCategory.REENTRANCY,
                        location=loc,
                        impact="Attacker can exploit shared state between multiple functions.",
                        recommendation=(
                            "Use OpenZeppelin's ReentrancyGuard on all state-changing functions "
                            "that involve ETH transfers."
                        ),
                        swc_id="SWC-107",
                        confidence=0.7,
                    )
                )

        return findings


class ArithmeticAnalyzer(BaseAnalyzer):
    """Detects integer overflow/underflow vulnerabilities (SWC-101)."""

    name = "ArithmeticAnalyzer"
    description = "Detects arithmetic overflow/underflow vulnerabilities"

    def analyze(self, ctx: AnalysisContext) -> list[Vulnerability]:
        findings: list[Vulnerability] = []
        source = ctx.contract.source_code

        # Check Solidity version - 0.8.x has built-in overflow checks
        version_match = re.search(
            r"pragma\s+solidity\s+([^\s;]+)", source
        )
        has_safe_math = bool(re.search(r"SafeMath|using\s+SafeMath", source))

        uses_safe_version = False
        if version_match:
            ver_str = version_match.group(1)
            # versions >= 0.8.0 have built-in checks
            m = re.search(r"(\d+)\.(\d+)", ver_str)
            if m and (int(m.group(1)) > 0 or int(m.group(2)) >= 8):
                uses_safe_version = True

        # Check for unchecked blocks (can disable overflow protection in 0.8+)
        unchecked_matches = list(re.finditer(r"\bunchecked\s*\{", source))
        for match in unchecked_matches:
            loc = _loc(ctx, match)
            # Check if arithmetic inside unchecked block
            block_start = match.end()
            depth = 1
            i = block_start
            while i < len(source) and depth > 0:
                if source[i] == "{":
                    depth += 1
                elif source[i] == "}":
                    depth -= 1
                i += 1
            block_content = source[block_start : i - 1]
            if re.search(r"[\+\-\*]", block_content):
                findings.append(
                    _make_vuln(
                        title="Unchecked Arithmetic Operation",
                        description=(
                            "Arithmetic operation inside 'unchecked' block bypasses Solidity 0.8+ "
                            "overflow/underflow protection."
                        ),
                        severity=Severity.MEDIUM,
                        category=VulnerabilityCategory.INTEGER_OVERFLOW,
                        location=loc,
                        impact="Integer overflow or underflow may occur, causing unexpected behavior.",
                        recommendation=(
                            "Only use 'unchecked' when you have mathematically proven that "
                            "overflow cannot occur. Consider removing unchecked blocks unless "
                            "absolutely necessary for gas optimization."
                        ),
                        references=["https://swcregistry.io/docs/SWC-101"],
                        cwe_id="CWE-190",
                        swc_id="SWC-101",
                        confidence=0.8,
                    )
                )

        # For older contracts without SafeMath
        if not uses_safe_version and not has_safe_math:
            arith_pattern = re.compile(
                r"\b(\w+)\s*[\+\-\*]=\s*\w+|\b(\w+)\s*=\s*\w+\s*[\+\-\*]\s*\w+"
            )
            matches = list(arith_pattern.finditer(source))
            if matches:
                m = matches[0]
                loc = _loc(ctx, m)
                findings.append(
                    _make_vuln(
                        title="Integer Overflow / Underflow",
                        description=(
                            "Contract uses arithmetic operations without SafeMath library and "
                            "Solidity version < 0.8.0. Integer overflow/underflow is possible."
                        ),
                        severity=Severity.CRITICAL,
                        category=VulnerabilityCategory.INTEGER_OVERFLOW,
                        location=loc,
                        impact=(
                            "Arithmetic overflow can wrap token balances to 0 or max uint, "
                            "allowing unlimited minting or balance manipulation."
                        ),
                        recommendation=(
                            "Use SafeMath library for arithmetic operations, or upgrade "
                            "to Solidity 0.8.0+ which has built-in overflow checks."
                        ),
                        references=["https://swcregistry.io/docs/SWC-101"],
                        cwe_id="CWE-190",
                        swc_id="SWC-101",
                    )
                )

        return findings


class AccessControlAnalyzer(BaseAnalyzer):
    """Detects missing or weak access controls (SWC-105)."""

    name = "AccessControlAnalyzer"
    description = "Detects missing access control on privileged functions"

    # Functions that should be restricted
    PRIVILEGED_FUNCTIONS = re.compile(
        r"function\s+(mint|burn|pause|unpause|setOwner|transferOwnership|"
        r"upgrade|initialize|emergencyWithdraw|setFee|setOracle|addAdmin|"
        r"removeAdmin|setMinter|whitelist|blacklist|freeze|unfreeze|"
        r"changeImplementation|updateLogic|selfDestruct|selfdestruct)\s*\(",
        re.IGNORECASE,
    )
    # Common access control patterns
    ACCESS_PATTERNS = re.compile(
        r"onlyOwner|onlyAdmin|onlyRole|onlyMinter|require\s*\(\s*msg\.sender\s*==|"
        r"_checkRole|hasRole|AccessControl|Ownable|require\s*\(\s*owner\s*==",
        re.IGNORECASE,
    )

    def analyze(self, ctx: AnalysisContext) -> list[Vulnerability]:
        findings: list[Vulnerability] = []
        source = ctx.contract.source_code

        for func_match in self.PRIVILEGED_FUNCTIONS.finditer(source):
            func_name = func_match.group(1)
            # Extract function body
            func_start = func_match.start()
            # Find the function signature end and body start
            body_start = source.find("{", func_start)
            if body_start == -1:
                continue

            # Check if the function has access control in its declaration or body
            func_decl = source[func_start:body_start]
            if self.ACCESS_PATTERNS.search(func_decl):
                continue

            # Check body for access control
            body_end = body_start + 1
            depth = 1
            while body_end < len(source) and depth > 0:
                if source[body_end] == "{":
                    depth += 1
                elif source[body_end] == "}":
                    depth -= 1
                body_end += 1
            func_body = source[body_start:body_end]

            if not self.ACCESS_PATTERNS.search(func_body):
                loc = _loc(ctx, func_match)
                findings.append(
                    _make_vuln(
                        title=f"Missing Access Control on '{func_name}'",
                        description=(
                            f"Privileged function '{func_name}' lacks access control. "
                            "Any address can call this function."
                        ),
                        severity=Severity.CRITICAL,
                        category=VulnerabilityCategory.ACCESS_CONTROL,
                        location=loc,
                        impact=(
                            "Unauthorized users can call privileged functions, potentially "
                            "minting unlimited tokens, draining funds, or taking contract ownership."
                        ),
                        recommendation=(
                            f"Add appropriate access control to '{func_name}'. Use OpenZeppelin's "
                            "Ownable or AccessControl. Add 'onlyOwner' or role-based modifier."
                        ),
                        references=["https://swcregistry.io/docs/SWC-105"],
                        cwe_id="CWE-284",
                        swc_id="SWC-105",
                    )
                )

        return findings


class FlashLoanAnalyzer(BaseAnalyzer):
    """Detects flash loan attack vectors."""

    name = "FlashLoanAnalyzer"
    description = "Detects flash loan attack vulnerabilities"

    def analyze(self, ctx: AnalysisContext) -> list[Vulnerability]:
        findings: list[Vulnerability] = []
        source = ctx.contract.source_code

        # Patterns indicating potential flash loan vulnerability
        has_price_from_dex = bool(
            re.search(
                r"getReserves|getAmountsOut|getPriceOf|price\(\)|spot[Pp]rice|"
                r"IUniswapV2Pair|IUniswapV2Router|getPrice",
                source,
            )
        )
        has_single_block_price = bool(
            re.search(r"block\.timestamp.*price|price.*block\.timestamp", source)
        )
        has_flash_loan_guard = bool(
            re.search(r"TWAP|twap|timeWeightedAverage|consult\(|observe\(", source)
        )
        has_lending = bool(
            re.search(r"borrow|collateral|liquidat|flashLoan", source, re.IGNORECASE)
        )

        if has_price_from_dex and not has_flash_loan_guard:
            m = re.search(
                r"getReserves|getAmountsOut|getPriceOf|getPrice", source
            )
            if m:
                loc = _loc(ctx, m)
                findings.append(
                    _make_vuln(
                        title="Flash Loan Price Manipulation Vulnerability",
                        description=(
                            "Contract reads spot price from DEX without TWAP protection. "
                            "Prices can be manipulated within a single transaction using flash loans."
                        ),
                        severity=Severity.CRITICAL,
                        category=VulnerabilityCategory.FLASH_LOAN,
                        location=loc,
                        impact=(
                            "Attacker can manipulate spot price using flash loans, causing "
                            "collateral miscalculation, incorrect liquidations, or arbitrage drain."
                        ),
                        recommendation=(
                            "Use time-weighted average price (TWAP) oracles such as Uniswap V3 TWAP "
                            "or Chainlink price feeds instead of spot prices."
                        ),
                        exploit_scenario=(
                            "1. Attacker takes flash loan of large token amount. "
                            "2. Manipulates pool reserves via large swap. "
                            "3. Calls vulnerable function using manipulated price. "
                            "4. Profits from incorrect calculations. "
                            "5. Repays flash loan in same tx."
                        ),
                        references=[
                            "https://consensys.github.io/smart-contract-best-practices/attacks/oracle-manipulation/",
                        ],
                        cwe_id="CWE-829",
                    )
                )

        if has_lending and has_single_block_price:
            m = re.search(r"block\.timestamp", source)
            if m:
                loc = _loc(ctx, m)
                findings.append(
                    _make_vuln(
                        title="Flash Loan Attack Vector in Lending Protocol",
                        description=(
                            "Lending protocol uses block.timestamp-based price which can be "
                            "manipulated within the same block via flash loans."
                        ),
                        severity=Severity.HIGH,
                        category=VulnerabilityCategory.FLASH_LOAN,
                        location=loc,
                        impact="Attacker can borrow more than collateral value allows.",
                        recommendation=(
                            "Implement price oracle with time delay or use battle-tested oracles "
                            "like Chainlink, Band Protocol, or Uniswap V3 TWAP."
                        ),
                        confidence=0.75,
                    )
                )

        return findings


class OracleManipulationAnalyzer(BaseAnalyzer):
    """Detects oracle price manipulation vulnerabilities."""

    name = "OracleManipulationAnalyzer"
    description = "Detects oracle manipulation attack surfaces"

    def analyze(self, ctx: AnalysisContext) -> list[Vulnerability]:
        findings: list[Vulnerability] = []
        source = ctx.contract.source_code

        # Detect centralized oracle / single point of failure
        has_single_oracle = bool(
            re.search(r"oracle\s*=\s*msg\.sender|setOracle|updatePrice\(", source, re.IGNORECASE)
        )
        has_freshness_check = bool(
            re.search(r"updatedAt|answeredInRound|maxAge|heartbeat", source)
        )
        chainlink_usage = re.search(r"latestRoundData\b|latestAnswer\b", source)

        if chainlink_usage and not has_freshness_check:
            loc = _loc(ctx, chainlink_usage)
            findings.append(
                _make_vuln(
                    title="Chainlink Oracle Staleness Not Checked",
                    description=(
                        "Chainlink oracle data is used without checking if the price is stale. "
                        "The 'updatedAt' timestamp from latestRoundData() is not validated."
                    ),
                    severity=Severity.HIGH,
                    category=VulnerabilityCategory.ORACLE_MANIPULATION,
                    location=loc,
                    impact=(
                        "Stale price data can cause incorrect valuations, enabling liquidations "
                        "of healthy positions or prevention of liquidations of unhealthy ones."
                    ),
                    recommendation=(
                        "Validate the 'updatedAt' timestamp from latestRoundData(). "
                        "Revert if price is older than acceptable staleness threshold (e.g., 1 hour)."
                    ),
                    references=[
                        "https://docs.chain.link/data-feeds/price-feeds",
                    ],
                    confidence=0.9,
                )
            )

        if has_single_oracle:
            m = re.search(r"setOracle|oracle\s*=\s*msg\.sender", source, re.IGNORECASE)
            if m:
                loc = _loc(ctx, m)
                findings.append(
                    _make_vuln(
                        title="Centralized Oracle – Single Point of Failure",
                        description=(
                            "Contract relies on a single centralized oracle that can be "
                            "manipulated or corrupted by a single entity."
                        ),
                        severity=Severity.MEDIUM,
                        category=VulnerabilityCategory.ORACLE_MANIPULATION,
                        location=loc,
                        impact="Oracle owner can manipulate prices to profit or cause protocol insolvency.",
                        recommendation=(
                            "Use decentralized price oracles (Chainlink, Uniswap TWAP, Band). "
                            "Implement multiple oracle sources with median aggregation."
                        ),
                        confidence=0.8,
                    )
                )

        return findings


class DelegatecallAnalyzer(BaseAnalyzer):
    """Detects dangerous delegatecall usage (SWC-112)."""

    name = "DelegatecallAnalyzer"
    description = "Detects unsafe delegatecall vulnerabilities"

    def analyze(self, ctx: AnalysisContext) -> list[Vulnerability]:
        findings: list[Vulnerability] = []
        source = ctx.contract.source_code

        delegatecall_matches = list(
            re.finditer(r"\.delegatecall\s*\(", source)
        )

        for match in delegatecall_matches:
            # Check if the target address is controllable by caller
            surrounding = source[max(0, match.start() - 300) : match.start()]
            is_user_controlled = bool(
                re.search(r"msg\.data|calldata|_target|_addr|_impl", surrounding)
            )
            has_address_check = bool(
                re.search(r"require.*address|isContract|whitelist|approved", surrounding)
            )

            loc = _loc(ctx, match)
            if is_user_controlled and not has_address_check:
                findings.append(
                    _make_vuln(
                        title="Delegatecall to User-Controlled Address",
                        description=(
                            "delegatecall is used with an address that may be controlled by the "
                            "caller, allowing arbitrary code execution in the contract's context."
                        ),
                        severity=Severity.CRITICAL,
                        category=VulnerabilityCategory.DELEGATECALL,
                        location=loc,
                        impact=(
                            "Attacker can execute arbitrary code in the contract's storage context, "
                            "overwriting critical state variables including owner."
                        ),
                        recommendation=(
                            "Never delegatecall to user-supplied addresses. "
                            "Maintain a whitelist of trusted implementation addresses."
                        ),
                        references=["https://swcregistry.io/docs/SWC-112"],
                        swc_id="SWC-112",
                        cwe_id="CWE-829",
                    )
                )
            else:
                findings.append(
                    _make_vuln(
                        title="Delegatecall Usage Detected",
                        description=(
                            "Contract uses delegatecall which executes external code in local "
                            "storage context. Verify the target address is trusted."
                        ),
                        severity=Severity.MEDIUM,
                        category=VulnerabilityCategory.DELEGATECALL,
                        location=loc,
                        impact="Malicious implementation can corrupt contract storage.",
                        recommendation=(
                            "Ensure the delegatecall target is a trusted, immutable address. "
                            "Follow the proxy pattern carefully to avoid storage collisions."
                        ),
                        swc_id="SWC-112",
                        confidence=0.7,
                    )
                )

        return findings


class SelfdestuctAnalyzer(BaseAnalyzer):
    """Detects dangerous selfdestruct usage (SWC-106)."""

    name = "SelfdestructAnalyzer"
    description = "Detects dangerous selfdestruct usage"

    def analyze(self, ctx: AnalysisContext) -> list[Vulnerability]:
        findings: list[Vulnerability] = []
        source = ctx.contract.source_code

        matches = list(re.finditer(r"\bselfdestruct\s*\(|\bsuicide\s*\(", source))
        for match in matches:
            # Check if access controlled
            surrounding = source[max(0, match.start() - 500) : match.end()]
            has_access_control = bool(
                re.search(r"onlyOwner|require.*msg\.sender|msg\.sender\s*==", surrounding)
            )
            loc = _loc(ctx, match)
            severity = Severity.MEDIUM if has_access_control else Severity.HIGH

            findings.append(
                _make_vuln(
                    title="Selfdestruct Usage Detected",
                    description=(
                        "Contract contains selfdestruct() which permanently destroys the contract "
                        "and forwards all ETH to the specified address."
                        + ("" if has_access_control else " No access control detected.")
                    ),
                    severity=severity,
                    category=VulnerabilityCategory.SELFDESTRUCT,
                    location=loc,
                    impact=(
                        "Contract can be permanently destroyed. "
                        + ("Anyone can trigger it." if not has_access_control else "Owner can misuse it.")
                    ),
                    recommendation=(
                        "Remove selfdestruct if not required. If necessary, ensure strong "
                        "access control and multi-sig requirements before allowing destruction."
                    ),
                    references=["https://swcregistry.io/docs/SWC-106"],
                    swc_id="SWC-106",
                    cwe_id="CWE-284",
                )
            )

        return findings


class StorageCollisionAnalyzer(BaseAnalyzer):
    """Detects storage collision risks in proxy contracts."""

    name = "StorageCollisionAnalyzer"
    description = "Detects storage collision vulnerabilities in proxy contracts"

    def analyze(self, ctx: AnalysisContext) -> list[Vulnerability]:
        findings: list[Vulnerability] = []
        source = ctx.contract.source_code

        is_proxy = bool(
            re.search(r"delegatecall|Proxy|proxy|implementation|_impl", source, re.IGNORECASE)
        )
        if not is_proxy:
            return findings

        has_storage_gap = bool(re.search(r"uint256\[.*\]\s+\w*gap\w*|__gap", source))
        has_eip1967 = bool(
            re.search(
                r"0x360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc|"
                r"ERC1967|eip1967",
                source,
                re.IGNORECASE,
            )
        )

        if not has_storage_gap and not has_eip1967:
            m = re.search(r"delegatecall|Proxy", source, re.IGNORECASE)
            if m:
                loc = _loc(ctx, m)
                findings.append(
                    _make_vuln(
                        title="Potential Storage Collision in Proxy Contract",
                        description=(
                            "Proxy contract does not use EIP-1967 standard storage slots or "
                            "storage gaps. Storage layout between proxy and implementation "
                            "may collide."
                        ),
                        severity=Severity.HIGH,
                        category=VulnerabilityCategory.STORAGE_COLLISION,
                        location=loc,
                        impact=(
                            "Storage collision between proxy and implementation can corrupt "
                            "critical variables like owner, implementation address, or balances."
                        ),
                        recommendation=(
                            "Use EIP-1967 standard storage slots for proxy variables. "
                            "Use OpenZeppelin's TransparentUpgradeableProxy or UUPSUpgradeable. "
                            "Add storage gaps (__gap) to upgradeable base contracts."
                        ),
                        references=[
                            "https://eips.ethereum.org/EIPS/eip-1967",
                            "https://docs.openzeppelin.com/upgrades-plugins/1.x/proxies",
                        ],
                        confidence=0.75,
                    )
                )

        return findings


# ===========================================================================
# HIGH Vulnerabilities
# ===========================================================================


class TimestampDependencyAnalyzer(BaseAnalyzer):
    """Detects timestamp dependency vulnerabilities (SWC-116)."""

    name = "TimestampDependencyAnalyzer"

    def analyze(self, ctx: AnalysisContext) -> list[Vulnerability]:
        findings: list[Vulnerability] = []
        source = ctx.contract.source_code

        # Detect block.timestamp used in conditions or randomness
        timestamp_in_condition = re.finditer(
            r"block\.timestamp\s*[<>=!]+|[<>=!]+\s*block\.timestamp|"
            r"require\s*\([^)]*block\.timestamp",
            source,
        )

        for match in timestamp_in_condition:
            loc = _loc(ctx, match)
            findings.append(
                _make_vuln(
                    title="Timestamp Dependency",
                    description=(
                        "Contract logic depends on block.timestamp which can be manipulated "
                        "by miners within ~15 seconds."
                    ),
                    severity=Severity.MEDIUM,
                    category=VulnerabilityCategory.TIMESTAMP_DEPENDENCY,
                    location=loc,
                    impact=(
                        "Miner can slightly manipulate timestamp to influence outcomes, "
                        "especially harmful in time-sensitive functions like auctions or lotteries."
                    ),
                    recommendation=(
                        "Avoid using block.timestamp for critical logic. "
                        "If needed, use a tolerance of at least 15 minutes. "
                        "Consider using block numbers instead."
                    ),
                    references=["https://swcregistry.io/docs/SWC-116"],
                    swc_id="SWC-116",
                    cwe_id="CWE-829",
                    confidence=0.8,
                )
            )
            break  # one finding per contract

        # Timestamp used as RNG seed
        if re.search(r"block\.timestamp\s*%|%\s*block\.timestamp|keccak.*block\.timestamp", source):
            m = re.search(r"block\.timestamp", source)
            if m:
                loc = _loc(ctx, m)
                findings.append(
                    _make_vuln(
                        title="Weak Randomness from Timestamp",
                        description=(
                            "block.timestamp is used as a source of randomness. "
                            "This is predictable and manipulable by miners."
                        ),
                        severity=Severity.HIGH,
                        category=VulnerabilityCategory.TIMESTAMP_DEPENDENCY,
                        location=loc,
                        impact="Randomness outcome can be predicted or manipulated.",
                        recommendation="Use Chainlink VRF for secure on-chain randomness.",
                        swc_id="SWC-116",
                    )
                )

        return findings


class WeakRandomnessAnalyzer(BaseAnalyzer):
    """Detects weak randomness sources (SWC-120)."""

    name = "WeakRandomnessAnalyzer"

    def analyze(self, ctx: AnalysisContext) -> list[Vulnerability]:
        findings: list[Vulnerability] = []
        source = ctx.contract.source_code

        weak_rng_patterns = [
            (r"blockhash\s*\(", "blockhash()"),
            (r"block\.difficulty", "block.difficulty"),
            (r"block\.prevrandao", "block.prevrandao"),
            (r"block\.coinbase", "block.coinbase"),
            (r"block\.number\s*%|%\s*block\.number", "block.number modulo"),
        ]

        for pattern, name in weak_rng_patterns:
            m = re.search(pattern, source)
            if m:
                # Check if it's used in modulo (likely RNG)
                context_area = source[m.start() : m.start() + 100]
                if re.search(r"%|\band\b|keccak", context_area) or "random" in source.lower():
                    loc = _loc(ctx, m)
                    findings.append(
                        _make_vuln(
                            title=f"Weak Randomness Source: {name}",
                            description=(
                                f"Contract uses '{name}' as a randomness source. "
                                "This value is predictable or manipulable by miners/validators."
                            ),
                            severity=Severity.HIGH,
                            category=VulnerabilityCategory.LOGIC_ERROR,
                            location=loc,
                            impact="Randomness outcomes in lotteries or gaming can be manipulated.",
                            recommendation=(
                                "Use Chainlink VRF (Verifiable Random Function) for "
                                "cryptographically secure on-chain randomness."
                            ),
                            references=["https://swcregistry.io/docs/SWC-120"],
                            swc_id="SWC-120",
                        )
                    )

        return findings


class FrontRunningAnalyzer(BaseAnalyzer):
    """Detects front-running vulnerabilities."""

    name = "FrontRunningAnalyzer"

    def analyze(self, ctx: AnalysisContext) -> list[Vulnerability]:
        findings: list[Vulnerability] = []
        source = ctx.contract.source_code

        # Detect approve followed by transferFrom pattern (ERC20 approval race)
        has_approve = bool(re.search(r"function\s+approve\s*\(", source))
        has_allowance = bool(re.search(r"allowance\[", source))
        has_increase_decrease_allowance = bool(
            re.search(r"increaseAllowance|decreaseAllowance", source)
        )

        if has_approve and has_allowance and not has_increase_decrease_allowance:
            m = re.search(r"function\s+approve\s*\(", source)
            if m:
                loc = _loc(ctx, m)
                findings.append(
                    _make_vuln(
                        title="ERC20 Approval Front-Running (Race Condition)",
                        description=(
                            "ERC20 approve() function is vulnerable to front-running. "
                            "A malicious spender can exploit the race condition between "
                            "approve() calls to spend both the old and new allowance."
                        ),
                        severity=Severity.MEDIUM,
                        category=VulnerabilityCategory.FRONT_RUNNING,
                        location=loc,
                        impact=(
                            "Spender can double-spend during the allowance update by front-running "
                            "the approve transaction."
                        ),
                        recommendation=(
                            "Implement increaseAllowance() and decreaseAllowance() functions. "
                            "Or require setting allowance to 0 before setting a new value."
                        ),
                        references=[
                            "https://swcregistry.io/docs/SWC-114",
                            "https://eips.ethereum.org/EIPS/eip-20#approve",
                        ],
                        swc_id="SWC-114",
                    )
                )

        # Commit-reveal not used for sensitive operations
        has_sensitive_ops = bool(
            re.search(r"bid\(|auction|lottery|random|winner|jackpot", source, re.IGNORECASE)
        )
        has_commit_reveal = bool(
            re.search(r"commit|reveal|hashCommit|commitment", source, re.IGNORECASE)
        )

        if has_sensitive_ops and not has_commit_reveal:
            m = re.search(r"bid\(|auction|lottery", source, re.IGNORECASE)
            if m:
                loc = _loc(ctx, m)
                findings.append(
                    _make_vuln(
                        title="Front-Running Risk in Sensitive Operation",
                        description=(
                            "Sensitive operation (auction/lottery/bid) does not use "
                            "commit-reveal scheme, making it vulnerable to front-running."
                        ),
                        severity=Severity.MEDIUM,
                        category=VulnerabilityCategory.FRONT_RUNNING,
                        location=loc,
                        impact="Attackers can see pending transactions and submit higher bids or manipulate outcomes.",
                        recommendation=(
                            "Implement a commit-reveal scheme: first commit a hash of the bid, "
                            "then reveal in a later transaction."
                        ),
                        confidence=0.7,
                    )
                )

        return findings


class GasGriefingAnalyzer(BaseAnalyzer):
    """Detects gas griefing and DoS vulnerabilities."""

    name = "GasGriefingAnalyzer"

    def analyze(self, ctx: AnalysisContext) -> list[Vulnerability]:
        findings: list[Vulnerability] = []
        source = ctx.contract.source_code

        # Unbounded loop over dynamic array
        loop_with_array = re.finditer(
            r"for\s*\([^)]*;\s*\w+\s*<\s*(\w+)\.length\s*;",
            source,
        )
        for match in loop_with_array:
            arr_name = match.group(1)
            # Check if array can grow unboundedly
            if re.search(rf"{arr_name}\.push\(", source):
                loc = _loc(ctx, match)
                findings.append(
                    _make_vuln(
                        title="Unbounded Loop – DoS via Gas Exhaustion",
                        description=(
                            f"Loop iterates over '{arr_name}' which can grow without bound. "
                            "An attacker can fill the array to make iteration exceed block gas limit."
                        ),
                        severity=Severity.MEDIUM,
                        category=VulnerabilityCategory.GAS_GRIEFING,
                        location=loc,
                        impact="Contract function becomes permanently unusable (DoS).",
                        recommendation=(
                            "Cap array size, use pagination, or switch to pull-payment pattern. "
                            "Avoid iterating over user-controlled data structures."
                        ),
                        references=["https://swcregistry.io/docs/SWC-128"],
                        swc_id="SWC-128",
                        confidence=0.8,
                    )
                )

        # Sending ETH to multiple recipients in a loop
        eth_loop = re.search(
            r"for\s*\([^)]*\)[^{]*\{[^}]*\.(transfer|send|call\s*\{[^}]*value)",
            source,
            re.DOTALL,
        )
        if eth_loop:
            loc = _loc(ctx, eth_loop)
            findings.append(
                _make_vuln(
                    title="ETH Transfer in Loop – Push Payment DoS Risk",
                    description=(
                        "Contract sends ETH to multiple recipients inside a loop. "
                        "A malicious recipient can revert, blocking all transfers."
                    ),
                    severity=Severity.MEDIUM,
                    category=VulnerabilityCategory.GAS_GRIEFING,
                    location=loc,
                    impact="Any recipient can cause the entire batch to fail (DoS).",
                    recommendation=(
                        "Use pull-payment pattern: let recipients withdraw their own funds "
                        "instead of pushing to all."
                    ),
                    confidence=0.75,
                )
            )

        return findings


class DosGasLimitAnalyzer(BaseAnalyzer):
    """Detects DoS via block gas limit."""

    name = "DosGasLimitAnalyzer"

    def analyze(self, ctx: AnalysisContext) -> list[Vulnerability]:
        findings: list[Vulnerability] = []
        source = ctx.contract.source_code

        # Array deletion in loop pattern
        delete_in_loop = re.search(
            r"for\s*\([^)]+\)[^{]*\{[^}]*delete\s+\w+\[",
            source,
            re.DOTALL,
        )
        if delete_in_loop:
            loc = _loc(ctx, delete_in_loop)
            findings.append(
                _make_vuln(
                    title="Potential DoS via Array Deletion in Loop",
                    description=(
                        "Deleting elements from large arrays in a loop can consume excessive gas, "
                        "potentially exceeding the block gas limit."
                    ),
                    severity=Severity.LOW,
                    category=VulnerabilityCategory.GAS_GRIEFING,
                    location=loc,
                    impact="Function may become uncallable if array grows large enough.",
                    recommendation=(
                        "Use a mapping instead of array for O(1) deletion. "
                        "Or use the swap-and-pop pattern for array element removal."
                    ),
                    confidence=0.7,
                )
            )

        return findings


# ===========================================================================
# Token Vulnerabilities
# ===========================================================================


class TokenVulnerabilityAnalyzer(BaseAnalyzer):
    """Detects ERC20/ERC721/ERC1155 specific vulnerabilities."""

    name = "TokenVulnerabilityAnalyzer"

    def analyze(self, ctx: AnalysisContext) -> list[Vulnerability]:
        findings: list[Vulnerability] = []
        source = ctx.contract.source_code

        # ERC20: Missing return value on transfer
        has_transfer = bool(re.search(r"function\s+transfer\s*\(", source))
        has_return = bool(re.search(r"function\s+transfer[^{]+returns\s*\(bool\)", source))
        is_erc20 = bool(re.search(r"IERC20|ERC20|totalSupply|balanceOf", source))

        if is_erc20 and has_transfer and not has_return:
            m = re.search(r"function\s+transfer\s*\(", source)
            if m:
                loc = _loc(ctx, m)
                findings.append(
                    _make_vuln(
                        title="ERC20 transfer() Missing Return Value",
                        description=(
                            "The transfer() function does not return a bool as required by ERC20. "
                            "This breaks compatibility with contracts that check the return value."
                        ),
                        severity=Severity.MEDIUM,
                        category=VulnerabilityCategory.TOKEN_VULNERABILITY,
                        location=loc,
                        impact="Contracts using SafeERC20 or checking return value may break.",
                        recommendation=(
                            "Ensure transfer() and transferFrom() return bool as per ERC20 standard."
                        ),
                        references=["https://eips.ethereum.org/EIPS/eip-20"],
                    )
                )

        # Unrestricted mint function
        mint_match = re.search(r"function\s+_?mint\s*\(", source)
        if mint_match:
            # Check for access control near mint
            mint_pos = mint_match.start()
            before_mint = source[max(0, mint_pos - 200) : mint_pos + 300]
            if not re.search(r"onlyOwner|onlyMinter|hasRole|require.*msg\.sender", before_mint):
                loc = _loc(ctx, mint_match)
                findings.append(
                    _make_vuln(
                        title="Unrestricted Token Minting",
                        description=(
                            "Mint function appears to lack access control, "
                            "allowing anyone to mint unlimited tokens."
                        ),
                        severity=Severity.CRITICAL,
                        category=VulnerabilityCategory.TOKEN_VULNERABILITY,
                        location=loc,
                        impact="Token supply can be inflated infinitely, destroying token value.",
                        recommendation=(
                            "Add strict access control (onlyOwner, role-based) to mint functions."
                        ),
                        confidence=0.7,
                    )
                )

        # ERC721: Missing _exists check before tokenURI
        if re.search(r"ERC721|IERC721|NFT", source):
            token_uri_without_check = re.search(
                r"function\s+tokenURI[^{]+\{(?![^}]*_exists|[^}]*ownerOf)", source, re.DOTALL
            )
            if token_uri_without_check:
                loc = _loc(ctx, token_uri_without_check)
                findings.append(
                    _make_vuln(
                        title="ERC721 tokenURI Missing Token Existence Check",
                        description=(
                            "tokenURI() does not verify the token exists before returning URI, "
                            "which can lead to incorrect behavior."
                        ),
                        severity=Severity.LOW,
                        category=VulnerabilityCategory.TOKEN_VULNERABILITY,
                        location=loc,
                        impact="Can return URI for non-existent tokens.",
                        recommendation="Add require(_exists(tokenId)) check in tokenURI().",
                        confidence=0.65,
                    )
                )

        # Supply manipulation via overflow in older contracts
        if re.search(r"totalSupply", source) and not re.search(r"pragma solidity.*0\.[89]", source):
            if re.search(r"\+=.*totalSupply|totalSupply\s*\+=", source):
                m = re.search(r"totalSupply\s*\+=", source)
                if m:
                    loc = _loc(ctx, m)
                    findings.append(
                        _make_vuln(
                            title="Supply Manipulation via Integer Overflow",
                            description=(
                                "totalSupply arithmetic without SafeMath may overflow, "
                                "allowing attackers to set supply to arbitrary values."
                            ),
                            severity=Severity.HIGH,
                            category=VulnerabilityCategory.TOKEN_VULNERABILITY,
                            location=loc,
                            impact="Token supply can be manipulated, destroying token economics.",
                            recommendation="Use SafeMath or upgrade to Solidity 0.8+.",
                            confidence=0.6,
                        )
                    )

        return findings


class ApprovalRaceConditionAnalyzer(BaseAnalyzer):
    """Detects ERC20 approval race condition."""

    name = "ApprovalRaceConditionAnalyzer"

    def analyze(self, ctx: AnalysisContext) -> list[Vulnerability]:
        return []  # Covered by FrontRunningAnalyzer


# ===========================================================================
# Signature and Replay
# ===========================================================================


class SignatureReplayAnalyzer(BaseAnalyzer):
    """Detects signature replay attack vulnerabilities."""

    name = "SignatureReplayAnalyzer"

    def analyze(self, ctx: AnalysisContext) -> list[Vulnerability]:
        findings: list[Vulnerability] = []
        source = ctx.contract.source_code

        has_sig_verify = bool(
            re.search(r"ecrecover|ECDSA|SignatureChecker|recover\(", source, re.IGNORECASE)
        )
        if not has_sig_verify:
            return findings

        # Strip single-line comments before checking for nonce usage to avoid
        # false negatives from comments like "// No nonce tracking!"
        source_no_comments = re.sub(r"//[^\n]*", "", source)
        has_nonce = bool(re.search(r"nonce|_nonces|usedSignatures", source_no_comments, re.IGNORECASE))
        has_chain_id = bool(re.search(r"block\.chainid|chainId|CHAIN_ID", source))
        has_expiry = bool(re.search(r"deadline|expiry|expiresAt|validUntil", source, re.IGNORECASE))

        if not has_nonce:
            m = re.search(r"ecrecover|ECDSA|recover\(", source, re.IGNORECASE)
            if m:
                loc = _loc(ctx, m)
                findings.append(
                    _make_vuln(
                        title="Signature Replay Attack – Missing Nonce",
                        description=(
                            "Contract verifies signatures but does not track nonces. "
                            "The same signature can be replayed multiple times."
                        ),
                        severity=Severity.HIGH,
                        category=VulnerabilityCategory.SIGNATURE_REPLAY,
                        location=loc,
                        impact="Attacker can replay valid signatures to execute actions multiple times.",
                        recommendation=(
                            "Include a nonce in the signed message and track used nonces. "
                            "Increment nonce after each valid signature use."
                        ),
                        references=[
                            "https://swcregistry.io/docs/SWC-121",
                        ],
                        swc_id="SWC-121",
                        cwe_id="CWE-294",
                    )
                )

        if not has_chain_id and has_sig_verify:
            m = re.search(r"ecrecover|ECDSA|recover\(", source, re.IGNORECASE)
            if m:
                loc = _loc(ctx, m)
                findings.append(
                    _make_vuln(
                        title="Signature Missing Chain ID – Cross-Chain Replay",
                        description=(
                            "Signature does not include chain ID. "
                            "A valid signature on one chain can be replayed on another chain."
                        ),
                        severity=Severity.HIGH,
                        category=VulnerabilityCategory.SIGNATURE_REPLAY,
                        location=loc,
                        impact="Cross-chain replay attacks allow unauthorized actions on other EVM chains.",
                        recommendation=(
                            "Include block.chainid in the signed message digest. "
                            "Use EIP-712 structured signing which includes chain ID by default."
                        ),
                        confidence=0.8,
                    )
                )

        if not has_expiry and has_sig_verify:
            m = re.search(r"ecrecover|ECDSA|recover\(", source, re.IGNORECASE)
            if m:
                loc = _loc(ctx, m)
                findings.append(
                    _make_vuln(
                        title="Signature Missing Expiry – Indefinitely Valid",
                        description=(
                            "Signatures do not have an expiry/deadline. "
                            "Compromised or leaked signatures remain valid forever."
                        ),
                        severity=Severity.MEDIUM,
                        category=VulnerabilityCategory.SIGNATURE_REPLAY,
                        location=loc,
                        impact="Stolen signatures can be used indefinitely.",
                        recommendation="Add a deadline/expiry parameter to signed messages.",
                        confidence=0.75,
                    )
                )

        return findings


# ===========================================================================
# Governance
# ===========================================================================


class GovernanceAnalyzer(BaseAnalyzer):
    """Detects DAO governance vulnerabilities."""

    name = "GovernanceAnalyzer"

    def analyze(self, ctx: AnalysisContext) -> list[Vulnerability]:
        findings: list[Vulnerability] = []
        source = ctx.contract.source_code

        is_governance = bool(
            re.search(
                r"Governor|Governance|Timelock|voting|quorum|proposal",
                source,
                re.IGNORECASE,
            )
        )
        if not is_governance:
            return findings

        # Flash loan governance attack
        has_snapshot = bool(re.search(r"getPastVotes|getPastTotalSupply|snapshot", source))
        has_vote = bool(re.search(r"function\s+vote|castVote", source, re.IGNORECASE))

        if has_vote and not has_snapshot:
            m = re.search(r"function\s+vote|castVote", source, re.IGNORECASE)
            if m:
                loc = _loc(ctx, m)
                findings.append(
                    _make_vuln(
                        title="Governance Flash Loan Attack – No Vote Snapshot",
                        description=(
                            "Governance contract reads current voting power without using snapshots. "
                            "An attacker can take a flash loan, acquire voting power, vote, "
                            "then repay the loan in one transaction."
                        ),
                        severity=Severity.CRITICAL,
                        category=VulnerabilityCategory.GOVERNANCE_ATTACK,
                        location=loc,
                        impact=(
                            "Attacker can gain temporary supermajority voting power via flash loans "
                            "and pass malicious proposals."
                        ),
                        recommendation=(
                            "Use ERC20Votes with getPastVotes() that reads balance at a "
                            "past block number. "
                            "Require a minimum holding period before voting."
                        ),
                        references=[
                            "https://github.com/code-423n4/2022-09-y2k-finance-findings",
                        ],
                        confidence=0.8,
                    )
                )

        # Missing timelock
        has_timelock = bool(
            re.search(r"TimelockController|timelock|delay\s*>=|MIN_DELAY", source)
        )
        if not has_timelock and is_governance:
            findings.append(
                _make_vuln(
                    title="Missing Timelock in Governance",
                    description=(
                        "Governance contract does not use a timelock. "
                        "Passed proposals can be executed immediately without community review."
                    ),
                    severity=Severity.HIGH,
                    category=VulnerabilityCategory.GOVERNANCE_ATTACK,
                    location=CodeLocation(file=ctx.contract.name),
                    impact="Malicious proposals can be executed before users can react.",
                    recommendation=(
                        "Add a TimelockController with a minimum delay of 24-48 hours for "
                        "all governance-controlled actions."
                    ),
                    confidence=0.7,
                )
            )

        # Quorum bypass
        has_quorum = bool(re.search(r"quorum|_quorumReached", source, re.IGNORECASE))
        if has_vote and not has_quorum:
            findings.append(
                _make_vuln(
                    title="Missing Quorum Check in Voting",
                    description=(
                        "Voting mechanism does not check quorum requirements. "
                        "Proposals can pass with minimal participation."
                    ),
                    severity=Severity.HIGH,
                    category=VulnerabilityCategory.GOVERNANCE_ATTACK,
                    location=CodeLocation(file=ctx.contract.name),
                    impact="Low-turnout votes can pass malicious proposals.",
                    recommendation="Implement minimum quorum requirements before proposal execution.",
                    confidence=0.65,
                )
            )

        return findings


# ===========================================================================
# NFT Marketplace
# ===========================================================================


class NFTMarketplaceAnalyzer(BaseAnalyzer):
    """Detects NFT marketplace specific vulnerabilities."""

    name = "NFTMarketplaceAnalyzer"

    def analyze(self, ctx: AnalysisContext) -> list[Vulnerability]:
        findings: list[Vulnerability] = []
        source = ctx.contract.source_code

        is_marketplace = bool(
            re.search(r"listing|createOrder|fillOrder|marketplace|bid|auction", source, re.IGNORECASE)
        )
        if not is_marketplace:
            return findings

        # Order replay attack
        has_order_cancel = bool(re.search(r"cancel.*order|invalidate|usedOrders", source, re.IGNORECASE))
        has_order_sig = bool(re.search(r"ecrecover|ECDSA", source))

        if has_order_sig and not has_order_cancel:
            m = re.search(r"ecrecover|ECDSA", source)
            if m:
                loc = _loc(ctx, m)
                findings.append(
                    _make_vuln(
                        title="NFT Order Replay Attack",
                        description=(
                            "NFT marketplace uses order signatures without a mechanism to "
                            "cancel or invalidate old orders. Orders can be replayed."
                        ),
                        severity=Severity.HIGH,
                        category=VulnerabilityCategory.SIGNATURE_REPLAY,
                        location=loc,
                        impact=(
                            "Old listings can be replayed even after seller intends to cancel, "
                            "allowing buyers to purchase NFTs at outdated (lower) prices."
                        ),
                        recommendation=(
                            "Implement order cancellation by tracking used order hashes. "
                            "Include order nonce and expiry in signed data."
                        ),
                        confidence=0.75,
                    )
                )

        # Royalty bypass
        has_royalty = bool(re.search(r"royalty|ERC2981", source, re.IGNORECASE))
        has_royalty_enforcement = bool(
            re.search(r"royaltyInfo|_royaltyInfo|royaltyReceiver", source)
        )

        if is_marketplace and not has_royalty:
            findings.append(
                _make_vuln(
                    title="NFT Royalty Not Enforced",
                    description=(
                        "NFT marketplace does not implement ERC2981 royalty standard. "
                        "Creators receive no royalties from secondary sales."
                    ),
                    severity=Severity.INFORMATIONAL,
                    category=VulnerabilityCategory.COMPLIANCE,
                    location=CodeLocation(file=ctx.contract.name),
                    impact="Creators lose revenue from secondary sales.",
                    recommendation="Implement ERC2981 and enforce royalty payments on all sales.",
                    confidence=0.6,
                )
            )

        return findings


# ===========================================================================
# Proxy / Upgradeable
# ===========================================================================


class ProxyUpgradeAnalyzer(BaseAnalyzer):
    """Detects upgradeable proxy security issues."""

    name = "ProxyUpgradeAnalyzer"

    def analyze(self, ctx: AnalysisContext) -> list[Vulnerability]:
        findings: list[Vulnerability] = []
        source = ctx.contract.source_code

        is_proxy = bool(
            re.search(
                r"upgradeTo|upgradeToAndCall|_upgrade|UUPSUpgradeable|TransparentProxy"
                r"|function\s+initialize\s*\(",
                source,
            )
        )
        if not is_proxy:
            return findings

        # Unprotected upgrade function
        upgrade_match = re.search(
            r"function\s+(upgradeTo|upgradeToAndCall|_authorizeUpgrade)\s*\(", source
        )
        if upgrade_match:
            surrounding = source[max(0, upgrade_match.start() - 100) : upgrade_match.end() + 300]
            has_auth = bool(
                re.search(r"onlyOwner|onlyAdmin|onlyRole|_checkOwner|hasRole|require.*msg\.sender", surrounding)
            )
            if not has_auth:
                loc = _loc(ctx, upgrade_match)
                findings.append(
                    _make_vuln(
                        title="Unprotected Upgrade Function",
                        description=(
                            "The contract upgrade function lacks access control. "
                            "Any address can upgrade the implementation to malicious code."
                        ),
                        severity=Severity.CRITICAL,
                        category=VulnerabilityCategory.UPGRADE_VULNERABILITY,
                        location=loc,
                        impact="Attacker can replace contract logic with malicious implementation.",
                        recommendation=(
                            "Add strict access control (onlyOwner or multi-sig) to upgrade functions. "
                            "In UUPS, implement _authorizeUpgrade with proper checks."
                        ),
                        confidence=0.8,
                    )
                )

        # Initializer not protected
        init_match = re.search(r"function\s+initialize\s*\(", source)
        if init_match:
            # Strip single-line comments before checking to avoid false positives
            # from comments like "// No initializer modifier!"
            source_no_comments = re.sub(r"//[^\n]*", "", source)
            has_initializer = bool(
                re.search(r"initializer\b|_disableInitializers|\bInitializable\b", source_no_comments)
            )
            if not has_initializer:
                loc = _loc(ctx, init_match)
                findings.append(
                    _make_vuln(
                        title="Unprotected Initializer Function",
                        description=(
                            "The initialize() function is not protected with 'initializer' modifier. "
                            "It can be called multiple times, resetting contract state."
                        ),
                        severity=Severity.HIGH,
                        category=VulnerabilityCategory.UPGRADE_VULNERABILITY,
                        location=loc,
                        impact="Attacker can reinitialize the contract and take ownership.",
                        recommendation=(
                            "Use OpenZeppelin's Initializable contract with 'initializer' modifier. "
                            "Call _disableInitializers() in the implementation constructor."
                        ),
                    )
                )

        return findings


class UnprotectedInitializerAnalyzer(BaseAnalyzer):
    """Standalone initializer check."""

    name = "UnprotectedInitializerAnalyzer"

    def analyze(self, ctx: AnalysisContext) -> list[Vulnerability]:
        return []  # Covered by ProxyUpgradeAnalyzer


# ===========================================================================
# Other vulnerabilities
# ===========================================================================


class TxOriginAnalyzer(BaseAnalyzer):
    """Detects tx.origin usage for authorization (SWC-115)."""

    name = "TxOriginAnalyzer"

    def analyze(self, ctx: AnalysisContext) -> list[Vulnerability]:
        findings: list[Vulnerability] = []
        source = ctx.contract.source_code

        tx_origin_auth = re.finditer(
            r"tx\.origin\s*==|==\s*tx\.origin|require\s*\([^)]*tx\.origin",
            source,
        )

        for match in tx_origin_auth:
            loc = _loc(ctx, match)
            findings.append(
                _make_vuln(
                    title="Authorization via tx.origin",
                    description=(
                        "Contract uses tx.origin for authorization. "
                        "tx.origin is the original EOA that initiated the transaction, "
                        "not the immediate caller."
                    ),
                    severity=Severity.HIGH,
                    category=VulnerabilityCategory.ACCESS_CONTROL,
                    location=loc,
                    impact=(
                        "Phishing attack: If the owner is tricked into calling a malicious contract, "
                        "the malicious contract can pass the tx.origin check."
                    ),
                    recommendation="Replace tx.origin with msg.sender for authorization checks.",
                    references=["https://swcregistry.io/docs/SWC-115"],
                    swc_id="SWC-115",
                    cwe_id="CWE-287",
                )
            )
            break

        return findings


class UncheckedReturnAnalyzer(BaseAnalyzer):
    """Detects unchecked return values (SWC-104)."""

    name = "UncheckedReturnAnalyzer"

    def analyze(self, ctx: AnalysisContext) -> list[Vulnerability]:
        findings: list[Vulnerability] = []
        source = ctx.contract.source_code

        # .send() or low-level .call() without checking return
        unchecked_send = re.finditer(
            r"(?<!\w)(?:\.send\s*\(|\.call\s*\{[^}]*\}\s*\()(?![^;]*bool\s|[^;]*require\s*\()",
            source,
        )

        for match in unchecked_send:
            surrounding = source[match.start() : match.start() + 200]
            # Check if return value is captured
            if not re.match(r"\s*\(bool\s", surrounding) and not re.search(
                r"bool\s+\w+\s*=\s*", source[max(0, match.start() - 100) : match.start()]
            ):
                loc = _loc(ctx, match)
                findings.append(
                    _make_vuln(
                        title="Unchecked Return Value of Low-Level Call",
                        description=(
                            "Return value of .send() or .call() is not checked. "
                            "If the call fails, execution continues silently."
                        ),
                        severity=Severity.MEDIUM,
                        category=VulnerabilityCategory.LOGIC_ERROR,
                        location=loc,
                        impact="Silent failure: ETH transfer may fail without reverting the transaction.",
                        recommendation=(
                            "Always check return values: "
                            "(bool success,) = addr.call{value: amount}(''); require(success);"
                        ),
                        references=["https://swcregistry.io/docs/SWC-104"],
                        swc_id="SWC-104",
                        confidence=0.75,
                    )
                )
            break

        return findings


# ===========================================================================
# Gas Optimization
# ===========================================================================


class GasOptimizationAnalyzer(BaseGasAnalyzer):
    """Suggests gas optimization improvements."""

    name = "GasOptimizationAnalyzer"

    def analyze(self, ctx: AnalysisContext) -> list[GasOptimization]:
        opts: list[GasOptimization] = []
        source = ctx.contract.source_code

        # 1. Use uint256 instead of smaller uint types where not needed
        small_uint = re.search(r"\buint8\b|\buint16\b|\buint32\b|\buint64\b|\buint128\b", source)
        if small_uint:
            loc = _loc(ctx, small_uint)
            opts.append(
                GasOptimization(
                    id=f"GAS-{uuid.uuid4().hex[:6].upper()}",
                    title="Use uint256 Instead of Smaller uints",
                    description=(
                        "EVM pads values to 32 bytes. Using uint8/uint16/etc. can cost more gas "
                        "due to additional masking operations unless packed in structs."
                    ),
                    location=loc,
                    estimated_savings="~20-200 gas per operation",
                    recommendation=(
                        "Use uint256 for standalone variables. "
                        "Only use smaller types when packing multiple values in a struct."
                    ),
                )
            )

        # 2. Storage reads in loops
        storage_in_loop = re.search(
            r"for\s*\([^;]*;\s*\w+\s*<\s*\w+\s*\.\s*length",
            source,
        )
        if storage_in_loop:
            loc = _loc(ctx, storage_in_loop)
            opts.append(
                GasOptimization(
                    id=f"GAS-{uuid.uuid4().hex[:6].upper()}",
                    title="Cache Storage Variables in Loops",
                    description=(
                        "Reading storage variable .length in every loop iteration wastes gas. "
                        "Each SLOAD costs 2100 gas (cold) or 100 gas (warm)."
                    ),
                    location=loc,
                    estimated_savings="~100 gas per iteration",
                    recommendation=(
                        "Cache array length before the loop: "
                        "uint256 len = arr.length; for (uint256 i; i < len; ++i)"
                    ),
                )
            )

        # 3. Use ++i instead of i++
        postfix_increment = re.search(r"for\s*\([^)]+i\+\+", source)
        if postfix_increment:
            loc = _loc(ctx, postfix_increment)
            opts.append(
                GasOptimization(
                    id=f"GAS-{uuid.uuid4().hex[:6].upper()}",
                    title="Use Pre-increment (++i) Instead of Post-increment (i++)",
                    description="Post-increment creates a temporary copy, costing slightly more gas.",
                    location=loc,
                    estimated_savings="~3-5 gas per iteration",
                    recommendation="Replace i++ with ++i in loop increments.",
                )
            )

        # 4. Use immutable for constants set in constructor
        storage_const = re.search(r"address\s+(?:private|public)\s+\w+;\s*\n[^{]*constructor", source)
        if storage_const:
            opts.append(
                GasOptimization(
                    id=f"GAS-{uuid.uuid4().hex[:6].upper()}",
                    title="Use 'immutable' for Constructor-Set Values",
                    description=(
                        "Variables set only in the constructor should use 'immutable' keyword. "
                        "Immutable variables are embedded in bytecode, saving SLOAD costs."
                    ),
                    location=CodeLocation(file=ctx.contract.name),
                    estimated_savings="~2100 gas per read (SLOAD avoided)",
                    recommendation=(
                        "Change 'address private owner;' to 'address private immutable owner;' "
                        "for values set in constructor and never changed."
                    ),
                )
            )

        # 5. Use custom errors instead of revert strings
        revert_strings = list(re.finditer(r'require\s*\([^,]+,\s*"[^"]{10,}"', source))
        if len(revert_strings) > 2:
            loc = _loc(ctx, revert_strings[0])
            opts.append(
                GasOptimization(
                    id=f"GAS-{uuid.uuid4().hex[:6].upper()}",
                    title="Use Custom Errors Instead of Revert Strings",
                    description=(
                        f"Found {len(revert_strings)} require() calls with long error strings. "
                        "Custom errors are more gas-efficient and provide better UX."
                    ),
                    location=loc,
                    estimated_savings="~50-200 gas per revert",
                    recommendation=(
                        "Replace require(condition, 'Long error string') with "
                        "custom error: error CustomError(); if (!condition) revert CustomError();"
                    ),
                )
            )

        # 6. Mark functions as payable to save gas when they don't need ETH check
        non_payable_public = list(
            re.finditer(r"function\s+\w+\s*\([^)]*\)\s*(?:public|external)\s*(?!payable)", source)
        )
        if len(non_payable_public) > 5:
            opts.append(
                GasOptimization(
                    id=f"GAS-{uuid.uuid4().hex[:6].upper()}",
                    title="Consider 'payable' for Functions that Never Receive ETH",
                    description=(
                        "Non-payable functions include an extra check that msg.value == 0. "
                        "Marking admin functions as payable saves ~21 gas."
                    ),
                    location=CodeLocation(file=ctx.contract.name),
                    estimated_savings="~21 gas per call",
                    recommendation=(
                        "For privileged functions (onlyOwner etc) that will never receive ETH, "
                        "mark as payable to save the ETH check gas."
                    ),
                )
            )

        # 7. Pack structs
        struct_with_mixed_types = re.search(
            r"struct\s+\w+\s*\{[^}]*(?:uint256[^}]*address|address[^}]*uint256)[^}]*\}",
            source,
            re.DOTALL,
        )
        if struct_with_mixed_types:
            loc = _loc(ctx, struct_with_mixed_types)
            opts.append(
                GasOptimization(
                    id=f"GAS-{uuid.uuid4().hex[:6].upper()}",
                    title="Optimize Struct Packing",
                    description=(
                        "Struct field ordering may not be optimal for storage packing. "
                        "EVM stores data in 32-byte slots; misaligned fields waste storage."
                    ),
                    location=loc,
                    estimated_savings="~2000-20000 gas per storage slot saved",
                    recommendation=(
                        "Order struct fields to pack smaller types together: "
                        "group uint128, uint64, uint32, bool, address (20 bytes) sequentially."
                    ),
                )
            )

        return opts

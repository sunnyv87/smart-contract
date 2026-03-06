"""Tests for vulnerability analyzers."""

from __future__ import annotations

import pytest

from auditor.analyzers.base import AnalysisContext
from auditor.analyzers.solidity import (
    AccessControlAnalyzer,
    ArithmeticAnalyzer,
    FlashLoanAnalyzer,
    FrontRunningAnalyzer,
    GasGriefingAnalyzer,
    GasOptimizationAnalyzer,
    GovernanceAnalyzer,
    OracleManipulationAnalyzer,
    ProxyUpgradeAnalyzer,
    ReentrancyAnalyzer,
    SelfdestuctAnalyzer,
    SignatureReplayAnalyzer,
    TimestampDependencyAnalyzer,
    TokenVulnerabilityAnalyzer,
    TxOriginAnalyzer,
)
from auditor.models import Chain, ContractInput, Language, Severity


def make_contract(source: str, name: str = "TestContract") -> ContractInput:
    return ContractInput(
        name=name,
        source_code=source,
        language=Language.SOLIDITY,
        chain=Chain.ETHEREUM,
    )


def make_ctx(source: str) -> AnalysisContext:
    return AnalysisContext(contract=make_contract(source))


# ---------------------------------------------------------------------------
# Reentrancy
# ---------------------------------------------------------------------------


class TestReentrancyAnalyzer:
    def test_detects_reentrancy(self):
        source = """
        pragma solidity ^0.7.0;
        contract Victim {
            mapping(address => uint) balances;
            function withdraw(uint amount) public {
                require(balances[msg.sender] >= amount);
                msg.sender.call{value: amount}("");
                balances[msg.sender] -= amount;
            }
        }
        """
        ctx = make_ctx(source)
        analyzer = ReentrancyAnalyzer()
        findings = analyzer.analyze(ctx)
        assert len(findings) >= 1
        assert any(f.severity == Severity.CRITICAL for f in findings)

    def test_no_false_positive_with_cei(self):
        """Contract that follows CEI should not trigger reentrancy."""
        source = """
        pragma solidity ^0.8.0;
        contract Safe {
            mapping(address => uint) balances;
            function withdraw(uint amount) public {
                require(balances[msg.sender] >= amount);
                balances[msg.sender] -= amount;  // State updated first
                (bool ok,) = msg.sender.call{value: amount}("");
                require(ok);
            }
        }
        """
        ctx = make_ctx(source)
        analyzer = ReentrancyAnalyzer()
        findings = analyzer.analyze(ctx)
        # May still find it but with lower confidence, or not at all
        critical = [f for f in findings if f.severity == Severity.CRITICAL]
        assert len(critical) == 0


# ---------------------------------------------------------------------------
# Arithmetic
# ---------------------------------------------------------------------------


class TestArithmeticAnalyzer:
    def test_detects_old_version_without_safemath(self):
        source = """
        pragma solidity ^0.6.0;
        contract Token {
            uint public totalSupply;
            function addSupply(uint amount) public {
                totalSupply = totalSupply + amount;
            }
        }
        """
        ctx = make_ctx(source)
        analyzer = ArithmeticAnalyzer()
        findings = analyzer.analyze(ctx)
        assert len(findings) >= 1
        assert any(f.severity == Severity.CRITICAL for f in findings)

    def test_detects_unchecked_block(self):
        source = """
        pragma solidity ^0.8.0;
        contract Token {
            uint public count;
            function increment() public {
                unchecked {
                    count += 1;
                }
            }
        }
        """
        ctx = make_ctx(source)
        analyzer = ArithmeticAnalyzer()
        findings = analyzer.analyze(ctx)
        assert len(findings) >= 1

    def test_no_finding_with_safe_version(self):
        source = """
        pragma solidity ^0.8.10;
        contract Token {
            uint public totalSupply;
            function addSupply(uint amount) public {
                totalSupply += amount;
            }
        }
        """
        ctx = make_ctx(source)
        analyzer = ArithmeticAnalyzer()
        findings = analyzer.analyze(ctx)
        # No overflow finding (but may have unchecked if present)
        overflow_findings = [f for f in findings if "overflow" in f.title.lower() and "unchecked" not in f.title.lower()]
        assert len(overflow_findings) == 0


# ---------------------------------------------------------------------------
# Access Control
# ---------------------------------------------------------------------------


class TestAccessControlAnalyzer:
    def test_detects_missing_access_control_on_mint(self):
        source = """
        pragma solidity ^0.8.0;
        contract Token {
            mapping(address => uint) public balanceOf;
            function mint(address to, uint amount) public {
                // No access control!
                balanceOf[to] += amount;
            }
        }
        """
        ctx = make_ctx(source)
        analyzer = AccessControlAnalyzer()
        findings = analyzer.analyze(ctx)
        assert len(findings) >= 1
        assert any(f.severity == Severity.CRITICAL for f in findings)

    def test_no_finding_with_only_owner(self):
        source = """
        pragma solidity ^0.8.0;
        import "@openzeppelin/contracts/access/Ownable.sol";
        contract Token is Ownable {
            function mint(address to, uint amount) public onlyOwner {
                // Protected
            }
        }
        """
        ctx = make_ctx(source)
        analyzer = AccessControlAnalyzer()
        findings = analyzer.analyze(ctx)
        assert len(findings) == 0


# ---------------------------------------------------------------------------
# Flash Loan
# ---------------------------------------------------------------------------


class TestFlashLoanAnalyzer:
    def test_detects_unprotected_spot_price(self):
        source = """
        pragma solidity ^0.8.0;
        interface IUniswapV2Pair {
            function getReserves() external view returns (uint112, uint112, uint32);
        }
        contract Lending {
            IUniswapV2Pair pair;
            function getPrice() public view returns (uint) {
                (uint112 r0, uint112 r1,) = pair.getReserves();
                return uint(r1) * 1e18 / uint(r0);
            }
        }
        """
        ctx = make_ctx(source)
        analyzer = FlashLoanAnalyzer()
        findings = analyzer.analyze(ctx)
        assert len(findings) >= 1
        assert any(f.severity == Severity.CRITICAL for f in findings)

    def test_no_finding_with_twap(self):
        source = """
        pragma solidity ^0.8.0;
        interface IOracle {
            function consult(address token, uint amountIn) external view returns (uint);
        }
        contract Lending {
            IOracle public twap;  // TWAP oracle
            function getPrice() public view returns (uint) {
                return twap.consult(address(0), 1e18);
            }
        }
        """
        ctx = make_ctx(source)
        analyzer = FlashLoanAnalyzer()
        findings = analyzer.analyze(ctx)
        critical = [f for f in findings if f.severity == Severity.CRITICAL]
        assert len(critical) == 0


# ---------------------------------------------------------------------------
# Oracle Manipulation
# ---------------------------------------------------------------------------


class TestOracleManipulationAnalyzer:
    def test_detects_missing_staleness_check(self):
        source = """
        pragma solidity ^0.8.0;
        interface AggregatorV3Interface {
            function latestRoundData() external view returns (uint80, int256, uint256, uint256, uint80);
        }
        contract PriceReader {
            AggregatorV3Interface feed;
            function getPrice() external view returns (int256 price) {
                (, price,,,) = feed.latestRoundData();
                // No staleness check!
            }
        }
        """
        ctx = make_ctx(source)
        analyzer = OracleManipulationAnalyzer()
        findings = analyzer.analyze(ctx)
        assert len(findings) >= 1

    def test_no_finding_with_staleness(self):
        source = """
        pragma solidity ^0.8.0;
        interface AggregatorV3Interface {
            function latestRoundData() external view returns (uint80, int256, uint256, uint256 updatedAt, uint80);
        }
        contract PriceReader {
            AggregatorV3Interface feed;
            uint256 constant MAX_STALENESS = 3600;
            function getPrice() external view returns (int256 price) {
                uint256 updatedAt;
                (, price,,updatedAt,) = feed.latestRoundData();
                require(block.timestamp - updatedAt <= MAX_STALENESS, "Stale price");
            }
        }
        """
        ctx = make_ctx(source)
        analyzer = OracleManipulationAnalyzer()
        findings = analyzer.analyze(ctx)
        staleness_findings = [f for f in findings if "stale" in f.title.lower()]
        assert len(staleness_findings) == 0


# ---------------------------------------------------------------------------
# Selfdestruct
# ---------------------------------------------------------------------------


class TestSelfdestructAnalyzer:
    def test_detects_selfdestruct(self):
        source = """
        pragma solidity ^0.8.0;
        contract Destroyable {
            function kill() public {
                selfdestruct(payable(msg.sender));
            }
        }
        """
        ctx = make_ctx(source)
        analyzer = SelfdestuctAnalyzer()
        findings = analyzer.analyze(ctx)
        assert len(findings) == 1
        assert findings[0].severity == Severity.HIGH  # No access control

    def test_selfdestruct_with_access_control_is_medium(self):
        source = """
        pragma solidity ^0.8.0;
        contract Destroyable {
            address owner;
            function kill() public {
                require(msg.sender == owner, "Not owner");
                selfdestruct(payable(msg.sender));
            }
        }
        """
        ctx = make_ctx(source)
        analyzer = SelfdestuctAnalyzer()
        findings = analyzer.analyze(ctx)
        assert len(findings) == 1
        assert findings[0].severity == Severity.MEDIUM


# ---------------------------------------------------------------------------
# Timestamp Dependency
# ---------------------------------------------------------------------------


class TestTimestampDependencyAnalyzer:
    def test_detects_timestamp_in_condition(self):
        source = """
        pragma solidity ^0.8.0;
        contract TimeLock {
            uint256 public unlockTime;
            function withdraw() public {
                require(block.timestamp >= unlockTime, "Too early");
            }
        }
        """
        ctx = make_ctx(source)
        analyzer = TimestampDependencyAnalyzer()
        findings = analyzer.analyze(ctx)
        assert len(findings) >= 1

    def test_detects_weak_randomness_from_timestamp(self):
        source = """
        pragma solidity ^0.8.0;
        contract Lottery {
            function pickWinner() public view returns (bool) {
                return block.timestamp % 2 == 0;
            }
        }
        """
        ctx = make_ctx(source)
        analyzer = TimestampDependencyAnalyzer()
        findings = analyzer.analyze(ctx)
        assert len(findings) >= 1


# ---------------------------------------------------------------------------
# Signature Replay
# ---------------------------------------------------------------------------


class TestSignatureReplayAnalyzer:
    def test_detects_missing_nonce(self):
        source = """
        pragma solidity ^0.8.0;
        import "@openzeppelin/contracts/utils/cryptography/ECDSA.sol";
        contract Permit {
            using ECDSA for bytes32;
            function execute(bytes32 hash, bytes memory sig) external {
                address signer = hash.recover(sig);
                require(signer != address(0), "Invalid sig");
                // No nonce tracking!
            }
        }
        """
        ctx = make_ctx(source)
        analyzer = SignatureReplayAnalyzer()
        findings = analyzer.analyze(ctx)
        assert len(findings) >= 1
        nonce_findings = [f for f in findings if "nonce" in f.title.lower()]
        assert len(nonce_findings) >= 1

    def test_no_finding_with_nonce_and_chain_id(self):
        source = """
        pragma solidity ^0.8.0;
        contract Permit {
            mapping(address => uint256) public nonces;
            function execute(uint256 deadline, uint256 nonce, bytes memory sig) external {
                require(block.timestamp <= deadline, "Expired");
                require(nonces[msg.sender] == nonce, "Invalid nonce");
                nonces[msg.sender]++;
                // Uses block.chainid in signed data
                bytes32 hash = keccak256(abi.encode(block.chainid, nonce, deadline));
            }
        }
        """
        ctx = make_ctx(source)
        analyzer = SignatureReplayAnalyzer()
        findings = analyzer.analyze(ctx)
        # All main issues should be covered
        assert len(findings) == 0 or all(f.confidence < 0.8 for f in findings)


# ---------------------------------------------------------------------------
# tx.origin
# ---------------------------------------------------------------------------


class TestTxOriginAnalyzer:
    def test_detects_tx_origin_auth(self):
        source = """
        pragma solidity ^0.8.0;
        contract TxOriginVuln {
            address owner;
            function transfer(address to, uint amount) public {
                require(tx.origin == owner, "Not owner");
            }
        }
        """
        ctx = make_ctx(source)
        analyzer = TxOriginAnalyzer()
        findings = analyzer.analyze(ctx)
        assert len(findings) == 1
        assert findings[0].severity == Severity.HIGH


# ---------------------------------------------------------------------------
# Gas Optimization
# ---------------------------------------------------------------------------


class TestGasOptimizationAnalyzer:
    def test_finds_storage_in_loop(self):
        source = """
        pragma solidity ^0.8.0;
        contract GasWaste {
            uint[] data;
            function processAll() public {
                for (uint i = 0; i < data.length; i++) {
                    data[i] = data[i] * 2;
                }
            }
        }
        """
        ctx = make_ctx(source)
        analyzer = GasOptimizationAnalyzer()
        findings = analyzer.analyze(ctx)
        assert len(findings) >= 1
        titles = [f.title for f in findings]
        assert any("loop" in t.lower() or "cache" in t.lower() for t in titles)

    def test_finds_custom_errors_opportunity(self):
        source = """
        pragma solidity ^0.8.0;
        contract Checks {
            function doSomething(uint a, uint b, uint c) public {
                require(a > 0, "Amount must be positive and non-zero");
                require(b > 0, "Balance must be greater than zero");
                require(c > 0, "Count cannot be zero or negative");
            }
        }
        """
        ctx = make_ctx(source)
        analyzer = GasOptimizationAnalyzer()
        findings = analyzer.analyze(ctx)
        custom_error = [f for f in findings if "custom error" in f.title.lower()]
        assert len(custom_error) >= 1


# ---------------------------------------------------------------------------
# Token Vulnerability
# ---------------------------------------------------------------------------


class TestTokenVulnerabilityAnalyzer:
    def test_detects_unrestricted_mint(self):
        source = """
        pragma solidity ^0.8.0;
        contract Token {
            mapping(address => uint) balances;
            function _mint(address to, uint amount) public {
                // No access control!
                balances[to] += amount;
            }
        }
        """
        ctx = make_ctx(source)
        analyzer = TokenVulnerabilityAnalyzer()
        findings = analyzer.analyze(ctx)
        assert len(findings) >= 1

    def test_detects_missing_transfer_return(self):
        source = """
        pragma solidity ^0.7.0;
        contract Token {
            mapping(address => uint) public balanceOf;
            uint public totalSupply;
            function transfer(address to, uint value) public {
                // Missing returns (bool)
                require(balanceOf[msg.sender] >= value);
                balanceOf[msg.sender] -= value;
                balanceOf[to] += value;
            }
        }
        """
        ctx = make_ctx(source)
        analyzer = TokenVulnerabilityAnalyzer()
        findings = analyzer.analyze(ctx)
        transfer_findings = [f for f in findings if "return" in f.title.lower()]
        assert len(transfer_findings) >= 1


# ---------------------------------------------------------------------------
# Governance
# ---------------------------------------------------------------------------


class TestGovernanceAnalyzer:
    def test_detects_missing_snapshot(self):
        source = """
        pragma solidity ^0.8.0;
        contract SimpleGovernance {
            mapping(address => uint) public votes;
            IERC20 public token;
            function castVote(uint proposalId) external {
                uint weight = token.balanceOf(msg.sender);  // Current balance!
                votes[proposalId] += weight;
            }
        }
        interface IERC20 {
            function balanceOf(address) external view returns (uint);
        }
        """
        ctx = make_ctx(source)
        analyzer = GovernanceAnalyzer()
        findings = analyzer.analyze(ctx)
        assert len(findings) >= 1


# ---------------------------------------------------------------------------
# Proxy Upgrade
# ---------------------------------------------------------------------------


class TestProxyUpgradeAnalyzer:
    def test_detects_unprotected_upgrade(self):
        source = """
        pragma solidity ^0.8.0;
        contract UUPSProxy {
            address implementation;
            function upgradeTo(address newImpl) public {
                // No access control!
                implementation = newImpl;
            }
            fallback() external {
                address impl = implementation;
                assembly {
                    calldatacopy(0, 0, calldatasize())
                    let result := delegatecall(gas(), impl, 0, calldatasize(), 0, 0)
                    returndatacopy(0, 0, returndatasize())
                    switch result case 0 { revert(0, returndatasize()) }
                    default { return(0, returndatasize()) }
                }
            }
        }
        """
        ctx = make_ctx(source)
        analyzer = ProxyUpgradeAnalyzer()
        findings = analyzer.analyze(ctx)
        assert len(findings) >= 1

    def test_detects_unprotected_initializer(self):
        source = """
        pragma solidity ^0.8.0;
        contract InitializableProxy {
            address public owner;
            function initialize(address _owner) public {
                // No initializer modifier!
                owner = _owner;
            }
        }
        """
        ctx = make_ctx(source)
        analyzer = ProxyUpgradeAnalyzer()
        findings = analyzer.analyze(ctx)
        assert len(findings) >= 1


# ---------------------------------------------------------------------------
# Gas Griefing
# ---------------------------------------------------------------------------


class TestGasGriefingAnalyzer:
    def test_detects_unbounded_loop(self):
        source = """
        pragma solidity ^0.8.0;
        contract Griefable {
            address[] public users;
            mapping(address => uint) public balances;

            function addUser(address user) public {
                users.push(user);
            }

            function distributeRewards(uint amount) public {
                for (uint i = 0; i < users.length; i++) {
                    balances[users[i]] += amount;
                }
            }
        }
        """
        ctx = make_ctx(source)
        analyzer = GasGriefingAnalyzer()
        findings = analyzer.analyze(ctx)
        assert len(findings) >= 1


# ---------------------------------------------------------------------------
# Front Running
# ---------------------------------------------------------------------------


class TestFrontRunningAnalyzer:
    def test_detects_approval_race_condition(self):
        source = """
        pragma solidity ^0.8.0;
        contract Token {
            mapping(address => mapping(address => uint)) public allowance;

            function approve(address spender, uint amount) public returns (bool) {
                allowance[msg.sender][spender] = amount;
                return true;
            }
        }
        """
        ctx = make_ctx(source)
        analyzer = FrontRunningAnalyzer()
        findings = analyzer.analyze(ctx)
        assert len(findings) >= 1

    def test_no_finding_with_increase_decrease_allowance(self):
        source = """
        pragma solidity ^0.8.0;
        contract Token {
            mapping(address => mapping(address => uint)) public allowance;

            function approve(address spender, uint amount) public returns (bool) {
                allowance[msg.sender][spender] = amount;
                return true;
            }

            function increaseAllowance(address spender, uint addedValue) public returns (bool) {
                allowance[msg.sender][spender] += addedValue;
                return true;
            }

            function decreaseAllowance(address spender, uint subtractedValue) public returns (bool) {
                allowance[msg.sender][spender] -= subtractedValue;
                return true;
            }
        }
        """
        ctx = make_ctx(source)
        analyzer = FrontRunningAnalyzer()
        findings = analyzer.analyze(ctx)
        race_findings = [f for f in findings if "race" in f.title.lower()]
        assert len(race_findings) == 0

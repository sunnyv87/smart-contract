"""Tests for attack simulation engine."""

from __future__ import annotations

import pytest

from auditor.models import AttackType, Chain, ContractInput, Language
from auditor.simulation.engine import AttackSimulationEngine


@pytest.fixture
def engine():
    return AttackSimulationEngine()


class TestFlashLoanSimulation:
    def test_detects_spot_price_vulnerability(self, engine):
        source = """
        pragma solidity ^0.8.0;
        interface IUniswapV2Pair {
            function getReserves() external view returns (uint112, uint112, uint32);
        }
        contract Lending {
            IUniswapV2Pair pair;
            function borrow() external {
                (uint112 r0, uint112 r1,) = pair.getReserves();
            }
        }
        """
        contract = ContractInput(name="Lending", source_code=source)
        results = engine.simulate_all(contract)
        flash_loan = next((r for r in results if r.attack_type == AttackType.FLASH_LOAN_EXPLOIT), None)
        assert flash_loan is not None
        assert flash_loan.success is True

    def test_no_vulnerability_without_price_oracle(self, engine):
        source = """
        pragma solidity ^0.8.0;
        contract SimpleStorage {
            uint public value;
            function set(uint v) public { value = v; }
        }
        """
        contract = ContractInput(name="SimpleStorage", source_code=source)
        results = engine.simulate_all(contract)
        flash_loan = next((r for r in results if r.attack_type == AttackType.FLASH_LOAN_EXPLOIT), None)
        if flash_loan:
            assert flash_loan.success is False


class TestReentrancySimulation:
    def test_detects_reentrancy(self, engine):
        source = """
        pragma solidity ^0.8.0;
        contract Bank {
            mapping(address => uint) balances;
            function withdraw(uint amount) public {
                require(balances[msg.sender] >= amount);
                msg.sender.call{value: amount}("");
                balances[msg.sender] -= amount;  // state after call
            }
        }
        """
        contract = ContractInput(name="Bank", source_code=source)
        results = engine.simulate_all(contract)
        reentrancy = next((r for r in results if r.attack_type == AttackType.REENTRANCY_ATTACK), None)
        assert reentrancy is not None

    def test_mitigated_with_reentrancy_guard(self, engine):
        source = """
        pragma solidity ^0.8.0;
        import "@openzeppelin/contracts/security/ReentrancyGuard.sol";
        contract SafeBank is ReentrancyGuard {
            mapping(address => uint) balances;
            function withdraw(uint amount) public nonReentrant {
                require(balances[msg.sender] >= amount);
                balances[msg.sender] -= amount;
                msg.sender.call{value: amount}("");
            }
        }
        """
        contract = ContractInput(name="SafeBank", source_code=source)
        results = engine.simulate_all(contract)
        reentrancy = next((r for r in results if r.attack_type == AttackType.REENTRANCY_ATTACK), None)
        if reentrancy:
            assert reentrancy.success is False


class TestSandwichSimulation:
    def test_detects_sandwich_vulnerability(self, engine):
        source = """
        pragma solidity ^0.8.0;
        interface IUniswapV2Pair {
            function getReserves() external view returns (uint112, uint112, uint32);
        }
        contract DEX {
            IUniswapV2Pair pair;
            function swap(uint amountIn) external returns (uint amountOut) {
                (uint112 r0, uint112 r1,) = pair.getReserves();
                amountOut = amountIn * uint(r1) / (uint(r0) + amountIn);
                // No amountOutMin check
            }
        }
        """
        contract = ContractInput(name="DEX", source_code=source)
        results = engine.simulate_all(contract)
        sandwich = next((r for r in results if r.attack_type == AttackType.SANDWICH_ATTACK), None)
        assert sandwich is not None
        assert sandwich.success is True

    def test_mitigated_with_slippage_protection(self, engine):
        source = """
        pragma solidity ^0.8.0;
        contract DEX {
            function swap(uint amountIn, uint amountOutMin, uint deadline) external {
                require(block.timestamp <= deadline, "Expired");
                // ... swap logic
                uint amountOut = calculateAmountOut(amountIn);
                require(amountOut >= amountOutMin, "Insufficient output");
            }
            function calculateAmountOut(uint amountIn) internal pure returns (uint) {
                return amountIn * 997 / 1000;
            }
        }
        """
        contract = ContractInput(name="DEX", source_code=source)
        results = engine.simulate_all(contract)
        sandwich = next((r for r in results if r.attack_type == AttackType.SANDWICH_ATTACK), None)
        if sandwich:
            assert sandwich.success is False


class TestGovernanceSimulation:
    def test_detects_missing_snapshot(self, engine):
        source = """
        pragma solidity ^0.8.0;
        contract SimpleGov {
            mapping(uint => uint) public voteCount;
            IERC20 public token;
            function castVote(uint proposalId) external {
                uint weight = token.balanceOf(msg.sender);
                voteCount[proposalId] += weight;
            }
        }
        interface IERC20 { function balanceOf(address) external view returns (uint); }
        """
        contract = ContractInput(name="SimpleGov", source_code=source)
        results = engine.simulate_all(contract)
        gov = next((r for r in results if r.attack_type == AttackType.GOVERNANCE_TAKEOVER), None)
        assert gov is not None
        assert gov.success is True

    def test_mitigated_with_full_protection(self, engine):
        source = """
        pragma solidity ^0.8.0;
        contract SecureGov {
            mapping(uint => uint) public voteCount;
            IVotes public token;
            TimelockController public timelock;
            uint public quorum = 4000;

            function castVote(uint proposalId, uint blockNumber) external {
                uint weight = token.getPastVotes(msg.sender, blockNumber);
                voteCount[proposalId] += weight;
            }
        }
        interface IVotes { function getPastVotes(address, uint) external view returns (uint); }
        contract TimelockController { uint public MIN_DELAY = 172800; }
        """
        contract = ContractInput(name="SecureGov", source_code=source)
        results = engine.simulate_all(contract)
        gov = next((r for r in results if r.attack_type == AttackType.GOVERNANCE_TAKEOVER), None)
        if gov:
            assert gov.success is False


class TestSimulationCompleteness:
    def test_all_simulations_have_required_fields(self, engine):
        source = """
        pragma solidity ^0.8.0;
        contract Full {
            mapping(address => uint) public balances;
            address public owner;
            function withdraw(uint amount) public {
                msg.sender.call{value: amount}("");
            }
        }
        """
        contract = ContractInput(name="Full", source_code=source)
        results = engine.simulate_all(contract)

        for result in results:
            assert result.attack_type is not None
            assert isinstance(result.success, bool)
            assert len(result.description) > 10
            assert len(result.mitigation) > 0

    def test_bridge_simulation_for_bridge_contract(self, engine):
        source = """
        pragma solidity ^0.8.0;
        contract SimpleBridge {
            mapping(bytes32 => bool) public processedMessages;
            function lzReceive(
                uint16 srcChainId,
                bytes calldata srcAddress,
                uint64 nonce,
                bytes calldata payload
            ) external {
                // No replay protection!
                _handleMessage(payload);
            }
            function _handleMessage(bytes calldata data) internal {}
        }
        """
        contract = ContractInput(name="SimpleBridge", source_code=source)
        results = engine.simulate_all(contract)
        bridge = next((r for r in results if r.attack_type == AttackType.BRIDGE_EXPLOIT), None)
        assert bridge is not None

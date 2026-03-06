"""Tests for the core auditor orchestrator."""

from __future__ import annotations

import asyncio
from pathlib import Path

import pytest

from auditor.core import SmartContractAuditor
from auditor.models import (
    AuditReport,
    Chain,
    ContractInput,
    ContractType,
    Language,
    Severity,
)


VULNERABLE_ERC20 = (Path(__file__).parent / "fixtures" / "vulnerable_erc20.sol").read_text()
VULNERABLE_DEFI = (Path(__file__).parent / "fixtures" / "vulnerable_defi.sol").read_text()


@pytest.fixture
def auditor():
    return SmartContractAuditor(
        enable_ai=False,  # Disable AI for unit tests
        enable_attack_simulation=True,
        output_dir="/tmp/test_reports",
    )


class TestSmartContractAuditor:
    def test_audit_returns_report(self, auditor):
        contract = ContractInput(
            name="TestToken",
            source_code=VULNERABLE_ERC20,
            language=Language.SOLIDITY,
            chain=Chain.ETHEREUM,
        )
        report = asyncio.run(auditor.audit(contract))
        assert isinstance(report, AuditReport)
        assert report.report_id.startswith("SAR-")
        assert report.contract_name == "TestToken"

    def test_audit_finds_vulnerabilities(self, auditor):
        contract = ContractInput(
            name="VulnerableToken",
            source_code=VULNERABLE_ERC20,
        )
        report = asyncio.run(auditor.audit(contract))
        total = sum(report.vulnerability_count.values())
        assert total >= 3, f"Expected at least 3 vulnerabilities, got {total}"

    def test_audit_finds_critical_vulnerabilities(self, auditor):
        contract = ContractInput(
            name="VulnerableToken",
            source_code=VULNERABLE_ERC20,
        )
        report = asyncio.run(auditor.audit(contract))
        critical = report.vulnerability_count.get("critical", 0)
        assert critical >= 1, f"Expected at least 1 critical vulnerability, got {critical}"

    def test_audit_defi_contract(self, auditor):
        contract = ContractInput(
            name="VulnerableLending",
            source_code=VULNERABLE_DEFI,
            chain=Chain.ETHEREUM,
        )
        report = asyncio.run(auditor.audit(contract))
        assert sum(report.vulnerability_count.values()) >= 2

    def test_risk_score_is_computed(self, auditor):
        contract = ContractInput(
            name="VulnerableToken",
            source_code=VULNERABLE_ERC20,
        )
        report = asyncio.run(auditor.audit(contract))
        assert 0.0 <= report.risk_score.overall <= 100.0
        assert report.risk_score.label in [
            "Low Risk", "Medium Risk", "High Risk", "Critical Risk"
        ]

    def test_vulnerable_contract_has_low_risk_score(self, auditor):
        contract = ContractInput(
            name="VulnerableToken",
            source_code=VULNERABLE_ERC20,
        )
        report = asyncio.run(auditor.audit(contract))
        # Vulnerable contract should have a low security score
        assert report.risk_score.security < 80, (
            f"Expected security < 80 for vulnerable contract, got {report.risk_score.security}"
        )

    def test_safe_contract_has_high_risk_score(self, auditor):
        safe_source = """
        pragma solidity ^0.8.20;
        import "@openzeppelin/contracts/token/ERC20/ERC20.sol";
        import "@openzeppelin/contracts/access/Ownable.sol";
        import "@openzeppelin/contracts/security/ReentrancyGuard.sol";

        contract SafeToken is ERC20, Ownable, ReentrancyGuard {
            constructor() ERC20("SafeToken", "ST") Ownable(msg.sender) {
                _mint(msg.sender, 1_000_000 * 10**18);
            }

            function mint(address to, uint256 amount) external onlyOwner {
                _mint(to, amount);
            }

            function withdraw(uint256 amount) external nonReentrant {
                require(balanceOf(msg.sender) >= amount, "Insufficient balance");
                _burn(msg.sender, amount);
            }
        }
        """
        contract = ContractInput(name="SafeToken", source_code=safe_source)
        report = asyncio.run(auditor.audit(contract))
        # Safe contract should have fewer vulnerabilities
        critical = report.vulnerability_count.get("critical", 0)
        assert critical == 0, f"Expected 0 critical, got {critical}"

    def test_attack_simulations_are_run(self, auditor):
        contract = ContractInput(
            name="VulnerableLending",
            source_code=VULNERABLE_DEFI,
        )
        report = asyncio.run(auditor.audit(contract))
        assert len(report.attack_simulations) > 0

    def test_gas_optimizations_found(self, auditor):
        source_with_gas_waste = """
        pragma solidity ^0.8.0;
        contract GasWaste {
            uint[] public data;
            function processAll() public {
                for (uint i = 0; i < data.length; i++) {
                    data[i] = data[i] * 2;
                }
            }
        }
        """
        contract = ContractInput(name="GasWaste", source_code=source_with_gas_waste)
        report = asyncio.run(auditor.audit(contract))
        assert len(report.gas_optimizations) > 0

    def test_lines_of_code_counted(self, auditor):
        contract = ContractInput(
            name="VulnerableToken",
            source_code=VULNERABLE_ERC20,
        )
        report = asyncio.run(auditor.audit(contract))
        assert report.lines_of_code > 10

    def test_audit_sync_wrapper(self, auditor):
        contract = ContractInput(
            name="TestContract",
            source_code="pragma solidity ^0.8.0; contract T {}",
        )
        report = auditor.audit_sync(contract)
        assert isinstance(report, AuditReport)

    def test_report_id_is_unique(self, auditor):
        contract = ContractInput(
            name="TestContract",
            source_code="pragma solidity ^0.8.0; contract T {}",
        )
        r1 = asyncio.run(auditor.audit(contract))
        r2 = asyncio.run(auditor.audit(contract))
        assert r1.report_id != r2.report_id


class TestAutoDetection:
    def test_detects_vyper_language(self):
        source = """
        # @version 0.3.7
        @external
        @view
        def greet() -> String[100]:
            return "Hello"
        """
        from auditor.chains.detector import LanguageDetector
        detector = LanguageDetector()
        lang = detector.detect(source)
        assert lang == Language.VYPER

    def test_detects_solidity_language(self):
        source = """
        pragma solidity ^0.8.0;
        contract Hello {}
        """
        from auditor.chains.detector import LanguageDetector
        detector = LanguageDetector()
        lang = detector.detect(source)
        assert lang == Language.SOLIDITY

    def test_detects_erc20_contract_type(self):
        source = """
        pragma solidity ^0.8.0;
        contract Token {
            mapping(address => uint) public balanceOf;
            uint public totalSupply;
            function transfer(address to, uint value) public returns (bool) { return true; }
            function transferFrom(address from, address to, uint value) public returns (bool) { return true; }
            function approve(address spender, uint value) public returns (bool) { return true; }
            uint public allowance;
        }
        """
        from auditor.chains.detector import ContractTypeDetector
        from auditor.models import Language
        detector = ContractTypeDetector()
        ct = detector.detect(source, Language.SOLIDITY)
        assert ct == ContractType.ERC20

    def test_detects_governance_contract(self):
        source = """
        pragma solidity ^0.8.0;
        contract GovernorContract {
            struct Proposal { uint id; uint votes; bool executed; }
            mapping(uint => Proposal) public proposals;
            function castVote(uint proposalId) external { }
            function executeProposal(uint proposalId) external { }
            uint public quorum = 1000;
        }
        """
        from auditor.chains.detector import ContractTypeDetector
        from auditor.models import Language
        detector = ContractTypeDetector()
        ct = detector.detect(source, Language.SOLIDITY)
        assert ct == ContractType.DAO_GOVERNANCE


class TestRiskScoring:
    def test_critical_vulns_reduce_score_significantly(self):
        auditor = SmartContractAuditor(enable_ai=False, enable_attack_simulation=False)

        # Contract with many critical issues
        many_critical = """
        pragma solidity ^0.6.0;
        contract Vuln {
            mapping(address => uint) public balanceOf;
            uint public totalSupply;
            address public owner;
            function withdraw(uint amount) public {
                require(balanceOf[msg.sender] >= amount);
                msg.sender.call{value: amount}("");
                balanceOf[msg.sender] -= amount;
            }
            function mint(address to, uint amount) public {
                totalSupply = totalSupply + amount;
                balanceOf[to] = balanceOf[to] + amount;
            }
        }
        """
        report = asyncio.run(auditor.audit(ContractInput(name="Vuln", source_code=many_critical)))
        assert report.risk_score.security <= 75

    def test_empty_contract_has_neutral_score(self):
        auditor = SmartContractAuditor(enable_ai=False, enable_attack_simulation=False)
        report = asyncio.run(auditor.audit(ContractInput(
            name="Empty",
            source_code="pragma solidity ^0.8.0; contract Empty {}",
        )))
        assert report.risk_score.overall >= 70

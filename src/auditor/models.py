"""Core data models for the Smart Contract Security Auditor."""

from __future__ import annotations

from datetime import datetime
from enum import Enum
from typing import Any

from pydantic import BaseModel, Field


# ---------------------------------------------------------------------------
# Enumerations
# ---------------------------------------------------------------------------


class Severity(str, Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFORMATIONAL = "informational"


class Chain(str, Enum):
    ETHEREUM = "ethereum"
    BNB = "bnb"
    POLYGON = "polygon"
    ARBITRUM = "arbitrum"
    OPTIMISM = "optimism"
    AVALANCHE = "avalanche"
    SOLANA = "solana"
    COSMOS = "cosmos"
    HYPERLEDGER = "hyperledger"


class Language(str, Enum):
    SOLIDITY = "solidity"
    VYPER = "vyper"
    RUST = "rust"
    MOVE = "move"
    GO = "go"


class ContractType(str, Enum):
    ERC20 = "erc20"
    ERC721 = "erc721"
    ERC1155 = "erc1155"
    ERC777 = "erc777"
    ERC4626 = "erc4626"
    DEFI_LENDING = "defi_lending"
    DEFI_DEX = "defi_dex"
    DEFI_YIELD = "defi_yield"
    DAO_GOVERNANCE = "dao_governance"
    NFT_MARKETPLACE = "nft_marketplace"
    CROSS_CHAIN_BRIDGE = "cross_chain_bridge"
    STABLECOIN = "stablecoin"
    UPGRADEABLE_PROXY = "upgradeable_proxy"
    SMART_WALLET = "smart_wallet"
    GAMING = "gaming"
    INSURANCE = "insurance"
    UNKNOWN = "unknown"


class VulnerabilityCategory(str, Enum):
    REENTRANCY = "reentrancy"
    INTEGER_OVERFLOW = "integer_overflow"
    ACCESS_CONTROL = "access_control"
    FLASH_LOAN = "flash_loan"
    ORACLE_MANIPULATION = "oracle_manipulation"
    DELEGATECALL = "delegatecall"
    SELFDESTRUCT = "selfdestruct"
    STORAGE_COLLISION = "storage_collision"
    TIMESTAMP_DEPENDENCY = "timestamp_dependency"
    FRONT_RUNNING = "front_running"
    GAS_GRIEFING = "gas_griefing"
    LOGIC_ERROR = "logic_error"
    SIGNATURE_REPLAY = "signature_replay"
    PRICE_MANIPULATION = "price_manipulation"
    GOVERNANCE_ATTACK = "governance_attack"
    BRIDGE_VULNERABILITY = "bridge_vulnerability"
    UPGRADE_VULNERABILITY = "upgrade_vulnerability"
    TOKEN_VULNERABILITY = "token_vulnerability"
    ECONOMIC_ATTACK = "economic_attack"
    CODE_QUALITY = "code_quality"
    GAS_OPTIMIZATION = "gas_optimization"
    COMPLIANCE = "compliance"


class AttackType(str, Enum):
    FLASH_LOAN_EXPLOIT = "flash_loan_exploit"
    PRICE_MANIPULATION = "price_manipulation"
    GOVERNANCE_TAKEOVER = "governance_takeover"
    REENTRANCY_ATTACK = "reentrancy_attack"
    SANDWICH_ATTACK = "sandwich_attack"
    ORACLE_MANIPULATION = "oracle_manipulation"
    BRIDGE_EXPLOIT = "bridge_exploit"
    UPGRADE_EXPLOIT = "upgrade_exploit"


# ---------------------------------------------------------------------------
# Core Finding Models
# ---------------------------------------------------------------------------


class CodeLocation(BaseModel):
    file: str = ""
    line_start: int = 0
    line_end: int = 0
    column_start: int = 0
    column_end: int = 0
    snippet: str = ""


class Vulnerability(BaseModel):
    id: str
    title: str
    description: str
    severity: Severity
    category: VulnerabilityCategory
    location: CodeLocation = Field(default_factory=CodeLocation)
    impact: str = ""
    recommendation: str = ""
    references: list[str] = Field(default_factory=list)
    exploit_scenario: str = ""
    confidence: float = Field(ge=0.0, le=1.0, default=1.0)
    cwe_id: str = ""
    swc_id: str = ""


class GasOptimization(BaseModel):
    id: str
    title: str
    description: str
    location: CodeLocation = Field(default_factory=CodeLocation)
    estimated_savings: str = ""
    recommendation: str = ""


class AttackSimulationResult(BaseModel):
    attack_type: AttackType
    success: bool
    description: str
    steps: list[str] = Field(default_factory=list)
    estimated_profit: str = ""
    prerequisites: list[str] = Field(default_factory=list)
    mitigation: str = ""


class AIInsight(BaseModel):
    category: str
    finding: str
    confidence: float = Field(ge=0.0, le=1.0)
    recommendation: str = ""
    code_suggestion: str = ""


# ---------------------------------------------------------------------------
# Contract Input / Output Models
# ---------------------------------------------------------------------------


class ContractInput(BaseModel):
    name: str = "UnknownContract"
    source_code: str
    language: Language = Language.SOLIDITY
    chain: Chain = Chain.ETHEREUM
    contract_type: ContractType = ContractType.UNKNOWN
    compiler_version: str = ""
    address: str = ""
    abi: list[dict[str, Any]] = Field(default_factory=list)
    constructor_args: dict[str, Any] = Field(default_factory=dict)
    additional_files: dict[str, str] = Field(default_factory=dict)


class RiskScore(BaseModel):
    overall: float = Field(ge=0.0, le=100.0)
    security: float = Field(ge=0.0, le=100.0)
    code_quality: float = Field(ge=0.0, le=100.0)
    gas_efficiency: float = Field(ge=0.0, le=100.0)
    upgrade_safety: float = Field(ge=0.0, le=100.0)
    label: str = ""

    def compute_label(self) -> str:
        if self.overall >= 80:
            return "Low Risk"
        elif self.overall >= 60:
            return "Medium Risk"
        elif self.overall >= 40:
            return "High Risk"
        else:
            return "Critical Risk"


class ComplianceResult(BaseModel):
    standard: str
    compliant: bool
    violations: list[str] = Field(default_factory=list)
    notes: str = ""


class AuditReport(BaseModel):
    report_id: str
    contract_name: str
    contract_address: str = ""
    chain: Chain
    language: Language
    contract_type: ContractType
    audited_at: datetime = Field(default_factory=datetime.utcnow)
    auditor_version: str = "1.0.0"

    # Summary
    risk_score: RiskScore
    vulnerability_count: dict[str, int] = Field(default_factory=dict)

    # Findings
    vulnerabilities: list[Vulnerability] = Field(default_factory=list)
    gas_optimizations: list[GasOptimization] = Field(default_factory=list)
    attack_simulations: list[AttackSimulationResult] = Field(default_factory=list)
    ai_insights: list[AIInsight] = Field(default_factory=list)
    compliance_results: list[ComplianceResult] = Field(default_factory=list)

    # Metadata
    lines_of_code: int = 0
    analysis_duration_seconds: float = 0.0
    functions_analyzed: int = 0
    contracts_analyzed: int = 0

    def summary(self) -> dict[str, Any]:
        return {
            "report_id": self.report_id,
            "contract_name": self.contract_name,
            "chain": self.chain.value,
            "risk_score": self.risk_score.overall,
            "risk_label": self.risk_score.label,
            "total_vulnerabilities": sum(self.vulnerability_count.values()),
            "vulnerability_breakdown": self.vulnerability_count,
            "gas_optimizations": len(self.gas_optimizations),
            "attack_simulations": len(self.attack_simulations),
            "audited_at": self.audited_at.isoformat(),
        }

"""Contract type and chain auto-detection."""

from __future__ import annotations

import re

from auditor.models import Chain, ContractType, Language


class ContractTypeDetector:
    """Automatically detects contract type from source code."""

    def detect(self, source: str, language: Language) -> ContractType:
        """Detect the primary contract type from source code."""
        source_lower = source.lower()

        # Priority order: more specific types first
        if self._is_bridge(source, source_lower):
            return ContractType.CROSS_CHAIN_BRIDGE
        if self._is_upgradeable_proxy(source, source_lower):
            return ContractType.UPGRADEABLE_PROXY
        if self._is_governance(source, source_lower):
            return ContractType.DAO_GOVERNANCE
        if self._is_smart_wallet(source, source_lower):
            return ContractType.SMART_WALLET
        if self._is_nft_marketplace(source, source_lower):
            return ContractType.NFT_MARKETPLACE
        if self._is_insurance(source, source_lower):
            return ContractType.INSURANCE
        if self._is_gaming(source, source_lower):
            return ContractType.GAMING
        if self._is_stablecoin(source, source_lower):
            return ContractType.STABLECOIN
        if self._is_defi_lending(source, source_lower):
            return ContractType.DEFI_LENDING
        if self._is_defi_dex(source, source_lower):
            return ContractType.DEFI_DEX
        if self._is_defi_yield(source, source_lower):
            return ContractType.DEFI_YIELD
        if self._is_erc4626(source, source_lower):
            return ContractType.ERC4626
        if self._is_erc1155(source, source_lower):
            return ContractType.ERC1155
        if self._is_erc777(source, source_lower):
            return ContractType.ERC777
        if self._is_erc721(source, source_lower):
            return ContractType.ERC721
        if self._is_erc20(source, source_lower):
            return ContractType.ERC20

        return ContractType.UNKNOWN

    def _is_erc20(self, source: str, lower: str) -> bool:
        signals = [
            "totalsupply" in lower,
            "balanceof" in lower,
            "transfer(" in lower,
            "transferfrom(" in lower,
            "allowance" in lower,
            "ierc20" in lower or "erc20" in lower,
        ]
        return sum(signals) >= 3

    def _is_erc721(self, source: str, lower: str) -> bool:
        return (
            "ierc721" in lower
            or "erc721" in lower
            or ("tokenid" in lower and "ownerof" in lower)
            or "nft" in lower
        )

    def _is_erc1155(self, source: str, lower: str) -> bool:
        return "ierc1155" in lower or "erc1155" in lower or "safebatchtransfer" in lower

    def _is_erc777(self, source: str, lower: str) -> bool:
        return "ierc777" in lower or "erc777" in lower or "tokensholder" in lower

    def _is_erc4626(self, source: str, lower: str) -> bool:
        return (
            "ierc4626" in lower
            or "erc4626" in lower
            or ("deposit(" in lower and "withdraw(" in lower and "assets" in lower)
        )

    def _is_defi_lending(self, source: str, lower: str) -> bool:
        signals = [
            "borrow" in lower,
            "collateral" in lower,
            "liquidat" in lower,
            "healthfactor" in lower,
            "collateralratio" in lower,
        ]
        return sum(signals) >= 2

    def _is_defi_dex(self, source: str, lower: str) -> bool:
        return (
            "getreserves" in lower
            or "swap(" in lower
            or ("reserve0" in lower and "reserve1" in lower)
            or "iuniswap" in lower
            or "amm" in lower
        )

    def _is_defi_yield(self, source: str, lower: str) -> bool:
        return (
            ("stake" in lower or "yield" in lower or "harvest" in lower)
            and ("reward" in lower or "earn" in lower)
        )

    def _is_governance(self, source: str, lower: str) -> bool:
        return (
            "igovernor" in lower
            or "governor" in lower
            or ("proposal" in lower and "vote" in lower)
            or "timelockcontroller" in lower
        )

    def _is_nft_marketplace(self, source: str, lower: str) -> bool:
        return (
            ("listing" in lower or "createorder" in lower or "fillorder" in lower)
            and ("nft" in lower or "erc721" in lower or "erc1155" in lower)
        )

    def _is_bridge(self, source: str, lower: str) -> bool:
        return (
            "crosschain" in lower
            or "lzreceive" in lower
            or "layerzero" in lower
            or "wormhole" in lower
            or ("sendmessage" in lower and "receivemessage" in lower)
        )

    def _is_stablecoin(self, source: str, lower: str) -> bool:
        return (
            ("peg" in lower or "collateral" in lower)
            and ("stable" in lower or "usdc" in lower or "dai" in lower or "mint" in lower)
        )

    def _is_upgradeable_proxy(self, source: str, lower: str) -> bool:
        return (
            "upgradeto" in lower
            or "uupsupgradeable" in lower
            or "transparentupgradeable" in lower
            or ("delegatecall" in lower and "implementation" in lower)
        )

    def _is_smart_wallet(self, source: str, lower: str) -> bool:
        return (
            "gnosis" in lower
            or "multisig" in lower
            or "guardian" in lower
            or ("execTransaction" in source or "exec_transaction" in lower)
        )

    def _is_insurance(self, source: str, lower: str) -> bool:
        return (
            ("insurance" in lower or "coverage" in lower)
            and ("claim" in lower or "payout" in lower)
        )

    def _is_gaming(self, source: str, lower: str) -> bool:
        return (
            "gamefi" in lower
            or ("rng" in lower or "random" in lower)
            and ("reward" in lower or "item" in lower or "player" in lower)
        )


class LanguageDetector:
    """Detects smart contract programming language from source code."""

    def detect(self, source: str, filename: str = "") -> Language:
        """Detect language from source code content and optional filename."""
        ext = filename.rsplit(".", 1)[-1].lower() if "." in filename else ""

        if ext == "sol":
            return Language.SOLIDITY
        if ext == "vy" or ext == "vyper":
            return Language.VYPER
        if ext == "rs":
            return Language.RUST
        if ext == "move":
            return Language.MOVE
        if ext == "go":
            return Language.GO

        # Content-based detection
        if re.search(r"pragma\s+solidity|contract\s+\w+|mapping\s*\(", source):
            return Language.SOLIDITY
        if re.search(r"#\s*@version|@external|@internal|@view\s+def", source):
            return Language.VYPER
        if re.search(r"use\s+anchor_lang|use\s+solana_program|#\[program\]", source):
            return Language.RUST
        if re.search(r"module\s+\w+::|fun\s+\w+.*acquires|use\s+aptos_framework", source):
            return Language.MOVE
        if re.search(r"func\s+\(.*\)\s+\w+|package\s+chaincode", source):
            return Language.GO

        return Language.SOLIDITY  # Default


class ChainDetector:
    """Detects likely blockchain from contract code patterns."""

    def detect(self, source: str, language: Language) -> Chain:
        """Detect likely chain from contract patterns."""
        source_lower = source.lower()

        if language == Language.RUST:
            return Chain.SOLANA
        if language == Language.MOVE:
            return Chain.ETHEREUM  # Could be Aptos/Sui
        if language == Language.GO:
            return Chain.HYPERLEDGER

        # EVM chain detection from import patterns
        if "arbitrum" in source_lower or "iarbsys" in source_lower:
            return Chain.ARBITRUM
        if "optimism" in source_lower or "icrossdomain" in source_lower:
            return Chain.OPTIMISM
        if "polygon" in source_lower or "ichildchain" in source_lower:
            return Chain.POLYGON
        if "avax" in source_lower or "avalanche" in source_lower:
            return Chain.AVALANCHE
        if "bsc" in source_lower or "ibep20" in source_lower:
            return Chain.BNB

        return Chain.ETHEREUM  # Default for Solidity/Vyper

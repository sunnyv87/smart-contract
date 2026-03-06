"""Analyzer registry – central place to manage all detectors."""

from __future__ import annotations

from auditor.analyzers.base import AnalysisContext, BaseAnalyzer, BaseGasAnalyzer


class AnalyzerRegistry:
    """Holds all registered vulnerability and gas analyzers."""

    def __init__(self) -> None:
        self._vuln_analyzers: list[BaseAnalyzer] = []
        self._gas_analyzers: list[BaseGasAnalyzer] = []

    def register(self, analyzer: BaseAnalyzer | BaseGasAnalyzer) -> None:
        if isinstance(analyzer, BaseGasAnalyzer):
            self._gas_analyzers.append(analyzer)
        else:
            self._vuln_analyzers.append(analyzer)

    def run_all(self, ctx: AnalysisContext):
        from auditor.models import GasOptimization, Vulnerability

        vulnerabilities: list[Vulnerability] = []
        gas_opts: list[GasOptimization] = []

        for analyzer in self._vuln_analyzers:
            if analyzer.supports(ctx):
                findings = analyzer.analyze(ctx)
                vulnerabilities.extend(findings)

        for analyzer in self._gas_analyzers:
            findings = analyzer.analyze(ctx)
            gas_opts.extend(findings)

        return vulnerabilities, gas_opts

    @classmethod
    def default(cls) -> "AnalyzerRegistry":
        """Build and return a registry pre-loaded with all built-in analyzers."""
        from auditor.analyzers.solidity import (
            AccessControlAnalyzer,
            ApprovalRaceConditionAnalyzer,
            ArithmeticAnalyzer,
            CrossFunctionReentrancyAnalyzer,
            DelegatecallAnalyzer,
            DosGasLimitAnalyzer,
            FlashLoanAnalyzer,
            FrontRunningAnalyzer,
            GasGriefingAnalyzer,
            GasOptimizationAnalyzer,
            GovernanceAnalyzer,
            NFTMarketplaceAnalyzer,
            OracleManipulationAnalyzer,
            ProxyUpgradeAnalyzer,
            ReentrancyAnalyzer,
            SelfdestuctAnalyzer,
            SignatureReplayAnalyzer,
            StorageCollisionAnalyzer,
            TimestampDependencyAnalyzer,
            TokenVulnerabilityAnalyzer,
            TxOriginAnalyzer,
            UncheckedReturnAnalyzer,
            UnprotectedInitializerAnalyzer,
            WeakRandomnessAnalyzer,
        )
        from auditor.analyzers.vyper import VyperAnalyzer
        from auditor.analyzers.rust import RustAnalyzer
        from auditor.analyzers.move import MoveAnalyzer
        from auditor.analyzers.crosschain import CrossChainBridgeAnalyzer
        from auditor.analyzers.economic import EconomicAttackAnalyzer

        registry = cls()

        # Solidity / EVM analyzers
        for Cls in [
            ReentrancyAnalyzer,
            CrossFunctionReentrancyAnalyzer,
            ArithmeticAnalyzer,
            AccessControlAnalyzer,
            FlashLoanAnalyzer,
            OracleManipulationAnalyzer,
            DelegatecallAnalyzer,
            SelfdestuctAnalyzer,
            StorageCollisionAnalyzer,
            TimestampDependencyAnalyzer,
            FrontRunningAnalyzer,
            GasGriefingAnalyzer,
            TokenVulnerabilityAnalyzer,
            ApprovalRaceConditionAnalyzer,
            SignatureReplayAnalyzer,
            GovernanceAnalyzer,
            NFTMarketplaceAnalyzer,
            ProxyUpgradeAnalyzer,
            WeakRandomnessAnalyzer,
            TxOriginAnalyzer,
            UncheckedReturnAnalyzer,
            UnprotectedInitializerAnalyzer,
            DosGasLimitAnalyzer,
        ]:
            registry.register(Cls())

        # Gas optimizer
        registry.register(GasOptimizationAnalyzer())

        # Multi-language analyzers
        registry.register(VyperAnalyzer())
        registry.register(RustAnalyzer())
        registry.register(MoveAnalyzer())

        # Cross-cutting analyzers
        registry.register(CrossChainBridgeAnalyzer())
        registry.register(EconomicAttackAnalyzer())

        return registry

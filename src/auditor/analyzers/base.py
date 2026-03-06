"""Base analyzer interface and analysis context."""

from __future__ import annotations

import re
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from auditor.models import ContractInput, GasOptimization, Vulnerability


@dataclass
class AnalysisContext:
    """Shared context passed to every analyzer."""

    contract: "ContractInput"
    lines: list[str] = field(default_factory=list)
    # Pre-parsed structures (populated by language-specific parsers)
    functions: list[dict] = field(default_factory=list)
    state_variables: list[dict] = field(default_factory=list)
    modifiers: list[dict] = field(default_factory=list)
    events: list[dict] = field(default_factory=list)
    imports: list[str] = field(default_factory=list)

    def __post_init__(self) -> None:
        self.lines = self.contract.source_code.splitlines()

    def find_pattern(self, pattern: str, flags: int = re.MULTILINE) -> list[re.Match]:
        return list(re.finditer(pattern, self.contract.source_code, flags))

    def line_at(self, lineno: int) -> str:
        if 1 <= lineno <= len(self.lines):
            return self.lines[lineno - 1]
        return ""

    def get_snippet(self, line_start: int, line_end: int, context: int = 2) -> str:
        start = max(0, line_start - context - 1)
        end = min(len(self.lines), line_end + context)
        return "\n".join(
            f"{i + 1:4d} | {ln}" for i, ln in enumerate(self.lines[start:end], start=start)
        )


class BaseAnalyzer(ABC):
    """Abstract base class for all vulnerability analyzers."""

    #: Human-readable name for this analyzer
    name: str = "BaseAnalyzer"
    #: Short description
    description: str = ""
    #: Which languages this analyzer supports (empty = all)
    supported_languages: list[str] = []

    @abstractmethod
    def analyze(self, ctx: AnalysisContext) -> list["Vulnerability"]:
        """Run analysis and return findings."""

    def supports(self, ctx: AnalysisContext) -> bool:
        """Return True if this analyzer applies to the given context."""
        if not self.supported_languages:
            return True
        return ctx.contract.language.value in self.supported_languages


class BaseGasAnalyzer(ABC):
    """Abstract base class for gas-optimization analyzers."""

    name: str = "BaseGasAnalyzer"
    description: str = ""

    @abstractmethod
    def analyze(self, ctx: AnalysisContext) -> list["GasOptimization"]:
        """Return gas optimization suggestions."""

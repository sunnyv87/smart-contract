"""Tests for report generation."""

from __future__ import annotations

import json
import asyncio
from pathlib import Path

import pytest

from auditor.core import SmartContractAuditor
from auditor.models import AuditReport, Chain, ContractInput, Language
from auditor.report.generator import ReportGenerator


VULNERABLE_ERC20 = (Path(__file__).parent / "fixtures" / "vulnerable_erc20.sol").read_text()


@pytest.fixture
def report(tmp_path) -> AuditReport:
    auditor = SmartContractAuditor(
        enable_ai=False,
        enable_attack_simulation=True,
        output_dir=str(tmp_path),
    )
    contract = ContractInput(
        name="VulnerableToken",
        source_code=VULNERABLE_ERC20,
    )
    return asyncio.run(auditor.audit(contract))


@pytest.fixture
def gen(tmp_path) -> ReportGenerator:
    return ReportGenerator(output_dir=str(tmp_path))


class TestReportGenerator:
    def test_json_report_is_valid(self, report, gen):
        path = gen.generate_json(report)
        assert Path(path).exists()
        data = json.loads(Path(path).read_text())
        assert "report_id" in data
        assert "vulnerabilities" in data
        assert "risk_score" in data

    def test_markdown_report_contains_key_sections(self, report, gen):
        path = gen.generate_markdown(report)
        content = Path(path).read_text()
        assert "# Smart Contract Security Audit Report" in content
        assert "Risk Assessment" in content
        assert "Vulnerability Summary" in content

    def test_html_report_is_valid(self, report, gen):
        path = gen.generate_html(report)
        content = Path(path).read_text()
        assert "<!DOCTYPE html>" in content
        assert "Smart Contract Security Audit" in content
        assert report.contract_name in content

    def test_compliance_report_generated(self, report, gen):
        path = gen.generate_compliance_markdown(report)
        content = Path(path).read_text()
        assert "Compliance Report" in content
        assert "OWASP" in content

    def test_generate_all_returns_all_paths(self, report, gen):
        paths = gen.generate_all(report)
        assert "json" in paths
        assert "markdown" in paths
        assert "html" in paths
        assert "compliance" in paths
        for path in paths.values():
            assert Path(path).exists()

    def test_report_includes_vulnerability_details(self, report, gen):
        path = gen.generate_markdown(report)
        content = Path(path).read_text()
        # Should have severity labels (report uses title case)
        content_upper = content.upper()
        assert "CRITICAL" in content_upper or "HIGH" in content_upper

    def test_text_summary_has_counts(self, report, gen, capsys):
        gen.print_summary(report)
        captured = capsys.readouterr()
        assert "VULNERABILITIES" in captured.out
        assert "RISK SCORE" in captured.out


class TestReportData:
    def test_report_summary_method(self, report):
        summary = report.summary()
        assert "report_id" in summary
        assert "contract_name" in summary
        assert "risk_score" in summary
        assert "total_vulnerabilities" in summary
        assert summary["contract_name"] == "VulnerableToken"

    def test_vulnerability_count_sums_correctly(self, report):
        total_from_count = sum(report.vulnerability_count.values())
        total_from_list = len(report.vulnerabilities)
        assert total_from_count == total_from_list

    def test_vulnerabilities_sorted_by_severity(self, report):
        from auditor.models import Severity
        severity_order = list(Severity)
        prev_idx = -1
        for v in report.vulnerabilities:
            idx = severity_order.index(v.severity)
            assert idx >= prev_idx, f"Vulnerabilities not sorted: {v.severity} after {severity_order[prev_idx]}"
            prev_idx = idx

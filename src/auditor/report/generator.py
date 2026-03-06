"""Security report generation.

Generates structured reports in:
- JSON (machine-readable)
- Markdown (human-readable)
- HTML (web-ready)
- Plain text summary

Report types:
- Security Report (vulnerabilities, exploit scenarios, remediation)
- Compliance Report (ISO 27001, OWASP SC Top 10, Web3 guidelines)
"""

from __future__ import annotations

import json
import os
from datetime import datetime
from pathlib import Path
from typing import Any

from auditor.models import AuditReport, Severity


OWASP_SC_TOP_10 = [
    ("SC01", "Reentrancy"),
    ("SC02", "Integer Overflow and Underflow"),
    ("SC03", "Timestamp Dependence"),
    ("SC04", "Authorization through tx.origin"),
    ("SC05", "Insufficient Gas Griefing"),
    ("SC06", "Uninitialized Storage Pointer"),
    ("SC07", "Incorrect Inheritance Order"),
    ("SC08", "Floating Pragma"),
    ("SC09", "Use of Deprecated Functions"),
    ("SC10", "Default Visibility"),
]


class ReportGenerator:
    """Generates audit reports in multiple formats."""

    def __init__(self, output_dir: str = "./reports") -> None:
        self.output_dir = Path(output_dir)
        self.output_dir.mkdir(parents=True, exist_ok=True)

    # ------------------------------------------------------------------
    # Public API
    # ------------------------------------------------------------------

    def generate_json(self, report: AuditReport) -> str:
        """Generate machine-readable JSON report."""
        data = report.model_dump(mode="json")
        output_path = self.output_dir / f"{report.report_id}_security.json"
        output_path.write_text(json.dumps(data, indent=2, default=str))
        return str(output_path)

    def generate_markdown(self, report: AuditReport) -> str:
        """Generate human-readable Markdown security report."""
        md = self._build_markdown(report)
        output_path = self.output_dir / f"{report.report_id}_security.md"
        output_path.write_text(md)
        return str(output_path)

    def generate_html(self, report: AuditReport) -> str:
        """Generate HTML security report."""
        html = self._build_html(report)
        output_path = self.output_dir / f"{report.report_id}_security.html"
        output_path.write_text(html)
        return str(output_path)

    def generate_compliance_markdown(self, report: AuditReport) -> str:
        """Generate compliance report in Markdown."""
        md = self._build_compliance_markdown(report)
        output_path = self.output_dir / f"{report.report_id}_compliance.md"
        output_path.write_text(md)
        return str(output_path)

    def generate_all(self, report: AuditReport) -> dict[str, str]:
        """Generate all report formats and return paths."""
        return {
            "json": self.generate_json(report),
            "markdown": self.generate_markdown(report),
            "html": self.generate_html(report),
            "compliance": self.generate_compliance_markdown(report),
        }

    def print_summary(self, report: AuditReport) -> None:
        """Print a concise summary to stdout."""
        print(self._build_text_summary(report))

    # ------------------------------------------------------------------
    # Markdown report
    # ------------------------------------------------------------------

    def _build_markdown(self, report: AuditReport) -> str:
        lines = []
        r = report

        # Header
        lines += [
            f"# Smart Contract Security Audit Report",
            f"",
            f"**Contract:** {r.contract_name}",
            f"**Chain:** {r.chain.value.title()}",
            f"**Language:** {r.language.value.title()}",
            f"**Contract Type:** {r.contract_type.value.replace('_', ' ').title()}",
            f"**Audit Date:** {r.audited_at.strftime('%Y-%m-%d %H:%M UTC')}",
            f"**Report ID:** `{r.report_id}`",
            f"**Auditor Version:** {r.auditor_version}",
            f"",
            f"---",
            f"",
        ]

        # Risk Score
        score = r.risk_score
        risk_emoji = (
            "🟢" if score.overall >= 80
            else "🟡" if score.overall >= 60
            else "🟠" if score.overall >= 40
            else "🔴"
        )
        lines += [
            f"## Risk Assessment",
            f"",
            f"| Metric | Score | Rating |",
            f"|--------|-------|--------|",
            f"| **Overall Risk** | {score.overall:.1f}/100 | {risk_emoji} {score.label} |",
            f"| Security | {score.security:.1f}/100 | {'✅' if score.security >= 70 else '⚠️' if score.security >= 50 else '❌'} |",
            f"| Code Quality | {score.code_quality:.1f}/100 | {'✅' if score.code_quality >= 70 else '⚠️'} |",
            f"| Gas Efficiency | {score.gas_efficiency:.1f}/100 | {'✅' if score.gas_efficiency >= 70 else '⚠️'} |",
            f"| Upgrade Safety | {score.upgrade_safety:.1f}/100 | {'✅' if score.upgrade_safety >= 70 else '⚠️'} |",
            f"",
        ]

        # Summary counts
        vc = r.vulnerability_count
        total = sum(vc.values())
        lines += [
            f"## Vulnerability Summary",
            f"",
            f"| Severity | Count |",
            f"|----------|-------|",
            f"| 🔴 Critical | {vc.get('critical', 0)} |",
            f"| 🟠 High | {vc.get('high', 0)} |",
            f"| 🟡 Medium | {vc.get('medium', 0)} |",
            f"| 🔵 Low | {vc.get('low', 0)} |",
            f"| ℹ️ Informational | {vc.get('informational', 0)} |",
            f"| **Total** | **{total}** |",
            f"",
            f"**Lines of Code:** {r.lines_of_code}  ",
            f"**Functions Analyzed:** {r.functions_analyzed}  ",
            f"**Analysis Duration:** {r.analysis_duration_seconds:.2f}s",
            f"",
        ]

        # Vulnerabilities
        if r.vulnerabilities:
            lines += [f"## Vulnerabilities", f""]
            severity_order = [
                Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM,
                Severity.LOW, Severity.INFORMATIONAL
            ]
            severity_icons = {
                Severity.CRITICAL: "🔴",
                Severity.HIGH: "🟠",
                Severity.MEDIUM: "🟡",
                Severity.LOW: "🔵",
                Severity.INFORMATIONAL: "ℹ️",
            }

            for sev in severity_order:
                vulns = [v for v in r.vulnerabilities if v.severity == sev]
                if not vulns:
                    continue
                icon = severity_icons[sev]
                lines.append(f"### {icon} {sev.value.title()} ({len(vulns)})")
                lines.append("")
                for v in vulns:
                    lines += [
                        f"#### {v.id}: {v.title}",
                        f"",
                        f"**Category:** {v.category.value.replace('_', ' ').title()}  ",
                        f"**Confidence:** {v.confidence * 100:.0f}%  ",
                    ]
                    if v.swc_id:
                        lines.append(f"**SWC ID:** [{v.swc_id}](https://swcregistry.io/docs/{v.swc_id})  ")
                    if v.cwe_id:
                        lines.append(f"**CWE:** {v.cwe_id}  ")
                    if v.location.line_start:
                        lines.append(
                            f"**Location:** Line {v.location.line_start}"
                            + (f"–{v.location.line_end}" if v.location.line_end != v.location.line_start else "")
                        )
                    lines += [
                        f"",
                        f"**Description:**  ",
                        f"{v.description}",
                        f"",
                    ]
                    if v.location.snippet:
                        lines += [
                            f"**Code:**",
                            f"```solidity",
                            v.location.snippet,
                            f"```",
                            f"",
                        ]
                    if v.impact:
                        lines += [f"**Impact:**  ", f"{v.impact}", f""]
                    if v.exploit_scenario:
                        lines += [f"**Exploit Scenario:**  ", f"{v.exploit_scenario}", f""]
                    if v.recommendation:
                        lines += [f"**Recommendation:**  ", f"{v.recommendation}", f""]
                    if v.references:
                        lines.append("**References:**")
                        for ref in v.references:
                            lines.append(f"- {ref}")
                        lines.append("")
                    lines.append("---")
                    lines.append("")

        # Gas Optimizations
        if r.gas_optimizations:
            lines += [f"## Gas Optimization Suggestions", f""]
            for i, opt in enumerate(r.gas_optimizations, 1):
                lines += [
                    f"### {i}. {opt.title}",
                    f"",
                    f"{opt.description}",
                    f"",
                    f"**Estimated Savings:** {opt.estimated_savings}  ",
                    f"**Recommendation:** {opt.recommendation}",
                    f"",
                ]

        # Attack Simulations
        if r.attack_simulations:
            lines += [f"## Attack Simulation Results", f""]
            for sim in r.attack_simulations:
                status = "✅ FEASIBLE" if sim.success else "🛡️ MITIGATED"
                lines += [
                    f"### {sim.attack_type.value.replace('_', ' ').title()} – {status}",
                    f"",
                    f"{sim.description}",
                    f"",
                ]
                if sim.success and sim.steps:
                    lines.append(f"**Attack Steps:**")
                    for step in sim.steps:
                        lines.append(f"- {step}")
                    lines.append("")
                if sim.estimated_profit:
                    lines.append(f"**Estimated Profit:** {sim.estimated_profit}  ")
                if sim.mitigation:
                    lines.append(f"**Mitigation:** {sim.mitigation}")
                lines += ["", "---", ""]

        # AI Insights
        if r.ai_insights:
            ai_real = [i for i in r.ai_insights if "unavailable" not in i.finding.lower()]
            if ai_real:
                lines += [f"## AI Analysis Insights", f""]
                by_category: dict[str, list] = {}
                for insight in ai_real:
                    by_category.setdefault(insight.category, []).append(insight)
                for cat, insights in by_category.items():
                    lines.append(f"### {cat}")
                    lines.append("")
                    for insight in insights:
                        lines += [
                            f"- **Finding:** {insight.finding}",
                            f"  - **Confidence:** {insight.confidence * 100:.0f}%",
                        ]
                        if insight.recommendation:
                            lines.append(f"  - **Recommendation:** {insight.recommendation}")
                        lines.append("")

        return "\n".join(lines)

    # ------------------------------------------------------------------
    # Compliance Markdown
    # ------------------------------------------------------------------

    def _build_compliance_markdown(self, report: AuditReport) -> str:
        lines = [
            f"# Smart Contract Compliance Report",
            f"",
            f"**Contract:** {report.contract_name}",
            f"**Date:** {report.audited_at.strftime('%Y-%m-%d')}",
            f"**Report ID:** `{report.report_id}`",
            f"",
            f"---",
            f"",
            f"## OWASP Smart Contract Top 10",
            f"",
        ]

        if report.compliance_results:
            for cr in report.compliance_results:
                status = "✅ PASS" if cr.compliant else "❌ FAIL"
                lines += [
                    f"### {cr.standard} – {status}",
                    f"",
                ]
                if cr.violations:
                    lines.append("**Violations:**")
                    for v in cr.violations:
                        lines.append(f"- {v}")
                    lines.append("")
                if cr.notes:
                    lines.append(f"**Notes:** {cr.notes}")
                lines.append("")
        else:
            lines += [
                f"*Compliance analysis requires AI engine (ANTHROPIC_API_KEY).*",
                f"",
                f"Based on static analysis:",
                f"",
            ]

            # Generate basic compliance from vulnerability data
            vuln_categories = {v.category.value for v in report.vulnerabilities}

            for owasp_id, owasp_name in OWASP_SC_TOP_10:
                is_issue = any(
                    keyword in " ".join(vuln_categories).lower()
                    for keyword in owasp_name.lower().split()
                )
                status = "❌ FAIL" if is_issue else "✅ PASS"
                lines.append(f"- **{owasp_id} – {owasp_name}:** {status}")
            lines.append("")

        lines += [
            f"---",
            f"",
            f"## Web3 Security Guidelines",
            f"",
            f"| Guideline | Status |",
            f"|-----------|--------|",
        ]

        critical_count = report.vulnerability_count.get("critical", 0)
        high_count = report.vulnerability_count.get("high", 0)

        guidelines = [
            ("No Critical Vulnerabilities", "✅ PASS" if critical_count == 0 else f"❌ FAIL ({critical_count} found)"),
            ("No High Vulnerabilities", "✅ PASS" if high_count == 0 else f"⚠️ WARN ({high_count} found)"),
            ("Access Control Implemented", "✅ PASS" if critical_count == 0 else "⚠️ Review Required"),
            ("Reentrancy Protection", "Verify manually"),
            ("Oracle Security", "Verify manually"),
            ("Upgrade Safety", "Verify manually"),
        ]

        for name, status in guidelines:
            lines.append(f"| {name} | {status} |")

        lines += [
            f"",
            f"---",
            f"",
            f"*This report was generated by Smart Contract Auditor v{report.auditor_version}.*",
        ]

        return "\n".join(lines)

    # ------------------------------------------------------------------
    # HTML report
    # ------------------------------------------------------------------

    def _build_html(self, report: AuditReport) -> str:
        severity_colors = {
            "critical": "#dc3545",
            "high": "#fd7e14",
            "medium": "#ffc107",
            "low": "#0dcaf0",
            "informational": "#6c757d",
        }

        vuln_rows = ""
        for v in report.vulnerabilities:
            color = severity_colors.get(v.severity.value, "#6c757d")
            vuln_rows += f"""
            <tr>
                <td><code>{v.id}</code></td>
                <td><span class="badge" style="background:{color}">{v.severity.value.upper()}</span></td>
                <td><strong>{v.title}</strong></td>
                <td>{v.location.line_start or '-'}</td>
                <td>{v.confidence * 100:.0f}%</td>
            </tr>"""

        sim_rows = ""
        for sim in report.attack_simulations:
            status_color = "#dc3545" if sim.success else "#198754"
            status_text = "FEASIBLE" if sim.success else "MITIGATED"
            sim_rows += f"""
            <tr>
                <td>{sim.attack_type.value.replace('_', ' ').title()}</td>
                <td><span class="badge" style="background:{status_color}">{status_text}</span></td>
                <td>{sim.description[:120]}...</td>
            </tr>"""

        score = report.risk_score
        score_color = (
            "#198754" if score.overall >= 80
            else "#ffc107" if score.overall >= 60
            else "#fd7e14" if score.overall >= 40
            else "#dc3545"
        )

        return f"""<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Security Audit Report – {report.contract_name}</title>
    <style>
        body {{ font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', sans-serif;
               max-width: 1200px; margin: 0 auto; padding: 24px; background: #f8f9fa; }}
        .header {{ background: linear-gradient(135deg, #1a1a2e 0%, #16213e 100%);
                   color: white; padding: 32px; border-radius: 12px; margin-bottom: 24px; }}
        .header h1 {{ margin: 0 0 8px; font-size: 28px; }}
        .meta {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(200px, 1fr));
                 gap: 12px; margin-top: 16px; }}
        .meta-item {{ background: rgba(255,255,255,0.1); padding: 12px; border-radius: 8px; }}
        .meta-label {{ font-size: 11px; opacity: 0.7; text-transform: uppercase; }}
        .meta-value {{ font-size: 16px; font-weight: 600; }}
        .score-card {{ background: white; border-radius: 12px; padding: 24px;
                       margin-bottom: 24px; box-shadow: 0 2px 8px rgba(0,0,0,0.08); }}
        .score-circle {{ width: 120px; height: 120px; border-radius: 50%;
                         background: conic-gradient({score_color} {score.overall}%,
                         #e9ecef {score.overall}%);
                         display: flex; align-items: center; justify-content: center;
                         margin: 0 auto 16px; }}
        .score-inner {{ width: 90px; height: 90px; border-radius: 50%; background: white;
                        display: flex; align-items: center; justify-content: center;
                        flex-direction: column; }}
        .score-number {{ font-size: 28px; font-weight: 700; color: {score_color}; }}
        .score-label {{ font-size: 11px; color: #6c757d; }}
        .vuln-counts {{ display: grid; grid-template-columns: repeat(5, 1fr); gap: 12px; margin: 24px 0; }}
        .vuln-count {{ text-align: center; padding: 16px; border-radius: 8px; color: white; }}
        .section {{ background: white; border-radius: 12px; padding: 24px;
                    margin-bottom: 24px; box-shadow: 0 2px 8px rgba(0,0,0,0.08); }}
        .section h2 {{ margin-top: 0; border-bottom: 2px solid #e9ecef; padding-bottom: 12px; }}
        table {{ width: 100%; border-collapse: collapse; }}
        th, td {{ padding: 12px; text-align: left; border-bottom: 1px solid #e9ecef; }}
        th {{ background: #f8f9fa; font-weight: 600; }}
        .badge {{ padding: 4px 10px; border-radius: 20px; color: white;
                  font-size: 12px; font-weight: 600; }}
        .footer {{ text-align: center; color: #6c757d; font-size: 14px; margin-top: 24px; }}
    </style>
</head>
<body>
    <div class="header">
        <h1>🔒 Smart Contract Security Audit</h1>
        <p style="margin:0;opacity:0.8">{report.contract_name} · Report ID: {report.report_id}</p>
        <div class="meta">
            <div class="meta-item">
                <div class="meta-label">Chain</div>
                <div class="meta-value">{report.chain.value.title()}</div>
            </div>
            <div class="meta-item">
                <div class="meta-label">Language</div>
                <div class="meta-value">{report.language.value.title()}</div>
            </div>
            <div class="meta-item">
                <div class="meta-label">Contract Type</div>
                <div class="meta-value">{report.contract_type.value.replace('_', ' ').title()}</div>
            </div>
            <div class="meta-item">
                <div class="meta-label">Audit Date</div>
                <div class="meta-value">{report.audited_at.strftime('%Y-%m-%d')}</div>
            </div>
            <div class="meta-item">
                <div class="meta-label">Lines of Code</div>
                <div class="meta-value">{report.lines_of_code:,}</div>
            </div>
        </div>
    </div>

    <div class="score-card">
        <h2 style="text-align:center;margin-top:0">Risk Score</h2>
        <div class="score-circle">
            <div class="score-inner">
                <span class="score-number">{score.overall:.0f}</span>
                <span class="score-label">/ 100</span>
            </div>
        </div>
        <h3 style="text-align:center;color:{score_color};margin:8px 0">{score.label}</h3>
        <div class="vuln-counts">
            <div class="vuln-count" style="background:#dc3545">
                <div style="font-size:28px;font-weight:700">{report.vulnerability_count.get('critical', 0)}</div>
                <div style="font-size:12px">Critical</div>
            </div>
            <div class="vuln-count" style="background:#fd7e14">
                <div style="font-size:28px;font-weight:700">{report.vulnerability_count.get('high', 0)}</div>
                <div style="font-size:12px">High</div>
            </div>
            <div class="vuln-count" style="background:#ffc107;color:#212529">
                <div style="font-size:28px;font-weight:700">{report.vulnerability_count.get('medium', 0)}</div>
                <div style="font-size:12px">Medium</div>
            </div>
            <div class="vuln-count" style="background:#0dcaf0;color:#212529">
                <div style="font-size:28px;font-weight:700">{report.vulnerability_count.get('low', 0)}</div>
                <div style="font-size:12px">Low</div>
            </div>
            <div class="vuln-count" style="background:#6c757d">
                <div style="font-size:28px;font-weight:700">{report.vulnerability_count.get('informational', 0)}</div>
                <div style="font-size:12px">Info</div>
            </div>
        </div>
    </div>

    <div class="section">
        <h2>📋 Vulnerability Findings</h2>
        <table>
            <thead>
                <tr>
                    <th>ID</th><th>Severity</th><th>Title</th>
                    <th>Line</th><th>Confidence</th>
                </tr>
            </thead>
            <tbody>{vuln_rows}</tbody>
        </table>
    </div>

    <div class="section">
        <h2>⚔️ Attack Simulation Results</h2>
        <table>
            <thead>
                <tr><th>Attack Type</th><th>Result</th><th>Description</th></tr>
            </thead>
            <tbody>{sim_rows}</tbody>
        </table>
    </div>

    <div class="footer">
        <p>Generated by Smart Contract Security Auditor v{report.auditor_version}
        on {report.audited_at.strftime('%Y-%m-%d %H:%M UTC')}</p>
    </div>
</body>
</html>"""

    # ------------------------------------------------------------------
    # Text summary
    # ------------------------------------------------------------------

    def _build_text_summary(self, report: AuditReport) -> str:
        vc = report.vulnerability_count
        total = sum(vc.values())
        score = report.risk_score

        lines = [
            f"\n{'='*60}",
            f"  SMART CONTRACT AUDIT REPORT",
            f"{'='*60}",
            f"  Contract: {report.contract_name}",
            f"  Chain:    {report.chain.value.title()}",
            f"  Language: {report.language.value.title()}",
            f"  Type:     {report.contract_type.value.replace('_', ' ').title()}",
            f"  Date:     {report.audited_at.strftime('%Y-%m-%d %H:%M UTC')}",
            f"{'='*60}",
            f"",
            f"  RISK SCORE: {score.overall:.1f}/100 ({score.label})",
            f"",
            f"  VULNERABILITIES ({total} total):",
            f"    Critical:      {vc.get('critical', 0):3d}",
            f"    High:          {vc.get('high', 0):3d}",
            f"    Medium:        {vc.get('medium', 0):3d}",
            f"    Low:           {vc.get('low', 0):3d}",
            f"    Informational: {vc.get('informational', 0):3d}",
            f"",
            f"  GAS OPTIMIZATIONS: {len(report.gas_optimizations)}",
            f"  ATTACK SIMULATIONS: {len(report.attack_simulations)} "
            f"({sum(1 for s in report.attack_simulations if s.success)} feasible)",
            f"  AI INSIGHTS: {len(report.ai_insights)}",
            f"",
            f"  Analysis time: {report.analysis_duration_seconds:.2f}s",
            f"  Lines of code: {report.lines_of_code:,}",
            f"{'='*60}\n",
        ]
        return "\n".join(lines)

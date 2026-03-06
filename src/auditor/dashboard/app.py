"""Dashboard endpoints added to the FastAPI application.

Provides:
- /dashboard         - Main dashboard overview
- /dashboard/stats   - Aggregate statistics
- /dashboard/recent  - Recent audits
"""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter
from fastapi.responses import HTMLResponse

from auditor.models import Severity

router = APIRouter(prefix="/dashboard", tags=["dashboard"])


def _get_report_cache() -> dict:
    """Import report cache from server module."""
    from auditor.api.server import _report_cache
    return _report_cache


@router.get("/stats", summary="Get aggregate audit statistics")
async def get_stats() -> dict[str, Any]:
    """Get aggregate statistics across all audited contracts."""
    cache = _get_report_cache()
    if not cache:
        return {"total_audits": 0, "message": "No audits performed yet"}

    reports = list(cache.values())

    total_vulns = sum(sum(r.vulnerability_count.values()) for r in reports)
    total_critical = sum(r.vulnerability_count.get("critical", 0) for r in reports)
    total_high = sum(r.vulnerability_count.get("high", 0) for r in reports)

    avg_score = sum(r.risk_score.overall for r in reports) / len(reports)

    feasible_attacks = sum(
        sum(1 for s in r.attack_simulations if s.success)
        for r in reports
    )

    # Most common vulnerability types
    vuln_type_counts: dict[str, int] = {}
    for r in reports:
        for v in r.vulnerabilities:
            key = v.category.value
            vuln_type_counts[key] = vuln_type_counts.get(key, 0) + 1

    top_vulns = sorted(vuln_type_counts.items(), key=lambda x: x[1], reverse=True)[:5]

    return {
        "total_audits": len(reports),
        "total_vulnerabilities": total_vulns,
        "critical_vulnerabilities": total_critical,
        "high_vulnerabilities": total_high,
        "average_risk_score": round(avg_score, 1),
        "feasible_attack_simulations": feasible_attacks,
        "top_vulnerability_types": [
            {"type": t, "count": c} for t, c in top_vulns
        ],
        "chain_breakdown": _count_by(reports, lambda r: r.chain.value),
        "language_breakdown": _count_by(reports, lambda r: r.language.value),
        "contract_type_breakdown": _count_by(reports, lambda r: r.contract_type.value),
    }


@router.get("/recent", summary="Get recent audit reports")
async def get_recent_audits(limit: int = 10) -> dict[str, Any]:
    """Get the most recent audit reports."""
    cache = _get_report_cache()
    reports = sorted(
        cache.values(),
        key=lambda r: r.audited_at,
        reverse=True,
    )[:limit]

    return {
        "reports": [
            {
                "report_id": r.report_id,
                "contract_name": r.contract_name,
                "chain": r.chain.value,
                "language": r.language.value,
                "contract_type": r.contract_type.value,
                "risk_score": r.risk_score.overall,
                "risk_label": r.risk_score.label,
                "vulnerability_count": sum(r.vulnerability_count.values()),
                "critical_count": r.vulnerability_count.get("critical", 0),
                "high_count": r.vulnerability_count.get("high", 0),
                "audited_at": r.audited_at.isoformat(),
            }
            for r in reports
        ]
    }


@router.get("", response_class=HTMLResponse, summary="Dashboard UI")
async def dashboard_ui() -> str:
    """Render a simple dashboard HTML page."""
    cache = _get_report_cache()
    reports = list(cache.values())

    total = len(reports)
    avg_score = (
        sum(r.risk_score.overall for r in reports) / total
        if total > 0
        else 0
    )
    total_critical = sum(r.vulnerability_count.get("critical", 0) for r in reports)
    total_high = sum(r.vulnerability_count.get("high", 0) for r in reports)

    rows = ""
    for r in sorted(reports, key=lambda x: x.audited_at, reverse=True)[:20]:
        score_color = (
            "#198754" if r.risk_score.overall >= 80
            else "#ffc107" if r.risk_score.overall >= 60
            else "#dc3545"
        )
        rows += f"""
        <tr>
            <td><a href="/reports/{r.report_id}/html">{r.contract_name}</a></td>
            <td>{r.chain.value.title()}</td>
            <td>{r.language.value.title()}</td>
            <td style="color:{score_color};font-weight:700">{r.risk_score.overall:.0f}</td>
            <td style="color:#dc3545">{r.vulnerability_count.get('critical', 0)}</td>
            <td style="color:#fd7e14">{r.vulnerability_count.get('high', 0)}</td>
            <td>{r.audited_at.strftime('%Y-%m-%d %H:%M')}</td>
        </tr>"""

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Smart Contract Auditor Dashboard</title>
    <style>
        * {{ box-sizing: border-box; margin: 0; padding: 0; }}
        body {{ font-family: -apple-system, sans-serif; background: #0d1117; color: #c9d1d9; }}
        .nav {{ background: #161b22; padding: 16px 32px; border-bottom: 1px solid #30363d;
                display: flex; align-items: center; gap: 12px; }}
        .nav h1 {{ font-size: 20px; color: #58a6ff; }}
        .content {{ padding: 32px; max-width: 1400px; margin: 0 auto; }}
        .stats {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(200px, 1fr));
                  gap: 16px; margin-bottom: 32px; }}
        .stat {{ background: #161b22; border: 1px solid #30363d; border-radius: 8px;
                 padding: 20px; text-align: center; }}
        .stat-value {{ font-size: 36px; font-weight: 700; color: #58a6ff; }}
        .stat-label {{ font-size: 13px; color: #8b949e; margin-top: 4px; }}
        .section {{ background: #161b22; border: 1px solid #30363d; border-radius: 8px;
                    padding: 24px; margin-bottom: 24px; }}
        .section h2 {{ font-size: 18px; margin-bottom: 16px; color: #f0f6fc; }}
        table {{ width: 100%; border-collapse: collapse; }}
        th, td {{ padding: 12px; text-align: left; border-bottom: 1px solid #21262d; }}
        th {{ color: #8b949e; font-size: 13px; font-weight: 600; text-transform: uppercase; }}
        a {{ color: #58a6ff; text-decoration: none; }}
        a:hover {{ text-decoration: underline; }}
        .badge {{ padding: 2px 8px; border-radius: 12px; font-size: 12px; font-weight: 600; }}
    </style>
</head>
<body>
    <nav class="nav">
        <h1>🔒 Smart Contract Auditor</h1>
        <span style="color:#8b949e">Security Dashboard</span>
    </nav>
    <div class="content">
        <div class="stats">
            <div class="stat">
                <div class="stat-value">{total}</div>
                <div class="stat-label">Total Audits</div>
            </div>
            <div class="stat">
                <div class="stat-value" style="color:#198754">{avg_score:.0f}</div>
                <div class="stat-label">Avg Risk Score</div>
            </div>
            <div class="stat">
                <div class="stat-value" style="color:#dc3545">{total_critical}</div>
                <div class="stat-label">Critical Vulnerabilities</div>
            </div>
            <div class="stat">
                <div class="stat-value" style="color:#fd7e14">{total_high}</div>
                <div class="stat-label">High Vulnerabilities</div>
            </div>
        </div>

        <div class="section">
            <h2>Recent Audits</h2>
            <table>
                <thead>
                    <tr>
                        <th>Contract</th>
                        <th>Chain</th>
                        <th>Language</th>
                        <th>Risk Score</th>
                        <th>Critical</th>
                        <th>High</th>
                        <th>Date</th>
                    </tr>
                </thead>
                <tbody>{rows if rows else '<tr><td colspan="7" style="text-align:center;color:#8b949e">No audits yet. Submit a contract via the API.</td></tr>'}</tbody>
            </table>
        </div>

        <div class="section">
            <h2>API Documentation</h2>
            <p>
                <a href="/docs">📖 Interactive API Docs (Swagger UI)</a> ·
                <a href="/redoc">📚 ReDoc</a> ·
                <a href="/health">💚 Health Check</a>
            </p>
        </div>
    </div>
</body>
</html>"""


def _count_by(reports, key_fn):
    counts: dict[str, int] = {}
    for r in reports:
        k = key_fn(r)
        counts[k] = counts.get(k, 0) + 1
    return counts

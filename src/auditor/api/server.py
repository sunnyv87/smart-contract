"""FastAPI REST server for Smart Contract Auditor.

Endpoints:
  POST /audit              - Submit contract for full audit
  POST /audit/file         - Upload contract file for audit
  GET  /reports/{id}       - Get audit report by ID
  GET  /reports/{id}/html  - Get HTML report
  GET  /health             - Health check
  GET  /chains             - Supported chains
  GET  /contract-types     - Supported contract types

Integration endpoints:
  POST /integrations/github  - Audit a GitHub contract
  POST /webhooks/github      - GitHub PR webhook
"""

from __future__ import annotations

import asyncio
import logging
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any, Optional

from fastapi import BackgroundTasks, FastAPI, File, Form, HTTPException, UploadFile
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse
from pydantic import BaseModel, Field

from auditor.config import get_settings
from auditor.dashboard.app import router as dashboard_router
from auditor.core import SmartContractAuditor
from auditor.models import (
    AuditReport,
    Chain,
    ContractInput,
    ContractType,
    Language,
)
from auditor.report.generator import ReportGenerator

logger = logging.getLogger(__name__)

# In-memory report cache (use Redis/DB in production)
_report_cache: dict[str, AuditReport] = {}
_auditor: SmartContractAuditor | None = None
_report_gen: ReportGenerator | None = None


@asynccontextmanager
async def lifespan(app: FastAPI):
    global _auditor, _report_gen
    settings = get_settings()
    _auditor = SmartContractAuditor(output_dir=settings.report_output_dir)
    _report_gen = ReportGenerator(output_dir=settings.report_output_dir)
    logger.info("Smart Contract Auditor API started")
    yield
    logger.info("Smart Contract Auditor API shutting down")


app = FastAPI(
    title="Smart Contract Security Auditor API",
    description=(
        "AI-powered smart contract security auditing platform. "
        "Analyzes Solidity, Vyper, Rust (Solana), Move, and Go contracts "
        "across 9 blockchain networks."
    ),
    version="1.0.0",
    lifespan=lifespan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)

app.include_router(dashboard_router)


# ---------------------------------------------------------------------------
# Request / Response Models
# ---------------------------------------------------------------------------


class AuditRequest(BaseModel):
    name: str = Field(..., description="Contract name", example="MyToken")
    source_code: str = Field(..., description="Contract source code")
    language: Language = Field(Language.SOLIDITY, description="Programming language")
    chain: Chain = Field(Chain.ETHEREUM, description="Target blockchain")
    contract_type: ContractType = Field(ContractType.UNKNOWN, description="Contract type (auto-detected if UNKNOWN)")
    address: str = Field("", description="Deployed contract address (optional)")
    compiler_version: str = Field("", description="Solidity compiler version")
    enable_ai: bool = Field(True, description="Enable AI analysis (requires ANTHROPIC_API_KEY)")
    enable_simulation: bool = Field(True, description="Enable attack simulation")


class AuditResponse(BaseModel):
    report_id: str
    status: str
    summary: dict[str, Any]
    report_paths: dict[str, str] = {}


class QuickScanRequest(BaseModel):
    source_code: str
    language: Language = Language.SOLIDITY


# ---------------------------------------------------------------------------
# Health & Info Endpoints
# ---------------------------------------------------------------------------


@app.get("/health", tags=["system"])
async def health_check():
    """Health check endpoint."""
    settings = get_settings()
    return {
        "status": "healthy",
        "version": "1.0.0",
        "ai_enabled": bool(settings.anthropic_api_key),
        "supported_chains": [c.value for c in Chain],
        "supported_languages": [l.value for l in Language],
    }


@app.get("/chains", tags=["info"])
async def list_chains():
    """List all supported blockchain networks."""
    return {
        "chains": [
            {"id": c.value, "name": c.value.title(), "evm_compatible": c not in (Chain.SOLANA, Chain.COSMOS, Chain.HYPERLEDGER)}
            for c in Chain
        ]
    }


@app.get("/contract-types", tags=["info"])
async def list_contract_types():
    """List all supported contract types."""
    return {
        "contract_types": [
            {"id": ct.value, "name": ct.value.replace("_", " ").title()}
            for ct in ContractType
        ]
    }


@app.get("/languages", tags=["info"])
async def list_languages():
    """List all supported programming languages."""
    return {
        "languages": [
            {"id": l.value, "name": l.value.title()}
            for l in Language
        ]
    }


# ---------------------------------------------------------------------------
# Core Audit Endpoints
# ---------------------------------------------------------------------------


@app.post("/audit", response_model=AuditResponse, tags=["audit"])
async def audit_contract(request: AuditRequest, background_tasks: BackgroundTasks):
    """Submit a smart contract for full security audit.

    Returns a full audit report including:
    - Vulnerability findings with severity classification
    - Gas optimization suggestions
    - Attack simulation results
    - AI-powered deep analysis
    - Compliance check results
    """
    if _auditor is None:
        raise HTTPException(status_code=503, detail="Auditor not initialized")

    contract = ContractInput(
        name=request.name,
        source_code=request.source_code,
        language=request.language,
        chain=request.chain,
        contract_type=request.contract_type,
        address=request.address,
        compiler_version=request.compiler_version,
    )

    try:
        # Override AI/simulation based on request
        from auditor.core import SmartContractAuditor as Auditor
        auditor = Auditor(
            enable_ai=request.enable_ai,
            enable_attack_simulation=request.enable_simulation,
            output_dir=get_settings().report_output_dir,
        )
        report = await auditor.audit(contract)

        # Cache report
        _report_cache[report.report_id] = report

        # Generate reports in background
        paths = {}
        background_tasks.add_task(_generate_reports, report)

        return AuditResponse(
            report_id=report.report_id,
            status="completed",
            summary=report.summary(),
        )
    except Exception as exc:
        logger.exception("Audit failed: %s", exc)
        raise HTTPException(status_code=500, detail=str(exc))


@app.post("/audit/file", tags=["audit"])
async def audit_contract_file(
    file: UploadFile = File(..., description="Contract source file"),
    chain: str = Form(default="ethereum"),
    enable_ai: bool = Form(default=True),
    enable_simulation: bool = Form(default=True),
):
    """Upload a contract file for security audit.

    Supports .sol, .vy, .rs, .move, .go files.
    """
    if not file.filename:
        raise HTTPException(status_code=400, detail="No filename provided")

    content = await file.read()
    source_code = content.decode("utf-8")

    # Validate size
    if len(source_code) > 1_000_000:
        raise HTTPException(status_code=400, detail="File too large (max 1MB)")

    chain_enum = Chain(chain.lower()) if chain.lower() in [c.value for c in Chain] else Chain.ETHEREUM

    contract = ContractInput(
        name=file.filename,
        source_code=source_code,
        chain=chain_enum,
    )

    try:
        from auditor.core import SmartContractAuditor as Auditor
        auditor = Auditor(
            enable_ai=enable_ai,
            enable_attack_simulation=enable_simulation,
            output_dir=get_settings().report_output_dir,
        )
        report = await auditor.audit(contract)
        _report_cache[report.report_id] = report

        return AuditResponse(
            report_id=report.report_id,
            status="completed",
            summary=report.summary(),
        )
    except Exception as exc:
        logger.exception("File audit failed: %s", exc)
        raise HTTPException(status_code=500, detail=str(exc))


@app.post("/audit/quick", tags=["audit"])
async def quick_scan(request: QuickScanRequest):
    """Quick scan for critical vulnerabilities only.

    Returns immediately with high-confidence critical/high findings.
    Faster than full audit but less comprehensive.
    """
    from auditor.analyzers.base import AnalysisContext
    from auditor.analyzers.registry import AnalyzerRegistry
    from auditor.models import Severity

    contract = ContractInput(
        name="QuickScan",
        source_code=request.source_code,
        language=request.language,
    )

    ctx = AnalysisContext(contract=contract)
    registry = AnalyzerRegistry.default()
    vulns, _ = registry.run_all(ctx)

    # Filter to critical and high only
    important = [
        v for v in vulns
        if v.severity in (Severity.CRITICAL, Severity.HIGH)
        and v.confidence >= 0.75
    ]

    return {
        "critical_count": sum(1 for v in important if v.severity == Severity.CRITICAL),
        "high_count": sum(1 for v in important if v.severity == Severity.HIGH),
        "findings": [
            {
                "id": v.id,
                "title": v.title,
                "severity": v.severity.value,
                "line": v.location.line_start,
                "confidence": v.confidence,
            }
            for v in important
        ],
    }


# ---------------------------------------------------------------------------
# Report Retrieval
# ---------------------------------------------------------------------------


@app.get("/reports/{report_id}", tags=["reports"])
async def get_report(report_id: str):
    """Get audit report by ID (JSON format)."""
    report = _report_cache.get(report_id)
    if not report:
        raise HTTPException(status_code=404, detail=f"Report {report_id} not found")
    return JSONResponse(content=report.model_dump(mode="json"))


@app.get("/reports/{report_id}/html", response_class=HTMLResponse, tags=["reports"])
async def get_report_html(report_id: str):
    """Get audit report in HTML format."""
    report = _report_cache.get(report_id)
    if not report:
        raise HTTPException(status_code=404, detail=f"Report {report_id} not found")

    gen = ReportGenerator(output_dir=get_settings().report_output_dir)
    html_path = gen.generate_html(report)
    return HTMLResponse(content=Path(html_path).read_text())


@app.get("/reports/{report_id}/markdown", tags=["reports"])
async def get_report_markdown(report_id: str):
    """Get audit report in Markdown format."""
    report = _report_cache.get(report_id)
    if not report:
        raise HTTPException(status_code=404, detail=f"Report {report_id} not found")

    gen = ReportGenerator(output_dir=get_settings().report_output_dir)
    md_path = gen.generate_markdown(report)
    return FileResponse(md_path, media_type="text/markdown", filename=f"{report_id}_report.md")


@app.get("/reports/{report_id}/compliance", tags=["reports"])
async def get_compliance_report(report_id: str):
    """Get compliance report (OWASP SC Top 10, ISO 27001 checklist)."""
    report = _report_cache.get(report_id)
    if not report:
        raise HTTPException(status_code=404, detail=f"Report {report_id} not found")

    gen = ReportGenerator(output_dir=get_settings().report_output_dir)
    comp_path = gen.generate_compliance_markdown(report)
    return FileResponse(comp_path, media_type="text/markdown", filename=f"{report_id}_compliance.md")


@app.get("/reports", tags=["reports"])
async def list_reports():
    """List all cached audit reports."""
    return {
        "reports": [
            {
                "report_id": r.report_id,
                "contract_name": r.contract_name,
                "chain": r.chain.value,
                "risk_score": r.risk_score.overall,
                "risk_label": r.risk_score.label,
                "total_vulnerabilities": sum(r.vulnerability_count.values()),
                "audited_at": r.audited_at.isoformat(),
            }
            for r in _report_cache.values()
        ]
    }


# ---------------------------------------------------------------------------
# Integration Endpoints
# ---------------------------------------------------------------------------


@app.post("/integrations/github", tags=["integrations"])
async def audit_github_contract(
    repo: str = Form(..., description="GitHub repo (owner/name)"),
    path: str = Form(..., description="Path to contract file"),
    ref: str = Form(default="main", description="Git ref (branch/commit)"),
    chain: str = Form(default="ethereum"),
):
    """Audit a smart contract directly from a GitHub repository."""
    import httpx

    settings = get_settings()
    headers = {}
    if settings.github_token:
        headers["Authorization"] = f"token {settings.github_token}"

    url = f"https://raw.githubusercontent.com/{repo}/{ref}/{path}"

    async with httpx.AsyncClient() as client:
        try:
            resp = await client.get(url, headers=headers, follow_redirects=True)
            resp.raise_for_status()
        except httpx.HTTPError as exc:
            raise HTTPException(status_code=400, detail=f"Failed to fetch from GitHub: {exc}")

    source_code = resp.text
    filename = path.split("/")[-1]

    chain_enum = Chain(chain.lower()) if chain.lower() in [c.value for c in Chain] else Chain.ETHEREUM
    contract = ContractInput(name=filename, source_code=source_code, chain=chain_enum)

    from auditor.core import SmartContractAuditor as Auditor
    auditor = Auditor(output_dir=get_settings().report_output_dir)
    report = await auditor.audit(contract)
    _report_cache[report.report_id] = report

    return AuditResponse(
        report_id=report.report_id,
        status="completed",
        summary=report.summary(),
    )


# ---------------------------------------------------------------------------
# Background task helpers
# ---------------------------------------------------------------------------


async def _generate_reports(report: AuditReport) -> None:
    """Generate report files in background."""
    try:
        gen = ReportGenerator(output_dir=get_settings().report_output_dir)
        gen.generate_all(report)
        logger.info("Reports generated for %s", report.report_id)
    except Exception as exc:
        logger.error("Report generation failed: %s", exc)

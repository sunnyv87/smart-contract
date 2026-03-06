"""GitHub integration for CI/CD scanning.

Provides:
- PR scanning (scans changed .sol/.vy/.rs files)
- Repository scanning
- Status check posting
"""

from __future__ import annotations

import asyncio
import logging
import os
from pathlib import Path
from typing import Any

import httpx

from auditor.config import get_settings
from auditor.core import SmartContractAuditor
from auditor.models import AuditReport, Chain, ContractInput, Severity

logger = logging.getLogger(__name__)

SUPPORTED_EXTENSIONS = {".sol", ".vy", ".rs", ".move", ".go"}


class GitHubScanner:
    """Scans GitHub repositories and PRs for smart contract vulnerabilities."""

    def __init__(self, token: str | None = None) -> None:
        self._token = token or get_settings().github_token
        self._headers = {
            "Authorization": f"token {self._token}",
            "Accept": "application/vnd.github.v3+json",
        } if self._token else {"Accept": "application/vnd.github.v3+json"}
        self._auditor = SmartContractAuditor()

    async def scan_pr(self, owner: str, repo: str, pr_number: int) -> list[AuditReport]:
        """Scan all smart contract files changed in a pull request."""
        async with httpx.AsyncClient() as client:
            # Get PR files
            files = await self._get_pr_files(client, owner, repo, pr_number)
            reports = []

            for file_info in files:
                filename = file_info.get("filename", "")
                if not any(filename.endswith(ext) for ext in SUPPORTED_EXTENSIONS):
                    continue

                status = file_info.get("status", "")
                if status == "removed":
                    continue

                # Get file content
                raw_url = file_info.get("raw_url", "")
                if not raw_url:
                    continue

                try:
                    resp = await client.get(raw_url, headers=self._headers, follow_redirects=True)
                    resp.raise_for_status()
                    source_code = resp.text
                except httpx.HTTPError as exc:
                    logger.warning("Failed to fetch %s: %s", filename, exc)
                    continue

                contract = ContractInput(
                    name=Path(filename).name,
                    source_code=source_code,
                )
                report = await self._auditor.audit(contract)
                reports.append(report)

            return reports

    async def scan_repository(
        self,
        owner: str,
        repo: str,
        path: str = "",
        ref: str = "main",
    ) -> list[AuditReport]:
        """Scan all smart contract files in a repository directory."""
        async with httpx.AsyncClient() as client:
            contents = await self._get_repo_contents(client, owner, repo, path, ref)
            reports = []

            for item in contents:
                if item.get("type") == "file":
                    filename = item.get("name", "")
                    if any(filename.endswith(ext) for ext in SUPPORTED_EXTENSIONS):
                        download_url = item.get("download_url", "")
                        if download_url:
                            try:
                                resp = await client.get(
                                    download_url,
                                    headers=self._headers,
                                    follow_redirects=True,
                                )
                                resp.raise_for_status()
                                contract = ContractInput(
                                    name=filename,
                                    source_code=resp.text,
                                )
                                report = await self._auditor.audit(contract)
                                reports.append(report)
                            except Exception as exc:
                                logger.warning("Failed to scan %s: %s", filename, exc)

            return reports

    def format_pr_comment(self, reports: list[AuditReport]) -> str:
        """Format audit results as a GitHub PR comment."""
        if not reports:
            return "✅ **Smart Contract Audit**: No smart contract files found in this PR."

        total_critical = sum(r.vulnerability_count.get("critical", 0) for r in reports)
        total_high = sum(r.vulnerability_count.get("high", 0) for r in reports)
        total_medium = sum(r.vulnerability_count.get("medium", 0) for r in reports)

        if total_critical > 0:
            header = f"🔴 **Smart Contract Audit – CRITICAL ISSUES FOUND**"
        elif total_high > 0:
            header = f"🟠 **Smart Contract Audit – High Severity Issues Found**"
        else:
            header = f"✅ **Smart Contract Audit – No Critical/High Issues**"

        lines = [header, "", "| Contract | Risk Score | Critical | High | Medium |", "|----------|-----------|----------|------|--------|"]

        for r in reports:
            score = r.risk_score.overall
            lines.append(
                f"| {r.contract_name} | {score:.0f}/100 | "
                f"{r.vulnerability_count.get('critical', 0)} | "
                f"{r.vulnerability_count.get('high', 0)} | "
                f"{r.vulnerability_count.get('medium', 0)} |"
            )

        lines += ["", "---", "", "**Critical Findings:**", ""]

        for r in reports:
            for v in r.vulnerabilities:
                if v.severity == Severity.CRITICAL:
                    lines.append(f"- **{r.contract_name}** – `{v.id}`: {v.title}")
                    if v.location.line_start:
                        lines[-1] += f" (line {v.location.line_start})"
                    lines.append(f"  > {v.recommendation[:200]}")
                    lines.append("")

        lines += [
            "*Generated by Smart Contract Security Auditor*",
        ]
        return "\n".join(lines)

    async def _get_pr_files(
        self, client: httpx.AsyncClient, owner: str, repo: str, pr_number: int
    ) -> list[dict]:
        url = f"https://api.github.com/repos/{owner}/{repo}/pulls/{pr_number}/files"
        resp = await client.get(url, headers=self._headers)
        resp.raise_for_status()
        return resp.json()

    async def _get_repo_contents(
        self, client: httpx.AsyncClient, owner: str, repo: str, path: str, ref: str
    ) -> list[dict]:
        url = f"https://api.github.com/repos/{owner}/{repo}/contents/{path}"
        resp = await client.get(url, headers=self._headers, params={"ref": ref})
        resp.raise_for_status()
        return resp.json()

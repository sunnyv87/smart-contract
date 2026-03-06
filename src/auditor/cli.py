"""Command-line interface for Smart Contract Auditor.

Usage:
  sc-audit audit <file>              Audit a single contract
  sc-audit audit <file> --chain eth  Specify chain
  sc-audit scan <directory>          Scan all contracts in a directory
  sc-audit serve                     Start the REST API server
  sc-audit report <report-id>        Display a saved report
"""

from __future__ import annotations

import asyncio
import json
import sys
from pathlib import Path
from typing import Optional

import typer
from rich.console import Console
from rich.panel import Panel
from rich.progress import Progress, SpinnerColumn, TextColumn
from rich.table import Table
from rich.text import Text

from auditor.models import Chain, ContractInput, Language, Severity

app = typer.Typer(
    name="sc-audit",
    help="AI-Powered Smart Contract Security Auditor",
    add_completion=False,
)
console = Console()

SEVERITY_COLORS = {
    Severity.CRITICAL: "bold red",
    Severity.HIGH: "bold yellow",
    Severity.MEDIUM: "yellow",
    Severity.LOW: "cyan",
    Severity.INFORMATIONAL: "dim",
}

SEVERITY_ICONS = {
    Severity.CRITICAL: "🔴",
    Severity.HIGH: "🟠",
    Severity.MEDIUM: "🟡",
    Severity.LOW: "🔵",
    Severity.INFORMATIONAL: "ℹ️",
}


@app.command()
def audit(
    file: Path = typer.Argument(..., help="Contract source file to audit"),
    chain: str = typer.Option("ethereum", "--chain", "-c", help="Target blockchain"),
    language: Optional[str] = typer.Option(None, "--language", "-l", help="Contract language (auto-detected)"),
    output_dir: str = typer.Option("./reports", "--output", "-o", help="Report output directory"),
    format: str = typer.Option("all", "--format", "-f", help="Output format: json|markdown|html|all"),
    no_ai: bool = typer.Option(False, "--no-ai", help="Disable AI analysis"),
    no_simulation: bool = typer.Option(False, "--no-simulation", help="Disable attack simulation"),
    quiet: bool = typer.Option(False, "--quiet", "-q", help="Suppress verbose output"),
):
    """Audit a smart contract file for security vulnerabilities."""
    if not file.exists():
        console.print(f"[red]Error:[/red] File not found: {file}")
        raise typer.Exit(1)

    source_code = file.read_text()

    # Build chain enum
    try:
        chain_enum = Chain(chain.lower())
    except ValueError:
        console.print(f"[red]Error:[/red] Unsupported chain: {chain}")
        console.print(f"Supported chains: {', '.join(c.value for c in Chain)}")
        raise typer.Exit(1)

    # Build language enum
    lang_enum = None
    if language:
        try:
            lang_enum = Language(language.lower())
        except ValueError:
            console.print(f"[red]Error:[/red] Unsupported language: {language}")
            raise typer.Exit(1)

    contract = ContractInput(
        name=file.name,
        source_code=source_code,
        chain=chain_enum,
        **({"language": lang_enum} if lang_enum else {}),
    )

    if not quiet:
        console.print(Panel(
            f"[bold blue]Smart Contract Security Auditor[/bold blue]\n"
            f"Contract: [cyan]{file.name}[/cyan]\n"
            f"Chain: [cyan]{chain}[/cyan]\n"
            f"AI Analysis: [cyan]{'Disabled' if no_ai else 'Enabled'}[/cyan]",
            title="🔒 Audit Starting",
        ))

    from auditor.core import SmartContractAuditor
    from auditor.report.generator import ReportGenerator

    auditor = SmartContractAuditor(
        enable_ai=not no_ai,
        enable_attack_simulation=not no_simulation,
        output_dir=output_dir,
    )
    gen = ReportGenerator(output_dir=output_dir)

    with Progress(
        SpinnerColumn(),
        TextColumn("[progress.description]{task.description}"),
        console=console,
        transient=True,
    ) as progress:
        task = progress.add_task("Running security analysis...", total=None)
        report = asyncio.run(auditor.audit(contract))
        progress.update(task, description="Generating reports...")

        paths = {}
        if format in ("json", "all"):
            paths["json"] = gen.generate_json(report)
        if format in ("markdown", "all"):
            paths["markdown"] = gen.generate_markdown(report)
        if format in ("html", "all"):
            paths["html"] = gen.generate_html(report)
        if format in ("compliance", "all"):
            paths["compliance"] = gen.generate_compliance_markdown(report)

    # Print summary table
    _print_report_summary(report, paths, quiet)


@app.command()
def scan(
    directory: Path = typer.Argument(..., help="Directory to scan for contracts"),
    chain: str = typer.Option("ethereum", "--chain", "-c"),
    output_dir: str = typer.Option("./reports", "--output", "-o"),
    recursive: bool = typer.Option(True, "--recursive/--no-recursive", "-r/-R"),
    no_ai: bool = typer.Option(False, "--no-ai"),
):
    """Scan all smart contracts in a directory."""
    if not directory.exists():
        console.print(f"[red]Error:[/red] Directory not found: {directory}")
        raise typer.Exit(1)

    # Find all contract files
    extensions = [".sol", ".vy", ".rs", ".move", ".go"]
    contract_files = []

    for ext in extensions:
        pattern = f"**/*{ext}" if recursive else f"*{ext}"
        contract_files.extend(directory.glob(pattern))

    if not contract_files:
        console.print(f"[yellow]No smart contract files found in {directory}[/yellow]")
        raise typer.Exit(0)

    console.print(f"Found [cyan]{len(contract_files)}[/cyan] contract files")

    from auditor.core import SmartContractAuditor

    try:
        chain_enum = Chain(chain.lower())
    except ValueError:
        chain_enum = Chain.ETHEREUM

    auditor = SmartContractAuditor(enable_ai=not no_ai, output_dir=output_dir)
    reports = []

    with Progress(
        SpinnerColumn(),
        TextColumn("[progress.description]{task.description}"),
        console=console,
    ) as progress:
        for file in contract_files:
            task = progress.add_task(f"Auditing {file.name}...", total=None)
            try:
                contract = ContractInput(
                    name=file.name,
                    source_code=file.read_text(),
                    chain=chain_enum,
                )
                report = asyncio.run(auditor.audit(contract))
                reports.append(report)
                progress.remove_task(task)
            except Exception as exc:
                console.print(f"[red]Error auditing {file.name}: {exc}[/red]")
                progress.remove_task(task)

    # Summary table
    _print_scan_summary(reports)


@app.command()
def serve(
    host: str = typer.Option("0.0.0.0", "--host", help="Bind host"),
    port: int = typer.Option(8000, "--port", "-p", help="Bind port"),
    reload: bool = typer.Option(False, "--reload", help="Enable auto-reload"),
    workers: int = typer.Option(1, "--workers", "-w", help="Number of worker processes"),
):
    """Start the REST API server."""
    try:
        import uvicorn
    except ImportError:
        console.print("[red]uvicorn not installed. Run: pip install uvicorn[/red]")
        raise typer.Exit(1)

    console.print(Panel(
        f"[bold green]Smart Contract Auditor API[/bold green]\n"
        f"Host: [cyan]{host}:{port}[/cyan]\n"
        f"Docs: [link=http://{host}:{port}/docs]http://{host}:{port}/docs[/link]",
        title="🚀 Starting API Server",
    ))

    uvicorn.run(
        "auditor.api.server:app",
        host=host,
        port=port,
        reload=reload,
        workers=workers if not reload else 1,
        log_level="info",
    )


@app.command()
def version():
    """Show version information."""
    from auditor import __version__
    console.print(f"Smart Contract Auditor v{__version__}")


# ---------------------------------------------------------------------------
# Display helpers
# ---------------------------------------------------------------------------


def _print_report_summary(report, paths: dict, quiet: bool) -> None:
    from auditor.models import Severity

    # Print summary
    score = report.risk_score
    score_color = (
        "green" if score.overall >= 80
        else "yellow" if score.overall >= 60
        else "red"
    )

    console.print()
    console.print(Panel(
        f"[bold {score_color}]{score.label}[/bold {score_color}] – "
        f"Risk Score: [{score_color}]{score.overall:.1f}/100[/{score_color}]",
        title=f"📊 Audit Complete: {report.contract_name}",
    ))

    # Vulnerability table
    table = Table(title="Vulnerabilities Found", show_header=True)
    table.add_column("Severity", style="bold")
    table.add_column("Count", justify="right")
    table.add_column("Examples")

    sev_order = [Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM, Severity.LOW, Severity.INFORMATIONAL]

    for sev in sev_order:
        count = report.vulnerability_count.get(sev.value, 0)
        if count == 0:
            continue
        examples = [v.title for v in report.vulnerabilities if v.severity == sev][:2]
        example_str = ", ".join(examples[:2]) + ("..." if len(examples) > 2 else "")
        icon = SEVERITY_ICONS[sev]
        color = SEVERITY_COLORS[sev]
        table.add_row(
            f"[{color}]{icon} {sev.value.upper()}[/{color}]",
            str(count),
            example_str or "-",
        )

    console.print(table)

    # Attack simulations
    if report.attack_simulations:
        sim_table = Table(title="Attack Simulation Results")
        sim_table.add_column("Attack")
        sim_table.add_column("Result")

        for sim in report.attack_simulations:
            status = "[red]FEASIBLE[/red]" if sim.success else "[green]MITIGATED[/green]"
            sim_table.add_row(
                sim.attack_type.value.replace("_", " ").title(),
                status,
            )
        console.print(sim_table)

    # Report paths
    if paths:
        console.print("\n[bold]Reports generated:[/bold]")
        for fmt, path in paths.items():
            console.print(f"  {fmt:12s}: [link=file://{path}]{path}[/link]")

    if not quiet:
        console.print(f"\n[dim]Report ID: {report.report_id}[/dim]")
        console.print(f"[dim]Analysis time: {report.analysis_duration_seconds:.2f}s[/dim]")


def _print_scan_summary(reports) -> None:
    if not reports:
        console.print("[yellow]No reports generated.[/yellow]")
        return

    table = Table(title=f"Scan Summary ({len(reports)} contracts)", show_header=True)
    table.add_column("Contract", min_width=20)
    table.add_column("Risk Score", justify="right")
    table.add_column("Critical", justify="right", style="red")
    table.add_column("High", justify="right", style="yellow")
    table.add_column("Medium", justify="right")

    for r in sorted(reports, key=lambda x: x.risk_score.overall):
        table.add_row(
            r.contract_name,
            f"{r.risk_score.overall:.0f}",
            str(r.vulnerability_count.get("critical", 0)),
            str(r.vulnerability_count.get("high", 0)),
            str(r.vulnerability_count.get("medium", 0)),
        )

    console.print(table)


if __name__ == "__main__":
    app()

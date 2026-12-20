"""Command-line interface for KALKIN OSINT."""

from __future__ import annotations

import asyncio
from pathlib import Path
from typing import Optional

import typer
from rich.console import Console
from rich.table import Table

from kalkin_osint import __version__
from kalkin_osint.collectors import get_default_collectors
from kalkin_osint.engine import ReconEngine
from kalkin_osint.reporter import render_terminal, write_html_graph, write_json, write_markdown

app = typer.Typer(
    name="kalkin-osint",
    help="KALKIN AI-Era OSINT Correlation & Threat Infrastructure Graph Engine.",
    no_args_is_help=True,
)
console = Console()


@app.command()
def scan(
    target: str = typer.Argument(..., help="Target domain or IP address to investigate."),
    json_out: Optional[Path] = typer.Option(None, "--json", help="Save full JSON report."),
    md_out: Optional[Path] = typer.Option(None, "--md", help="Save Markdown intelligence brief."),
    html_out: Optional[Path] = typer.Option(None, "--html", help="Save interactive HTML graph."),
) -> None:
    """Run concurrent OSINT collectors against a domain or IP and connect the dots."""
    engine = ReconEngine()
    with console.status(f"[bold cyan]Running KALKIN OSINT collectors on {target}..."):
        report = asyncio.run(engine.run(target))

    render_terminal(report, console=console)

    if json_out:
        write_json(report, json_out)
        console.print(f"[green]Saved JSON report:[/green] {json_out}")
    if md_out:
        write_markdown(report, md_out)
        console.print(f"[green]Saved Markdown brief:[/green] {md_out}")
    if html_out:
        write_html_graph(report, html_out)
        console.print(f"[green]Saved interactive HTML graph:[/green] {html_out}")


@app.command()
def plugins() -> None:
    """List all active OSINT collectors."""
    table = Table(title=f"KALKIN OSINT Collectors (v{__version__})")
    table.add_column("Name", style="cyan")
    table.add_column("Supported Targets", style="green")
    table.add_column("Description")
    for collector in get_default_collectors():
        types = ", ".join(t.value for t in collector.supported_types)
        table.add_row(collector.name, types, collector.description)
    console.print(table)


@app.command()
def version() -> None:
    """Show KALKIN OSINT version."""
    console.print(f"kalkin-osint v{__version__}")


if __name__ == "__main__":
    app()

"""Output reporters: Rich terminal summary, Markdown brief, JSON, and HTML graph."""

from __future__ import annotations

import json
from pathlib import Path

from rich.console import Console
from rich.panel import Panel
from rich.table import Table

from kalkin_osint.models import IntelReport


def render_terminal(report: IntelReport, console: Console | None = None) -> None:
    """Print a structured summary of the OSINT report to the terminal."""
    con = console or Console()
    con.print(
        Panel.fit(
            f"[bold cyan]KALKIN OSINT[/bold cyan] — Target: [bold white]{report.target}[/bold white]\n"
            f"Entities: [green]{len(report.entities)}[/green] | "
            f"Relationships: [yellow]{len(report.relationships)}[/yellow] | "
            f"Correlations: [magenta]{len(report.findings)}[/magenta]",
            border_style="cyan",
        )
    )

    stats_table = Table(title="Collector Execution")
    stats_table.add_column("Collector", style="cyan")
    stats_table.add_column("Entities", justify="right")
    stats_table.add_column("Relations", justify="right")
    stats_table.add_column("Time (ms)", justify="right")
    stats_table.add_column("Warnings", style="yellow")
    for name, stat in report.collector_stats.items():
        stats_table.add_row(
            name,
            str(stat["entities"]),
            str(stat["relationships"]),
            str(stat["duration_ms"]),
            "; ".join(stat["warnings"]) if stat["warnings"] else "—",
        )
    con.print(stats_table)

    if report.findings:
        con.print("\n[bold magenta]Correlation Findings (Connected Dots):[/bold magenta]")
        for finding in report.findings:
            con.print(
                f"  • [bold]{finding.title}[/bold] [{finding.confidence.value.upper()}]: "
                f"{finding.description}"
            )


def to_markdown(report: IntelReport) -> str:
    """Render an IntelReport as a clean Markdown intelligence brief."""
    lines = [
        f"# KALKIN OSINT Intelligence Brief: `{report.target}`",
        "",
        f"- **Generated (UTC):** {report.generated_at.isoformat()}",
        f"- **Target Type:** `{report.target_type.value}`",
        f"- **Total Entities:** {len(report.entities)}",
        f"- **Total Relationships:** {len(report.relationships)}",
        "",
        "## Correlation Findings",
    ]
    if report.findings:
        for f in report.findings:
            lines.append(f"### {f.title} (`{f.confidence.value}`)")
            lines.append(f.description)
            lines.append("")
    else:
        lines.append("No cross-collector correlations triggered.")
        lines.append("")

    lines.append("## Discovered Entities")
    lines.append("| Type | Value | Source |")
    lines.append("| :--- | :--- | :--- |")
    for ent in report.entities:
        lines.append(f"| `{ent.type.value}` | `{ent.value}` | `{ent.source}` |")

    lines.append("")
    lines.append("## Relationships")
    lines.append("| Source | Relation | Target | Confidence | Evidence |")
    lines.append("| :--- | :--- | :--- | :--- | :--- |")
    for rel in report.relationships:
        lines.append(
            f"| `{rel.source_id}` | `{rel.relation}` | `{rel.target_id}` | "
            f"`{rel.confidence.value}` | {rel.evidence} |"
        )
    return "\n".join(lines)


def write_json(report: IntelReport, path: Path) -> None:
    """Write full JSON report to disk."""
    path.write_text(report.model_dump_json(indent=2), encoding="utf-8")


def write_markdown(report: IntelReport, path: Path) -> None:
    """Write Markdown intelligence brief to disk."""
    path.write_text(to_markdown(report), encoding="utf-8")


def write_html_graph(report: IntelReport, path: Path) -> None:
    """Write a standalone interactive HTML graph visualization using vis-network."""
    nodes = [
        {"id": e.id, "label": e.value, "group": e.type.value, "title": f"{e.type.value}: {e.value}"}
        for e in report.entities
    ]
    edges = [
        {"from": r.source_id, "to": r.target_id, "label": r.relation, "arrows": "to"}
        for r in report.relationships
    ]
    html = f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <title>KALKIN OSINT Graph — {report.target}</title>
  <script src="https://unpkg.com/vis-network/standalone/umd/vis-network.min.js"></script>
  <style>
    body {{ margin: 0; background: #0d1117; color: #e6edf3; font-family: system-ui, sans-serif; }}
    header {{ padding: 12px 20px; border-bottom: 1px solid #30363d; display: flex; justify-content: space-between; }}
    #network {{ width: 100vw; height: calc(100vh - 50px); }}
  </style>
</head>
<body>
  <header>
    <strong>KALKIN OSINT — {report.target}</strong>
    <span>Entities: {len(nodes)} | Relationships: {len(edges)}</span>
  </header>
  <div id="network"></div>
  <script>
    const data = {{
      nodes: new vis.DataSet({json.dumps(nodes)}),
      edges: new vis.DataSet({json.dumps(edges)})
    }};
    const options = {{
      nodes: {{ shape: 'dot', size: 16, font: {{ color: '#e6edf3' }} }},
      edges: {{ font: {{ color: '#8b949e', size: 10 }}, color: '#58a6ff' }},
      physics: {{ stabilization: true }}
    }};
    new vis.Network(document.getElementById('network'), data, options);
  </script>
</body>
</html>"""
    path.write_text(html, encoding="utf-8")

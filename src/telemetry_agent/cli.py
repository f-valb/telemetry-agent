"""
CLI interface for the telemetry analysis agent.

Usage:
    telemetry-agent analyze <paths...> [options]
    telemetry-agent models               # list available Ollama models
"""

from __future__ import annotations

from pathlib import Path

import click
from rich.console import Console

from telemetry_agent.analyze.engine import AnalysisEngine
from telemetry_agent.ingest import ingest_files
from telemetry_agent.llm.ollama_client import OllamaClient
from telemetry_agent.report.formatter import ReportFormatter

console = Console(stderr=True)


@click.group()
@click.version_option(package_name="telemetry-agent")
def cli() -> None:
    """
    Telemetry Agent — AI-powered telemetry analysis with root cause analysis.

    Ingest infrastructure, network, application, security, and OpenTelemetry
    data from files, analyze for anomalies, and get LLM-powered root cause
    analysis with actionable recommendations.
    """
    pass


@cli.command()
@click.argument("paths", nargs=-1, required=True, type=click.Path(exists=True))
@click.option(
    "--model", "-m",
    default="llama3.1:8b",
    show_default=True,
    help="Ollama model to use for root cause analysis.",
)
@click.option(
    "--ollama-url",
    default="http://localhost:11434",
    show_default=True,
    help="Ollama API base URL.",
)
@click.option(
    "--no-llm",
    is_flag=True,
    default=False,
    help="Skip LLM analysis (only run anomaly detection).",
)
@click.option(
    "--output", "-o",
    type=click.Choice(["terminal", "json"]),
    default="terminal",
    show_default=True,
    help="Output format.",
)
@click.option(
    "--output-file", "-f",
    type=click.Path(),
    default=None,
    help="Write report to file (only for JSON output).",
)
@click.option(
    "--time-window", "-w",
    type=int,
    default=5,
    show_default=True,
    help="Correlation time window in minutes.",
)
def analyze(
    paths: tuple[str, ...],
    model: str,
    ollama_url: str,
    no_llm: bool,
    output: str,
    output_file: str | None,
    time_window: int,
) -> None:
    """
    Analyze telemetry data files or directories.

    PATHS can be one or more files (.json, .csv, .tsv, .log, .txt) or
    directories (scanned recursively).

    \b
    Examples:
        telemetry-agent analyze ./data/
        telemetry-agent analyze metrics.json events.csv app.log
        telemetry-agent analyze ./data/ --model mistral --output json -f report.json
        telemetry-agent analyze ./data/ --no-llm
    """
    console.print(
        "\n[bold blue]"
        "=============================================\n"
        "   TELEMETRY ANALYSIS AGENT\n"
        "=============================================[/bold blue]\n"
    )

    file_paths = [Path(p) for p in paths]

    # ── 1. Ingest ──────────────────────────────────────────────
    events = ingest_files(file_paths)
    if not events:
        console.print("[red]No events were ingested. Check your input files.[/red]")
        raise SystemExit(1)

    # ── 2. Analyze ─────────────────────────────────────────────
    engine = AnalysisEngine(time_window_minutes=time_window)
    report = engine.analyze(events)

    # ── 3. LLM Root Cause Analysis ─────────────────────────────
    if not no_llm and report.findings:
        console.print("[bold]Phase 3:[/bold] LLM Root Cause Analysis\n")

        client = OllamaClient(base_url=ollama_url, model=model)

        if not client.is_available():
            available = client.list_models()
            if available:
                console.print(
                    f"[yellow]Model '{model}' not found. "
                    f"Available models: {', '.join(available)}[/yellow]"
                )
                console.print(
                    f"[yellow]Pull it with: ollama pull {model}[/yellow]\n"
                )
            else:
                console.print(
                    "[yellow]Ollama is not running or has no models.[/yellow]\n"
                    "[yellow]Start Ollama: ollama serve[/yellow]\n"
                    f"[yellow]Pull a model: ollama pull {model}[/yellow]\n"
                )
            console.print("[dim]Continuing without LLM analysis...[/dim]\n")
        else:
            rca = client.run_rca(report)
            report.rca = rca
    elif not report.findings:
        console.print("[green]No anomalies found — skipping LLM analysis.[/green]\n")

    # ── 4. Output Report ───────────────────────────────────────
    if output == "json":
        formatter = ReportFormatter(console)  # stderr console
        json_output = formatter.to_json(report)
        if output_file:
            Path(output_file).write_text(json_output, encoding="utf-8")
            console.print(f"[green]Report written to {output_file}[/green]")
        else:
            click.echo(json_output)
    else:
        # For terminal output, use stdout
        stdout_console = Console()
        formatter = ReportFormatter(stdout_console)
        formatter.print_report(report)


@cli.command(name="models")
@click.option(
    "--ollama-url",
    default="http://localhost:11434",
    show_default=True,
    help="Ollama API base URL.",
)
def list_models(ollama_url: str) -> None:
    """List available Ollama models."""
    client = OllamaClient(base_url=ollama_url)
    models = client.list_models()

    if not models:
        console.print(
            "[yellow]No models found. Is Ollama running?[/yellow]\n"
            "Start with: [bold]ollama serve[/bold]\n"
            "Pull a model: [bold]ollama pull llama3.1:8b[/bold]"
        )
        return

    console.print("\n[bold]Available Ollama models:[/bold]\n")
    for m in sorted(models):
        console.print(f"  \u2022 {m}")
    console.print()


@cli.command()
def version() -> None:
    """Show version information."""
    from telemetry_agent import __version__
    console.print(f"telemetry-agent v{__version__}")


if __name__ == "__main__":
    cli()

"""
Ingestor registry — auto-detects file format and routes to correct parser.
"""

from __future__ import annotations

from pathlib import Path

from rich.console import Console

from telemetry_agent.models import TelemetryEvent

from .base import BaseParser
from .csv_parser import CsvTelemetryParser
from .json_parser import JsonTelemetryParser
from .log_parser import LogFileParser
from .otel_parser import OtelParser

console = Console(stderr=True)


class IngestorRegistry:
    """
    Maintains an ordered list of parsers. For each file, tries parsers
    in order until one succeeds.
    """

    def __init__(self) -> None:
        # Order matters — more specific parsers first
        self._parsers: list[BaseParser] = [
            OtelParser(),       # Must come before generic JSON
            JsonTelemetryParser(),
            CsvTelemetryParser(),
            LogFileParser(),
        ]

    def parse_file(self, file_path: Path) -> list[TelemetryEvent]:
        """Parse a single file using the first matching parser."""
        for parser in self._parsers:
            if parser.can_parse(file_path):
                try:
                    events = parser.parse(file_path)
                    console.print(
                        f"  [green]\u2713[/green] {file_path.name}: "
                        f"{len(events)} events ({parser.name})"
                    )
                    return events
                except Exception as e:
                    console.print(
                        f"  [yellow]![/yellow] {parser.name} failed on "
                        f"{file_path.name}: {e}"
                    )
                    continue

        console.print(f"  [red]\u2717[/red] No parser found for {file_path.name}")
        return []


def ingest_files(paths: list[Path]) -> list[TelemetryEvent]:
    """
    Ingest telemetry from multiple file paths.
    Paths can be files or directories (which are scanned recursively).
    """
    registry = IngestorRegistry()
    all_events: list[TelemetryEvent] = []

    # Expand directories
    resolved_files: list[Path] = []
    for p in paths:
        if p.is_dir():
            for ext in ("*.json", "*.csv", "*.tsv", "*.log", "*.txt"):
                resolved_files.extend(sorted(p.rglob(ext)))
        elif p.is_file():
            resolved_files.append(p)
        else:
            console.print(f"  [red]\u2717[/red] Path not found: {p}")

    if not resolved_files:
        console.print("[red]No files found to ingest.[/red]")
        return []

    console.print(f"\n[bold]Ingesting {len(resolved_files)} file(s)...[/bold]")

    for file_path in resolved_files:
        events = registry.parse_file(file_path)
        all_events.extend(events)

    console.print(f"\n[bold green]Total events ingested: {len(all_events)}[/bold green]\n")
    return all_events

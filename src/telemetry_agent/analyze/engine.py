"""
Main analysis engine — orchestrates anomaly detection, correlation,
and LLM-based root cause analysis.
"""

from __future__ import annotations

from collections import Counter

from rich.console import Console

from telemetry_agent.models import (
    AnalysisReport,
    AnomalyFinding,
    TelemetryEvent,
)

from .anomaly import detect_anomalies
from .correlator import correlate_findings

console = Console(stderr=True)


class AnalysisEngine:
    """
    Processes ingested telemetry events through the analysis pipeline:
      1. Anomaly detection (statistical + pattern-based)
      2. Finding correlation (time, host, trace)
      3. Report assembly
    """

    def __init__(self, time_window_minutes: int = 5) -> None:
        self.time_window_minutes = time_window_minutes

    def analyze(self, events: list[TelemetryEvent]) -> AnalysisReport:
        """Run the full analysis pipeline and return a report."""
        if not events:
            console.print("[yellow]No events to analyze.[/yellow]")
            return AnalysisReport()

        console.print(f"[bold]Analyzing {len(events)} events...[/bold]\n")

        # 1. Detect anomalies
        console.print("  [cyan]Phase 1:[/cyan] Anomaly detection...")
        findings = detect_anomalies(events)
        console.print(f"    Found {len(findings)} raw anomalies")

        # 2. Correlate findings
        console.print("  [cyan]Phase 2:[/cyan] Correlating findings...")
        findings = correlate_findings(findings, events, self.time_window_minutes)

        # 3. Deduplicate overlapping findings
        findings = self._deduplicate(findings)
        console.print(f"    {len(findings)} findings after deduplication")

        # 4. Build report
        source_counts = Counter(e.source.value for e in events)

        report = AnalysisReport(
            source_files=list(set(e.source_file for e in events if e.source_file)),
            total_events_ingested=len(events),
            events_by_source=dict(source_counts),
            findings=findings,
        )

        console.print(
            f"\n  [bold green]Analysis complete:[/bold green] "
            f"{report.critical_count} critical, "
            f"{report.high_count} high, "
            f"{len(findings)} total findings\n"
        )

        return report

    def _deduplicate(self, findings: list[AnomalyFinding]) -> list[AnomalyFinding]:
        """
        Remove findings that are essentially duplicates
        (same title and overlapping events).
        """
        if len(findings) <= 1:
            return findings

        unique: list[AnomalyFinding] = []
        seen_titles: set[str] = set()

        # Sort by criticality (highest first) so we keep the most severe version
        sorted_findings = sorted(
            findings, key=lambda f: f.criticality.rank, reverse=True
        )

        for f in sorted_findings:
            # Simple dedup by title similarity
            norm_title = f.title.lower().strip()
            if norm_title in seen_titles:
                continue
            seen_titles.add(norm_title)
            unique.append(f)

        return unique

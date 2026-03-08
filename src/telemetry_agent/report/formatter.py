"""
Report formatter — renders the AnalysisReport for terminal or JSON output.
"""

from __future__ import annotations

import json
from datetime import datetime

from rich.console import Console
from rich.markdown import Markdown
from rich.panel import Panel
from rich.table import Table
from rich.text import Text

from telemetry_agent.models import (
    AnalysisReport,
    AnomalyFinding,
    Criticality,
    Recommendation,
    RootCauseAnalysis,
)


CRITICALITY_COLORS = {
    Criticality.CRITICAL: "bold red",
    Criticality.HIGH: "red",
    Criticality.MEDIUM: "yellow",
    Criticality.LOW: "cyan",
    Criticality.INFO: "dim",
}

CRITICALITY_ICONS = {
    Criticality.CRITICAL: "\u2622\ufe0f ",
    Criticality.HIGH: "\U0001f534",
    Criticality.MEDIUM: "\U0001f7e1",
    Criticality.LOW: "\U0001f535",
    Criticality.INFO: "\u2139\ufe0f ",
}


class ReportFormatter:
    """Renders analysis reports to terminal or JSON."""

    def __init__(self, console: Console | None = None) -> None:
        self.console = console or Console()

    # ── Terminal output ────────────────────────────────────────

    def print_report(self, report: AnalysisReport) -> None:
        """Print the full analysis report to the terminal."""
        self._print_header(report)
        self._print_summary_table(report)
        self._print_findings(report)

        if report.rca:
            self._print_rca(report.rca)

        self._print_footer(report)

    def _print_header(self, report: AnalysisReport) -> None:
        header = Text()
        header.append("\n TELEMETRY ANALYSIS REPORT\n", style="bold white on blue")
        header.append(f"\n Generated: {report.generated_at.strftime('%Y-%m-%d %H:%M:%S')}")
        header.append(f"\n Files analyzed: {len(report.source_files)}")
        header.append(f"\n Total events: {report.total_events_ingested:,}")

        self.console.print(Panel(header, border_style="blue", expand=False))

    def _print_summary_table(self, report: AnalysisReport) -> None:
        # Events by source
        table = Table(title="Events by Source", show_header=True, header_style="bold")
        table.add_column("Source", style="cyan")
        table.add_column("Count", justify="right")

        for source, count in sorted(
            report.events_by_source.items(), key=lambda x: x[1], reverse=True
        ):
            table.add_row(source, f"{count:,}")

        self.console.print(table)
        self.console.print()

        # Findings summary
        summary = Table(title="Findings Summary", show_header=True, header_style="bold")
        summary.add_column("Criticality", style="bold")
        summary.add_column("Count", justify="right")

        counts = {}
        for f in report.findings:
            counts[f.criticality] = counts.get(f.criticality, 0) + 1

        for crit in (Criticality.CRITICAL, Criticality.HIGH, Criticality.MEDIUM,
                     Criticality.LOW, Criticality.INFO):
            if crit in counts:
                summary.add_row(
                    Text(f"{CRITICALITY_ICONS[crit]} {crit.value.upper()}",
                         style=CRITICALITY_COLORS[crit]),
                    str(counts[crit]),
                )

        self.console.print(summary)
        self.console.print()

    def _print_findings(self, report: AnalysisReport) -> None:
        if not report.findings:
            self.console.print(
                Panel("[green]No anomalies detected. System appears healthy.[/green]",
                      title="Findings", border_style="green")
            )
            return

        self.console.print(Text("\n DETAILED FINDINGS\n", style="bold underline"))

        for i, finding in enumerate(report.sorted_findings(), 1):
            color = CRITICALITY_COLORS[finding.criticality]
            icon = CRITICALITY_ICONS[finding.criticality]

            # Finding header
            header = Text()
            header.append(f"{icon} ", style=color)
            header.append(f"[{finding.criticality.value.upper()}] ", style=color)
            header.append(finding.title, style="bold")

            content = Text()
            content.append(f"\n{finding.description}\n\n")

            if finding.affected_hosts:
                content.append("Hosts: ", style="bold")
                content.append(", ".join(finding.affected_hosts) + "\n")
            if finding.affected_services:
                content.append("Services: ", style="bold")
                content.append(", ".join(finding.affected_services) + "\n")
            if finding.first_seen:
                content.append("First seen: ", style="bold")
                content.append(f"{finding.first_seen.isoformat()}\n")
            if finding.last_seen:
                content.append("Last seen: ", style="bold")
                content.append(f"{finding.last_seen.isoformat()}\n")

            content.append(f"Events: {finding.event_count()}", style="dim")
            content.append(f" | Method: {finding.detection_method}\n", style="dim")

            if finding.evidence:
                content.append("\nEvidence:\n", style="bold")
                for ev in finding.evidence[:8]:
                    content.append(f"  \u2022 {ev}\n", style="dim")

            self.console.print(
                Panel(content, title=header, border_style=color, padding=(0, 1))
            )
            self.console.print()

    def _print_rca(self, rca: RootCauseAnalysis) -> None:
        self.console.print(
            Text("\n ROOT CAUSE ANALYSIS (LLM)\n", style="bold underline white on dark_red")
        )

        # Summary
        self.console.print(
            Panel(rca.summary or "No summary available.",
                  title="Summary", border_style="magenta")
        )

        # Root cause
        self.console.print(
            Panel(rca.root_cause or "Unable to determine root cause.",
                  title="Root Cause", border_style="red")
        )

        # Impact
        if rca.impact:
            self.console.print(
                Panel(rca.impact, title="Impact", border_style="yellow")
            )

        # Timeline
        if rca.timeline:
            tl_text = Text()
            for i, step in enumerate(rca.timeline, 1):
                tl_text.append(f"  {i}. {step}\n")
            self.console.print(
                Panel(tl_text, title="Timeline", border_style="blue")
            )

        # Confidence
        conf_color = {"high": "green", "medium": "yellow", "low": "red"}.get(
            rca.confidence, "white"
        )
        self.console.print(
            f"  Confidence: [{conf_color}]{rca.confidence.upper()}[/{conf_color}]\n"
        )

        # Recommendations
        if rca.recommendations:
            self.console.print(
                Text("\n RECOMMENDATIONS\n", style="bold underline green")
            )

            for i, rec in enumerate(rca.recommendations, 1):
                color = CRITICALITY_COLORS.get(rec.priority, "white")
                icon = CRITICALITY_ICONS.get(rec.priority, "")

                header = Text()
                header.append(f"{icon} ", style=color)
                header.append(f"[{rec.priority.value.upper()}] ", style=color)
                header.append(rec.title, style="bold")

                content = Text()
                content.append(f"\n{rec.description}\n")

                if rec.category:
                    content.append(f"\nCategory: ", style="bold")
                    content.append(f"{rec.category}\n")

                if rec.action_items:
                    content.append("\nAction items:\n", style="bold")
                    for item in rec.action_items:
                        content.append(f"  \u25b6 {item}\n", style="green")

                self.console.print(
                    Panel(content, title=header, border_style=color, padding=(0, 1))
                )
                self.console.print()

    def _print_footer(self, report: AnalysisReport) -> None:
        self.console.print(
            Panel(
                f"[dim]Report generated at {report.generated_at.strftime('%Y-%m-%d %H:%M:%S')} | "
                f"{report.total_events_ingested:,} events | "
                f"{len(report.findings)} findings[/dim]",
                border_style="dim",
            )
        )

    # ── JSON output ────────────────────────────────────────────

    def to_json(self, report: AnalysisReport) -> str:
        """Serialize the report to JSON."""
        return json.dumps(self._report_to_dict(report), indent=2, default=str)

    def _report_to_dict(self, report: AnalysisReport) -> dict:
        result = {
            "generated_at": report.generated_at.isoformat(),
            "source_files": report.source_files,
            "total_events_ingested": report.total_events_ingested,
            "events_by_source": report.events_by_source,
            "findings_summary": {
                "total": len(report.findings),
                "critical": report.critical_count,
                "high": report.high_count,
            },
            "findings": [self._finding_to_dict(f) for f in report.sorted_findings()],
        }

        if report.rca:
            result["root_cause_analysis"] = self._rca_to_dict(report.rca)

        return result

    def _finding_to_dict(self, f: AnomalyFinding) -> dict:
        return {
            "id": f.finding_id,
            "title": f.title,
            "description": f.description,
            "criticality": f.criticality.value,
            "source": f.source.value,
            "affected_hosts": f.affected_hosts,
            "affected_services": f.affected_services,
            "event_count": f.event_count(),
            "detection_method": f.detection_method,
            "evidence": f.evidence,
            "first_seen": f.first_seen.isoformat() if f.first_seen else None,
            "last_seen": f.last_seen.isoformat() if f.last_seen else None,
        }

    def _rca_to_dict(self, rca: RootCauseAnalysis) -> dict:
        return {
            "summary": rca.summary,
            "root_cause": rca.root_cause,
            "impact": rca.impact,
            "timeline": rca.timeline,
            "confidence": rca.confidence,
            "recommendations": [
                {
                    "title": r.title,
                    "description": r.description,
                    "priority": r.priority.value,
                    "category": r.category,
                    "action_items": r.action_items,
                }
                for r in rca.recommendations
            ],
        }

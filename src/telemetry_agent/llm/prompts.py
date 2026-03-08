"""
Prompt templates for LLM-based root cause analysis.

Converts structured telemetry findings into well-engineered prompts
that guide the LLM to produce actionable root cause analysis.
"""

from __future__ import annotations

from telemetry_agent.models import AnalysisReport, AnomalyFinding


SYSTEM_PROMPT = """\
You are an expert Site Reliability Engineer (SRE) and systems analyst. \
You specialize in root cause analysis of production incidents across \
infrastructure, networking, application, security, and observability domains.

Your task is to analyze telemetry findings and provide:
1. A concise summary of the overall system health
2. Root cause analysis for the identified issues
3. Impact assessment
4. A timeline of events (if temporal data is available)
5. Prioritized, actionable recommendations to resolve each issue

Be specific and technical. Reference actual metric values, hosts, \
services, and timestamps from the data. Avoid generic advice."""


def build_rca_prompt(report: AnalysisReport) -> str:
    """
    Build the user prompt for root cause analysis from the analysis report.
    Summarizes findings into a structured format the LLM can reason over.
    """
    sections: list[str] = []

    # Overview
    sections.append("## TELEMETRY ANALYSIS CONTEXT\n")
    sections.append(f"Total events ingested: {report.total_events_ingested}")
    sections.append(f"Source files: {len(report.source_files)}")
    sections.append(f"Events by source:")
    for source, count in sorted(report.events_by_source.items()):
        sections.append(f"  - {source}: {count}")

    sections.append(f"\nTotal anomalies detected: {len(report.findings)}")
    sections.append(f"Critical: {report.critical_count}")
    sections.append(f"High: {report.high_count}")

    # Detailed findings
    sections.append("\n---\n## ANOMALY FINDINGS\n")

    sorted_findings = report.sorted_findings()
    for i, finding in enumerate(sorted_findings, 1):
        sections.append(f"### Finding {i}: [{finding.criticality.value.upper()}] {finding.title}")
        sections.append(f"**Description:** {finding.description}")
        sections.append(f"**Source category:** {finding.source.value}")
        sections.append(f"**Detection method:** {finding.detection_method}")

        if finding.affected_hosts:
            sections.append(f"**Affected hosts:** {', '.join(finding.affected_hosts)}")
        if finding.affected_services:
            sections.append(f"**Affected services:** {', '.join(finding.affected_services)}")

        if finding.first_seen:
            sections.append(f"**First seen:** {finding.first_seen.isoformat()}")
        if finding.last_seen:
            sections.append(f"**Last seen:** {finding.last_seen.isoformat()}")

        sections.append(f"**Event count:** {finding.event_count()}")

        if finding.evidence:
            sections.append("**Evidence:**")
            for ev in finding.evidence[:15]:
                sections.append(f"  - {ev}")

        sections.append("")  # blank line between findings

    # Instructions
    sections.append("---\n## ANALYSIS REQUEST\n")
    sections.append(
        "Based on the above telemetry findings, provide a root cause analysis "
        "in the following JSON format:\n"
    )
    sections.append("""\
```json
{
  "summary": "Brief 1-2 sentence summary of overall system health",
  "root_cause": "Detailed technical explanation of the most likely root cause(s)",
  "impact": "Description of the business and technical impact",
  "timeline": [
    "Chronological list of events leading to and during the incident"
  ],
  "confidence": "high|medium|low",
  "recommendations": [
    {
      "title": "Short title",
      "description": "Detailed explanation",
      "priority": "critical|high|medium|low",
      "category": "configuration|scaling|security|code|monitoring|network|infrastructure",
      "action_items": [
        "Specific step 1",
        "Specific step 2"
      ]
    }
  ]
}
```""")

    sections.append(
        "\nIMPORTANT: Return ONLY valid JSON. No markdown outside the JSON block. "
        "Provide at least one recommendation for each finding. "
        "Prioritize recommendations by impact and urgency."
    )

    return "\n".join(sections)


def build_finding_prompt(finding: AnomalyFinding) -> str:
    """Build a focused prompt for analyzing a single finding."""
    parts = [
        f"Analyze this specific anomaly finding:\n",
        f"Title: {finding.title}",
        f"Criticality: {finding.criticality.value}",
        f"Description: {finding.description}",
        f"Source: {finding.source.value}",
        f"Detection: {finding.detection_method}",
    ]

    if finding.affected_hosts:
        parts.append(f"Affected hosts: {', '.join(finding.affected_hosts)}")
    if finding.affected_services:
        parts.append(f"Affected services: {', '.join(finding.affected_services)}")
    if finding.evidence:
        parts.append("Evidence:")
        for ev in finding.evidence[:10]:
            parts.append(f"  - {ev}")

    parts.append(
        "\nProvide: (1) likely root cause, (2) impact assessment, "
        "(3) specific remediation steps. Be concise and technical."
    )

    return "\n".join(parts)

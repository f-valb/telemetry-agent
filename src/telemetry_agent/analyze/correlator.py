"""
Event correlator — groups related findings across telemetry sources.

Correlation strategies:
  1. Time-based: events within a time window are likely related
  2. Host/service-based: events on the same host or service
  3. Trace-based: events sharing a trace ID (distributed tracing)
"""

from __future__ import annotations

from collections import defaultdict
from datetime import timedelta

from telemetry_agent.models import AnomalyFinding, TelemetryEvent


def correlate_findings(
    findings: list[AnomalyFinding],
    events: list[TelemetryEvent],
    time_window_minutes: int = 5,
) -> list[AnomalyFinding]:
    """
    Merge or enrich findings that are likely related.
    Findings affecting the same host/service within a time window
    get cross-referenced.
    """
    if len(findings) <= 1:
        return findings

    # Build host/service → finding index
    host_index: dict[str, list[int]] = defaultdict(list)
    service_index: dict[str, list[int]] = defaultdict(list)

    for i, f in enumerate(findings):
        for h in f.affected_hosts:
            if h:
                host_index[h].append(i)
        for s in f.affected_services:
            if s:
                service_index[s].append(i)

    # Cross-reference co-located findings
    window = timedelta(minutes=time_window_minutes)
    merged_pairs: set[tuple[int, int]] = set()

    for key_index in (host_index, service_index):
        for _location, indices in key_index.items():
            if len(indices) < 2:
                continue

            for i in range(len(indices)):
                for j in range(i + 1, len(indices)):
                    fi = findings[indices[i]]
                    fj = findings[indices[j]]

                    # Check time overlap
                    if _findings_overlap_in_time(fi, fj, window):
                        pair = tuple(sorted([indices[i], indices[j]]))
                        merged_pairs.add(pair)

    # Enrich findings with cross-references
    for i, j in merged_pairs:
        fi = findings[i]
        fj = findings[j]

        # Add cross-reference evidence
        fi.evidence.append(
            f"[correlated] Related finding: {fj.title} "
            f"({fj.criticality.value})"
        )
        fj.evidence.append(
            f"[correlated] Related finding: {fi.title} "
            f"({fi.criticality.value})"
        )

        # Merge affected hosts/services
        fi.affected_hosts = list(set(fi.affected_hosts + fj.affected_hosts))
        fi.affected_services = list(set(fi.affected_services + fj.affected_services))
        fj.affected_hosts = list(set(fj.affected_hosts + fi.affected_hosts))
        fj.affected_services = list(set(fj.affected_services + fi.affected_services))

    # Also try trace-based correlation
    _correlate_by_trace(findings, events)

    return findings


def _findings_overlap_in_time(
    f1: AnomalyFinding,
    f2: AnomalyFinding,
    window: timedelta,
) -> bool:
    """Check if two findings have events within the time window."""
    if f1.first_seen and f2.first_seen:
        if abs(f1.first_seen - f2.first_seen) <= window:
            return True
    if f1.last_seen and f2.last_seen:
        if abs(f1.last_seen - f2.last_seen) <= window:
            return True
    if f1.first_seen and f2.last_seen:
        if abs(f1.first_seen - f2.last_seen) <= window:
            return True
    return False


def _correlate_by_trace(
    findings: list[AnomalyFinding],
    events: list[TelemetryEvent],
) -> None:
    """
    If findings contain events that share trace IDs,
    enrich them with trace context.
    """
    # Build trace_id → events index from ALL events
    trace_index: dict[str, list[TelemetryEvent]] = defaultdict(list)
    for e in events:
        if e.trace_id:
            trace_index[e.trace_id].append(e)

    for finding in findings:
        finding_trace_ids = set()
        for e in finding.related_events:
            if e.trace_id:
                finding_trace_ids.add(e.trace_id)

        if not finding_trace_ids:
            continue

        # Find other events in the same traces
        trace_context_events = []
        for tid in finding_trace_ids:
            for e in trace_index.get(tid, []):
                if e not in finding.related_events:
                    trace_context_events.append(e)

        if trace_context_events:
            # Add trace context as evidence
            services_in_trace = set(e.service for e in trace_context_events if e.service)
            if services_in_trace:
                finding.evidence.append(
                    f"[trace] Involves services: {', '.join(sorted(services_in_trace))}"
                )
            finding.affected_services = list(set(
                finding.affected_services + list(services_in_trace)
            ))

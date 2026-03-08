"""
Anomaly detection for telemetry data.

Uses statistical methods (z-score, threshold breach) and pattern
matching to identify anomalies across all telemetry sources.
"""

from __future__ import annotations

import math
from collections import defaultdict
from datetime import datetime

from telemetry_agent.models import (
    AnomalyFinding,
    Criticality,
    EventSeverity,
    TelemetryEvent,
    TelemetrySource,
)


def detect_anomalies(events: list[TelemetryEvent]) -> list[AnomalyFinding]:
    """Run all anomaly detection methods and return findings."""
    findings: list[AnomalyFinding] = []

    findings.extend(_detect_severity_anomalies(events))
    findings.extend(_detect_metric_anomalies(events))
    findings.extend(_detect_error_spikes(events))
    findings.extend(_detect_high_latency(events))
    findings.extend(_detect_security_anomalies(events))
    findings.extend(_detect_status_code_anomalies(events))

    return findings


# ── Severity-based detection ───────────────────────────────────

def _detect_severity_anomalies(events: list[TelemetryEvent]) -> list[AnomalyFinding]:
    """Group high-severity events into findings."""
    findings: list[AnomalyFinding] = []

    # Group error+ events by (source, host, event_type)
    error_groups: dict[tuple, list[TelemetryEvent]] = defaultdict(list)
    for e in events:
        if e.severity in (EventSeverity.CRITICAL, EventSeverity.EMERGENCY, EventSeverity.ALERT):
            key = (e.source, e.host or e.service, e.event_type)
            error_groups[key].append(e)

    for (source, location, etype), group in error_groups.items():
        timestamps = [e.timestamp for e in group if e.timestamp]
        finding = AnomalyFinding(
            title=f"Critical events: {etype or 'unknown'} on {location or 'unknown'}",
            description=(
                f"{len(group)} critical/emergency event(s) detected "
                f"for {etype or 'untyped'} on {location or 'unknown host/service'}."
            ),
            criticality=Criticality.CRITICAL,
            source=source,
            affected_hosts=[location] if location else [],
            related_events=group,
            evidence=[e.summary() for e in group[:10]],
            detection_method="severity_filter",
            first_seen=min(timestamps) if timestamps else None,
            last_seen=max(timestamps) if timestamps else None,
        )
        findings.append(finding)

    return findings


# ── Statistical metric anomaly detection ───────────────────────

def _detect_metric_anomalies(events: list[TelemetryEvent]) -> list[AnomalyFinding]:
    """
    Detect anomalies in numeric metrics using z-score analysis.
    Groups metrics by (metric_name, host) and flags outliers.
    """
    findings: list[AnomalyFinding] = []

    # Group numeric metrics
    metric_groups: dict[tuple, list[TelemetryEvent]] = defaultdict(list)
    for e in events:
        if e.metric_value is not None and e.metric_name:
            key = (e.metric_name, e.host or e.service)
            metric_groups[key].append(e)

    for (metric_name, location), group in metric_groups.items():
        values = [e.metric_value for e in group if e.metric_value is not None]
        if len(values) < 3:
            # Not enough data for statistical analysis; check thresholds
            for e in group:
                if e.threshold is not None and e.metric_value is not None:
                    if e.metric_value > e.threshold:
                        findings.append(AnomalyFinding(
                            title=f"Threshold breach: {metric_name} on {location}",
                            description=(
                                f"{metric_name} = {e.metric_value}{e.metric_unit} "
                                f"exceeds threshold {e.threshold}{e.metric_unit}."
                            ),
                            criticality=_metric_criticality(metric_name, e.metric_value, e.threshold),
                            source=e.source,
                            affected_hosts=[location] if location else [],
                            related_events=[e],
                            evidence=[e.summary()],
                            detection_method="threshold",
                        ))
            continue

        mean = sum(values) / len(values)
        variance = sum((v - mean) ** 2 for v in values) / len(values)
        std_dev = math.sqrt(variance) if variance > 0 else 0

        if std_dev == 0:
            continue

        Z_THRESHOLD = 2.5
        outliers = []
        for e in group:
            if e.metric_value is not None:
                z_score = abs(e.metric_value - mean) / std_dev
                if z_score >= Z_THRESHOLD:
                    outliers.append((e, z_score))

        if outliers:
            outlier_events = [o[0] for o in outliers]
            timestamps = [e.timestamp for e in outlier_events if e.timestamp]

            max_val = max(e.metric_value for e in outlier_events if e.metric_value is not None)
            criticality = _metric_criticality(metric_name, max_val)

            findings.append(AnomalyFinding(
                title=f"Metric anomaly: {metric_name} on {location}",
                description=(
                    f"{len(outliers)} outlier(s) detected for {metric_name} "
                    f"(mean={mean:.2f}, std={std_dev:.2f}). "
                    f"Max z-score: {max(z for _, z in outliers):.2f}."
                ),
                criticality=criticality,
                source=outlier_events[0].source if outlier_events else TelemetrySource.UNKNOWN,
                affected_hosts=[location] if location else [],
                related_events=outlier_events,
                evidence=[
                    f"{e.summary()} (z-score: {z:.2f})" for e, z in outliers[:10]
                ],
                detection_method="z_score",
                first_seen=min(timestamps) if timestamps else None,
                last_seen=max(timestamps) if timestamps else None,
            ))

    return findings


# ── Error rate spikes ──────────────────────────────────────────

def _detect_error_spikes(events: list[TelemetryEvent]) -> list[AnomalyFinding]:
    """Detect unusually high error rates per service."""
    findings: list[AnomalyFinding] = []

    service_events: dict[str, list[TelemetryEvent]] = defaultdict(list)
    for e in events:
        svc = e.service or e.host
        if svc:
            service_events[svc].append(e)

    for svc, svc_events in service_events.items():
        total = len(svc_events)
        if total < 5:
            continue

        errors = [e for e in svc_events if e.severity in (
            EventSeverity.ERROR, EventSeverity.CRITICAL,
            EventSeverity.EMERGENCY, EventSeverity.ALERT,
        )]
        error_rate = len(errors) / total * 100

        if error_rate >= 5:  # 5%+ error rate is notable
            criticality = Criticality.INFO
            if error_rate >= 50:
                criticality = Criticality.CRITICAL
            elif error_rate >= 25:
                criticality = Criticality.HIGH
            elif error_rate >= 10:
                criticality = Criticality.MEDIUM
            else:
                criticality = Criticality.LOW

            timestamps = [e.timestamp for e in errors if e.timestamp]
            findings.append(AnomalyFinding(
                title=f"High error rate on {svc}",
                description=(
                    f"Error rate of {error_rate:.1f}% ({len(errors)}/{total} events) "
                    f"detected for service/host '{svc}'."
                ),
                criticality=criticality,
                source=errors[0].source if errors else TelemetrySource.UNKNOWN,
                affected_services=[svc],
                related_events=errors[:20],
                evidence=[e.summary() for e in errors[:10]],
                detection_method="error_rate",
                first_seen=min(timestamps) if timestamps else None,
                last_seen=max(timestamps) if timestamps else None,
            ))

    return findings


# ── High latency ───────────────────────────────────────────────

def _detect_high_latency(events: list[TelemetryEvent]) -> list[AnomalyFinding]:
    """Detect services with abnormally high latency."""
    findings: list[AnomalyFinding] = []

    # Group by service
    latency_groups: dict[str, list[TelemetryEvent]] = defaultdict(list)
    for e in events:
        if e.duration_ms is not None and e.duration_ms > 0:
            svc = e.service or e.host or "unknown"
            latency_groups[svc].append(e)

    for svc, group in latency_groups.items():
        durations = [e.duration_ms for e in group if e.duration_ms is not None]
        if len(durations) < 2:
            continue

        # P95 and P99 calculation
        sorted_d = sorted(durations)
        p50 = sorted_d[len(sorted_d) // 2]
        p95_idx = int(len(sorted_d) * 0.95)
        p99_idx = int(len(sorted_d) * 0.99)
        p95 = sorted_d[min(p95_idx, len(sorted_d) - 1)]
        p99 = sorted_d[min(p99_idx, len(sorted_d) - 1)]

        # Flag if P95 is very high
        if p95 >= 2000:  # > 2 seconds
            criticality = Criticality.LOW
            if p95 >= 10000:
                criticality = Criticality.CRITICAL
            elif p95 >= 5000:
                criticality = Criticality.HIGH
            elif p95 >= 3000:
                criticality = Criticality.MEDIUM

            slow_events = [e for e in group if e.duration_ms and e.duration_ms >= p95]
            timestamps = [e.timestamp for e in slow_events if e.timestamp]

            findings.append(AnomalyFinding(
                title=f"High latency on {svc}",
                description=(
                    f"Service '{svc}' has elevated latency. "
                    f"P50={p50:.0f}ms, P95={p95:.0f}ms, P99={p99:.0f}ms "
                    f"across {len(durations)} observations."
                ),
                criticality=criticality,
                source=group[0].source,
                affected_services=[svc],
                related_events=slow_events[:10],
                evidence=[
                    f"P50={p50:.0f}ms, P95={p95:.0f}ms, P99={p99:.0f}ms",
                    *[e.summary() for e in slow_events[:5]],
                ],
                detection_method="latency_percentile",
                first_seen=min(timestamps) if timestamps else None,
                last_seen=max(timestamps) if timestamps else None,
            ))

    return findings


# ── Security-specific anomalies ────────────────────────────────

def _detect_security_anomalies(events: list[TelemetryEvent]) -> list[AnomalyFinding]:
    """Detect security-related anomalies (brute force, unusual access patterns)."""
    findings: list[AnomalyFinding] = []

    security_events = [e for e in events if e.source == TelemetrySource.SECURITY]
    if not security_events:
        return findings

    # Auth failure clustering
    auth_failures: dict[str, list[TelemetryEvent]] = defaultdict(list)
    for e in security_events:
        etype = e.event_type.lower()
        if any(kw in etype for kw in ("auth_fail", "login_fail", "access_denied",
                                       "permission_denied", "unauthorized")):
            target = e.host or e.tags.get("target_host", "") or e.tags.get("target", "") or "unknown"
            auth_failures[target].append(e)

    for target, failures in auth_failures.items():
        if len(failures) >= 3:
            criticality = Criticality.MEDIUM
            if len(failures) >= 20:
                criticality = Criticality.CRITICAL
            elif len(failures) >= 10:
                criticality = Criticality.HIGH

            source_ips = list(set(
                e.tags.get("source_ip", "") or e.tags.get("src_ip", "")
                for e in failures if e.tags.get("source_ip") or e.tags.get("src_ip")
            ))

            timestamps = [e.timestamp for e in failures if e.timestamp]
            findings.append(AnomalyFinding(
                title=f"Repeated auth failures targeting {target}",
                description=(
                    f"{len(failures)} authentication failure(s) against '{target}'. "
                    f"Source IPs: {', '.join(source_ips[:5]) if source_ips else 'unknown'}. "
                    f"Possible brute force or credential stuffing attack."
                ),
                criticality=criticality,
                source=TelemetrySource.SECURITY,
                affected_hosts=[target],
                related_events=failures[:20],
                evidence=[e.summary() for e in failures[:10]],
                detection_method="security_pattern",
                first_seen=min(timestamps) if timestamps else None,
                last_seen=max(timestamps) if timestamps else None,
            ))

    # General security event severity aggregation
    critical_security = [
        e for e in security_events
        if e.severity in (EventSeverity.CRITICAL, EventSeverity.EMERGENCY)
        and not any(kw in e.event_type.lower() for kw in ("auth_fail", "login_fail"))
    ]
    if critical_security:
        timestamps = [e.timestamp for e in critical_security if e.timestamp]
        findings.append(AnomalyFinding(
            title="Critical security events detected",
            description=f"{len(critical_security)} critical security event(s) found.",
            criticality=Criticality.CRITICAL,
            source=TelemetrySource.SECURITY,
            affected_hosts=list(set(e.host for e in critical_security if e.host)),
            related_events=critical_security[:20],
            evidence=[e.summary() for e in critical_security[:10]],
            detection_method="severity_filter",
            first_seen=min(timestamps) if timestamps else None,
            last_seen=max(timestamps) if timestamps else None,
        ))

    return findings


# ── HTTP status code anomalies ─────────────────────────────────

def _detect_status_code_anomalies(events: list[TelemetryEvent]) -> list[AnomalyFinding]:
    """Detect high rates of 4xx/5xx HTTP responses."""
    findings: list[AnomalyFinding] = []

    service_status: dict[str, dict[str, list[TelemetryEvent]]] = defaultdict(
        lambda: defaultdict(list)
    )

    for e in events:
        if e.status_code is not None:
            svc = e.service or e.host or "unknown"
            if e.status_code >= 500:
                service_status[svc]["5xx"].append(e)
            elif e.status_code >= 400:
                service_status[svc]["4xx"].append(e)
            service_status[svc]["total"].append(e)

    for svc, buckets in service_status.items():
        total = len(buckets["total"])
        if total < 5:
            continue

        for code_class in ("5xx", "4xx"):
            errs = buckets[code_class]
            if not errs:
                continue

            rate = len(errs) / total * 100
            if rate < 5:
                continue

            if code_class == "5xx":
                criticality = Criticality.HIGH if rate >= 10 else Criticality.MEDIUM
            else:
                criticality = Criticality.MEDIUM if rate >= 20 else Criticality.LOW

            timestamps = [e.timestamp for e in errs if e.timestamp]
            findings.append(AnomalyFinding(
                title=f"High {code_class} rate on {svc}",
                description=(
                    f"{code_class} error rate of {rate:.1f}% ({len(errs)}/{total}) "
                    f"on service '{svc}'."
                ),
                criticality=criticality,
                source=errs[0].source,
                affected_services=[svc],
                related_events=errs[:15],
                evidence=[e.summary() for e in errs[:8]],
                detection_method="status_code_rate",
                first_seen=min(timestamps) if timestamps else None,
                last_seen=max(timestamps) if timestamps else None,
            ))

    return findings


# ── Helpers ────────────────────────────────────────────────────

def _metric_criticality(
    metric_name: str,
    value: float,
    threshold: float | None = None,
) -> Criticality:
    """Determine criticality based on metric value."""
    name = metric_name.lower()

    # Percentage-based metrics
    if any(k in name for k in ("cpu", "memory", "disk", "usage", "util")):
        if value >= 98:
            return Criticality.CRITICAL
        if value >= 95:
            return Criticality.HIGH
        if value >= 90:
            return Criticality.MEDIUM
        if value >= 80:
            return Criticality.LOW
        return Criticality.INFO

    # If threshold provided
    if threshold is not None and threshold > 0:
        ratio = value / threshold
        if ratio >= 2.0:
            return Criticality.CRITICAL
        if ratio >= 1.5:
            return Criticality.HIGH
        if ratio >= 1.2:
            return Criticality.MEDIUM
        return Criticality.LOW

    return Criticality.MEDIUM

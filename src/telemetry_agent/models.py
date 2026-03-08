"""
Data models for normalized telemetry events.

All telemetry sources (infra, network, app, security, OpenTelemetry)
are normalized into a common TelemetryEvent model for unified analysis.
"""

from __future__ import annotations

import uuid
from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum
from typing import Any


class TelemetrySource(str, Enum):
    """Categories of telemetry data sources."""

    INFRASTRUCTURE = "infrastructure"
    NETWORK = "network"
    APPLICATION = "application"
    SECURITY = "security"
    OPENTELEMETRY = "opentelemetry"
    UNKNOWN = "unknown"


class Criticality(str, Enum):
    """Criticality levels for identified issues."""

    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"

    @property
    def rank(self) -> int:
        return {
            Criticality.CRITICAL: 5,
            Criticality.HIGH: 4,
            Criticality.MEDIUM: 3,
            Criticality.LOW: 2,
            Criticality.INFO: 1,
        }[self]

    def __lt__(self, other: Criticality) -> bool:
        return self.rank < other.rank


class EventSeverity(str, Enum):
    """Severity of a raw telemetry event."""

    EMERGENCY = "emergency"
    ALERT = "alert"
    CRITICAL = "critical"
    ERROR = "error"
    WARNING = "warning"
    NOTICE = "notice"
    INFO = "info"
    DEBUG = "debug"


@dataclass
class TelemetryEvent:
    """
    Unified telemetry event — the common internal representation
    that all parsers normalize their data into.
    """

    # Identity
    event_id: str = field(default_factory=lambda: str(uuid.uuid4())[:12])
    source: TelemetrySource = TelemetrySource.UNKNOWN
    source_file: str = ""

    # Timing
    timestamp: datetime | None = None
    duration_ms: float | None = None

    # Location / origin
    host: str = ""
    service: str = ""
    environment: str = ""
    component: str = ""

    # Event data
    event_type: str = ""          # e.g., "cpu_usage", "http_request", "auth_failure"
    severity: EventSeverity = EventSeverity.INFO
    message: str = ""
    raw_data: dict[str, Any] = field(default_factory=dict)

    # Metrics (for numeric telemetry)
    metric_name: str = ""
    metric_value: float | None = None
    metric_unit: str = ""
    threshold: float | None = None  # expected threshold, if known

    # Trace / span context (for distributed tracing)
    trace_id: str = ""
    span_id: str = ""
    parent_span_id: str = ""
    status_code: int | None = None

    # Tags for flexible metadata
    tags: dict[str, str] = field(default_factory=dict)

    @property
    def is_anomalous(self) -> bool:
        """Quick check if the event's severity suggests a problem."""
        return self.severity in (
            EventSeverity.EMERGENCY,
            EventSeverity.ALERT,
            EventSeverity.CRITICAL,
            EventSeverity.ERROR,
        )

    def summary(self) -> str:
        """One-line summary of this event."""
        ts = self.timestamp.isoformat() if self.timestamp else "no-timestamp"
        loc = self.host or self.service or "unknown-source"
        if self.metric_name and self.metric_value is not None:
            return f"[{ts}] {loc} | {self.metric_name}={self.metric_value}{self.metric_unit}"
        return f"[{ts}] {loc} | {self.event_type}: {self.message[:120]}"


@dataclass
class AnomalyFinding:
    """An anomaly detected during analysis."""

    finding_id: str = field(default_factory=lambda: str(uuid.uuid4())[:8])
    title: str = ""
    description: str = ""
    criticality: Criticality = Criticality.INFO
    source: TelemetrySource = TelemetrySource.UNKNOWN
    affected_hosts: list[str] = field(default_factory=list)
    affected_services: list[str] = field(default_factory=list)
    related_events: list[TelemetryEvent] = field(default_factory=list)
    evidence: list[str] = field(default_factory=list)  # human-readable evidence lines
    detection_method: str = ""  # e.g., "z_score", "threshold", "pattern"
    first_seen: datetime | None = None
    last_seen: datetime | None = None

    def event_count(self) -> int:
        return len(self.related_events)


@dataclass
class RootCauseAnalysis:
    """Complete RCA report produced by the LLM."""

    summary: str = ""
    root_cause: str = ""
    impact: str = ""
    timeline: list[str] = field(default_factory=list)
    recommendations: list[Recommendation] = field(default_factory=list)
    confidence: str = ""  # "high", "medium", "low"
    raw_llm_response: str = ""


@dataclass
class Recommendation:
    """A single actionable recommendation."""

    title: str = ""
    description: str = ""
    priority: Criticality = Criticality.MEDIUM
    category: str = ""  # "configuration", "scaling", "security", "code", "monitoring"
    action_items: list[str] = field(default_factory=list)


@dataclass
class AnalysisReport:
    """The final output combining all findings and RCA."""

    generated_at: datetime = field(default_factory=datetime.now)
    source_files: list[str] = field(default_factory=list)
    total_events_ingested: int = 0
    events_by_source: dict[str, int] = field(default_factory=dict)
    findings: list[AnomalyFinding] = field(default_factory=list)
    rca: RootCauseAnalysis | None = None

    @property
    def critical_count(self) -> int:
        return sum(1 for f in self.findings if f.criticality == Criticality.CRITICAL)

    @property
    def high_count(self) -> int:
        return sum(1 for f in self.findings if f.criticality == Criticality.HIGH)

    def sorted_findings(self) -> list[AnomalyFinding]:
        """Return findings sorted by criticality (highest first)."""
        return sorted(self.findings, key=lambda f: f.criticality.rank, reverse=True)

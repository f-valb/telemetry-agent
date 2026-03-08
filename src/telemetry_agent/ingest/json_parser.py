"""
JSON file parser for structured telemetry data.

Handles JSON files containing infrastructure metrics, network events,
application transactions, and security events in common formats.
"""

from __future__ import annotations

import json
from pathlib import Path

from telemetry_agent.models import (
    EventSeverity,
    TelemetryEvent,
    TelemetrySource,
)

from .base import BaseParser, infer_severity_from_value, parse_timestamp


# Map common severity strings to our enum
SEVERITY_MAP = {
    "emergency": EventSeverity.EMERGENCY,
    "emerg": EventSeverity.EMERGENCY,
    "alert": EventSeverity.ALERT,
    "critical": EventSeverity.CRITICAL,
    "crit": EventSeverity.CRITICAL,
    "error": EventSeverity.ERROR,
    "err": EventSeverity.ERROR,
    "warning": EventSeverity.WARNING,
    "warn": EventSeverity.WARNING,
    "notice": EventSeverity.NOTICE,
    "info": EventSeverity.INFO,
    "informational": EventSeverity.INFO,
    "debug": EventSeverity.DEBUG,
    "trace": EventSeverity.DEBUG,
}


def _map_severity(raw: str | None) -> EventSeverity:
    if raw is None:
        return EventSeverity.INFO
    return SEVERITY_MAP.get(raw.lower().strip(), EventSeverity.INFO)


class JsonTelemetryParser(BaseParser):
    """
    Parses generic JSON telemetry files.

    Expects either:
      - A JSON array of event objects: [{ ... }, { ... }]
      - A JSON object with an "events", "records", "data", or "metrics" key
        containing an array.
    """

    @property
    def name(self) -> str:
        return "JSON Telemetry Parser"

    def can_parse(self, file_path: Path, sample_data: str | None = None) -> bool:
        return file_path.suffix.lower() in (".json",)

    def parse(self, file_path: Path) -> list[TelemetryEvent]:
        raw = json.loads(file_path.read_text(encoding="utf-8"))
        records = self._extract_records(raw)
        events = []
        for rec in records:
            event = self._normalize_record(rec, str(file_path))
            events.append(event)
        return events

    # ── internals ──────────────────────────────────────────────

    def _extract_records(self, raw: dict | list) -> list[dict]:
        """Pull the array of records from various JSON structures."""
        if isinstance(raw, list):
            return raw

        if isinstance(raw, dict):
            for key in ("events", "records", "data", "metrics", "logs",
                        "traces", "spans", "alerts", "items", "results"):
                if key in raw and isinstance(raw[key], list):
                    return raw[key]

            # Single-event object
            return [raw]

        return []

    def _normalize_record(self, rec: dict, source_file: str) -> TelemetryEvent:
        """Convert a raw JSON object into a TelemetryEvent."""
        source = self._detect_source(rec)

        # Timestamp
        ts_raw = (
            rec.get("timestamp")
            or rec.get("@timestamp")
            or rec.get("time")
            or rec.get("datetime")
            or rec.get("created_at")
            or rec.get("start_time")
        )
        timestamp = parse_timestamp(ts_raw)

        # Host / service
        host = str(
            rec.get("host")
            or rec.get("hostname")
            or rec.get("node")
            or rec.get("server")
            or rec.get("source_host")
            or ""
        )
        service = str(
            rec.get("service")
            or rec.get("service_name")
            or rec.get("application")
            or rec.get("app")
            or ""
        )
        environment = str(rec.get("environment") or rec.get("env") or "")
        component = str(rec.get("component") or rec.get("module") or "")

        # Event type
        event_type = str(
            rec.get("event_type")
            or rec.get("type")
            or rec.get("metric_name")
            or rec.get("name")
            or rec.get("event")
            or ""
        )

        # Message
        message = str(
            rec.get("message")
            or rec.get("msg")
            or rec.get("description")
            or rec.get("summary")
            or ""
        )

        # Severity
        sev_raw = (
            rec.get("severity")
            or rec.get("level")
            or rec.get("log_level")
            or rec.get("priority")
        )
        severity = _map_severity(str(sev_raw) if sev_raw is not None else None)

        # Metrics
        metric_name = str(rec.get("metric_name") or rec.get("metric") or rec.get("name") or "")
        metric_value = None
        for vk in ("value", "metric_value", "measurement", "reading"):
            if vk in rec and rec[vk] is not None:
                try:
                    metric_value = float(rec[vk])
                except (ValueError, TypeError):
                    pass
                break
        metric_unit = str(rec.get("unit") or rec.get("metric_unit") or "")
        threshold = None
        for tk in ("threshold", "limit", "max"):
            if tk in rec and rec[tk] is not None:
                try:
                    threshold = float(rec[tk])
                except (ValueError, TypeError):
                    pass
                break

        # Auto-infer severity from metric values if severity wasn't explicitly set
        if sev_raw is None and metric_name and metric_value is not None:
            inferred = infer_severity_from_value(metric_name, metric_value, threshold)
            severity = _map_severity(inferred)

        # Duration
        duration_ms = None
        for dk in ("duration_ms", "duration", "elapsed_ms", "response_time",
                    "response_time_ms", "latency", "latency_ms"):
            if dk in rec and rec[dk] is not None:
                try:
                    duration_ms = float(rec[dk])
                except (ValueError, TypeError):
                    pass
                break

        # Trace context
        trace_id = str(rec.get("trace_id") or rec.get("traceId") or "")
        span_id = str(rec.get("span_id") or rec.get("spanId") or "")
        parent_span_id = str(rec.get("parent_span_id") or rec.get("parentSpanId") or "")

        # Status code
        status_code = None
        for sk in ("status_code", "http_status", "status", "response_code"):
            if sk in rec:
                try:
                    status_code = int(rec[sk])
                except (ValueError, TypeError):
                    pass
                break

        # Tags — collect remaining useful fields
        skip_keys = {
            "timestamp", "@timestamp", "time", "datetime", "created_at", "start_time",
            "host", "hostname", "node", "server", "source_host",
            "service", "service_name", "application", "app",
            "environment", "env", "component", "module",
            "event_type", "type", "metric_name", "name", "event",
            "message", "msg", "description", "summary",
            "severity", "level", "log_level", "priority",
            "value", "metric_value", "measurement", "reading",
            "unit", "metric_unit", "threshold", "limit", "max",
            "duration_ms", "duration", "elapsed_ms", "response_time",
            "response_time_ms", "latency", "latency_ms",
            "trace_id", "traceId", "span_id", "spanId",
            "parent_span_id", "parentSpanId",
            "status_code", "http_status", "status", "response_code",
        }
        tags = {}
        for k, v in rec.items():
            if k not in skip_keys and isinstance(v, (str, int, float, bool)):
                tags[k] = str(v)

        return TelemetryEvent(
            source=source,
            source_file=source_file,
            timestamp=timestamp,
            duration_ms=duration_ms,
            host=host,
            service=service,
            environment=environment,
            component=component,
            event_type=event_type,
            severity=severity,
            message=message,
            raw_data=rec,
            metric_name=metric_name,
            metric_value=metric_value,
            metric_unit=metric_unit,
            threshold=threshold,
            trace_id=trace_id,
            span_id=span_id,
            parent_span_id=parent_span_id,
            status_code=status_code,
            tags=tags,
        )

    def _detect_source(self, rec: dict) -> TelemetrySource:
        """Heuristic to determine the telemetry source category."""
        all_keys = set(rec.keys())
        all_text = " ".join(str(v) for v in rec.values() if isinstance(v, str)).lower()

        # OpenTelemetry markers
        if any(k in all_keys for k in ("traceId", "trace_id", "spanId", "span_id",
                                         "instrumentationScope", "scopeSpans",
                                         "resourceSpans")):
            return TelemetrySource.OPENTELEMETRY

        # Security markers
        security_keywords = {"auth", "login", "firewall", "intrusion", "threat",
                             "vulnerability", "permission", "access_denied",
                             "brute_force", "malware", "cve", "attack"}
        event_type = str(rec.get("event_type") or rec.get("type") or "").lower()
        if any(kw in event_type for kw in security_keywords) or \
           any(kw in all_text for kw in security_keywords):
            return TelemetrySource.SECURITY

        # Network markers
        network_keywords = {"packet", "bandwidth", "throughput", "latency",
                            "packet_loss", "interface", "tcp", "udp", "dns",
                            "bgp", "route", "network"}
        if any(kw in event_type for kw in network_keywords) or \
           any(k in all_keys for k in ("src_ip", "dst_ip", "src_port", "dst_port",
                                        "protocol", "interface")):
            return TelemetrySource.NETWORK

        # Application markers
        app_keywords = {"http", "request", "transaction", "endpoint", "api",
                        "response_time", "status_code", "method", "path"}
        if any(kw in event_type for kw in app_keywords) or \
           any(k in all_keys for k in ("method", "path", "endpoint", "url",
                                        "http_status", "response_time")):
            return TelemetrySource.APPLICATION

        # Infrastructure markers
        infra_keywords = {"cpu", "memory", "disk", "load", "uptime", "swap",
                          "inode", "filesystem", "process", "container"}
        if any(kw in event_type for kw in infra_keywords) or \
           any(kw in str(rec.get("metric_name", "")).lower() for kw in infra_keywords):
            return TelemetrySource.INFRASTRUCTURE

        return TelemetrySource.UNKNOWN

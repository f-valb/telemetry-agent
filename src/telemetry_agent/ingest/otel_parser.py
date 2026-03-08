"""
OpenTelemetry OTLP JSON parser.

Handles OTLP JSON export format for traces, metrics, and logs
as defined by the OpenTelemetry specification.
"""

from __future__ import annotations

import json
from pathlib import Path

from telemetry_agent.models import (
    EventSeverity,
    TelemetryEvent,
    TelemetrySource,
)

from .base import BaseParser, parse_timestamp


# OTel status codes
OTEL_STATUS_OK = 1
OTEL_STATUS_ERROR = 2

# OTel severity number ranges
OTEL_SEV_MAP = {
    range(1, 5): EventSeverity.DEBUG,
    range(5, 9): EventSeverity.INFO,
    range(9, 13): EventSeverity.WARNING,
    range(13, 17): EventSeverity.ERROR,
    range(17, 21): EventSeverity.CRITICAL,
    range(21, 25): EventSeverity.EMERGENCY,
}


def _otel_severity(sev_number: int | None, sev_text: str | None) -> EventSeverity:
    """Map OTel severity number or text to our EventSeverity."""
    if sev_number is not None:
        for rng, sev in OTEL_SEV_MAP.items():
            if sev_number in rng:
                return sev

    if sev_text:
        text = sev_text.lower()
        for key in ("fatal", "emergency"):
            if key in text:
                return EventSeverity.EMERGENCY
        if "error" in text:
            return EventSeverity.ERROR
        if "warn" in text:
            return EventSeverity.WARNING
        if "debug" in text or "trace" in text:
            return EventSeverity.DEBUG

    return EventSeverity.INFO


def _extract_attributes(attrs: list[dict] | dict | None) -> dict[str, str]:
    """Extract key-value pairs from OTel attribute arrays."""
    if attrs is None:
        return {}

    # Already a dict (simplified format)
    if isinstance(attrs, dict):
        return {k: str(v) for k, v in attrs.items()}

    # Array of {key, value} objects (standard OTLP format)
    result = {}
    for attr in attrs:
        key = attr.get("key", "")
        val = attr.get("value", {})
        if isinstance(val, dict):
            # OTel uses typed values like {"stringValue": "..."}, {"intValue": 42}
            for vk in ("stringValue", "intValue", "doubleValue", "boolValue"):
                if vk in val:
                    result[key] = str(val[vk])
                    break
        else:
            result[key] = str(val)
    return result


class OtelParser(BaseParser):
    """
    Parses OpenTelemetry OTLP JSON export files.

    Supports:
      - resourceSpans (traces)
      - resourceMetrics (metrics)
      - resourceLogs (logs)
    """

    @property
    def name(self) -> str:
        return "OpenTelemetry OTLP Parser"

    def can_parse(self, file_path: Path, sample_data: str | None = None) -> bool:
        if file_path.suffix.lower() != ".json":
            return False

        # Peek at the file to check for OTel structure
        try:
            text = file_path.read_text(encoding="utf-8")[:2000]
            return any(marker in text for marker in (
                "resourceSpans", "resourceMetrics", "resourceLogs",
                "scopeSpans", "scopeMetrics", "scopeLogs",
                "instrumentationScope",
            ))
        except Exception:
            return False

    def parse(self, file_path: Path) -> list[TelemetryEvent]:
        raw = json.loads(file_path.read_text(encoding="utf-8"))
        source_file = str(file_path)
        events: list[TelemetryEvent] = []

        if isinstance(raw, dict):
            # Traces
            for rs in raw.get("resourceSpans", []):
                events.extend(self._parse_resource_spans(rs, source_file))

            # Metrics
            for rm in raw.get("resourceMetrics", []):
                events.extend(self._parse_resource_metrics(rm, source_file))

            # Logs
            for rl in raw.get("resourceLogs", []):
                events.extend(self._parse_resource_logs(rl, source_file))

        return events

    # ── Traces ─────────────────────────────────────────────────

    def _parse_resource_spans(self, resource_span: dict, source_file: str) -> list[TelemetryEvent]:
        events = []
        resource = resource_span.get("resource", {})
        resource_attrs = _extract_attributes(resource.get("attributes"))

        service_name = resource_attrs.get("service.name", "")
        host = resource_attrs.get("host.name", "")
        env = resource_attrs.get("deployment.environment", "")

        for scope_span in resource_span.get("scopeSpans", []):
            scope = scope_span.get("scope", {})
            scope_name = scope.get("name", "")

            for span in scope_span.get("spans", []):
                span_attrs = _extract_attributes(span.get("attributes"))
                status = span.get("status", {})
                status_code_val = status.get("code", 0)

                severity = EventSeverity.INFO
                if status_code_val == OTEL_STATUS_ERROR:
                    severity = EventSeverity.ERROR

                # Duration
                start_ns = span.get("startTimeUnixNano")
                end_ns = span.get("endTimeUnixNano")
                duration_ms = None
                if start_ns and end_ns:
                    try:
                        duration_ms = (int(end_ns) - int(start_ns)) / 1_000_000
                    except (ValueError, TypeError):
                        pass

                # Timestamp
                timestamp = None
                if start_ns:
                    try:
                        timestamp = parse_timestamp(int(start_ns) / 1_000_000_000)
                    except (ValueError, TypeError):
                        pass

                # HTTP status code if available
                http_status = None
                for k in ("http.status_code", "http.response.status_code"):
                    if k in span_attrs:
                        try:
                            http_status = int(span_attrs[k])
                        except ValueError:
                            pass

                event = TelemetryEvent(
                    source=TelemetrySource.OPENTELEMETRY,
                    source_file=source_file,
                    timestamp=timestamp,
                    duration_ms=duration_ms,
                    host=host,
                    service=service_name,
                    environment=env,
                    component=scope_name,
                    event_type=f"span:{span.get('kind', 'INTERNAL')}",
                    severity=severity,
                    message=span.get("name", ""),
                    raw_data=span,
                    trace_id=span.get("traceId", ""),
                    span_id=span.get("spanId", ""),
                    parent_span_id=span.get("parentSpanId", ""),
                    status_code=http_status,
                    tags={**resource_attrs, **span_attrs},
                )
                events.append(event)

        return events

    # ── Metrics ────────────────────────────────────────────────

    def _parse_resource_metrics(self, resource_metric: dict, source_file: str) -> list[TelemetryEvent]:
        events = []
        resource = resource_metric.get("resource", {})
        resource_attrs = _extract_attributes(resource.get("attributes"))

        service_name = resource_attrs.get("service.name", "")
        host = resource_attrs.get("host.name", "")

        for scope_metric in resource_metric.get("scopeMetrics", []):
            for metric in scope_metric.get("metrics", []):
                metric_name = metric.get("name", "")
                unit = metric.get("unit", "")

                # Handle different metric types (gauge, sum, histogram)
                data_points = []
                for data_type in ("gauge", "sum", "histogram"):
                    if data_type in metric:
                        data_points = metric[data_type].get("dataPoints", [])
                        break

                for dp in data_points:
                    value = dp.get("asDouble") or dp.get("asInt")
                    if value is not None:
                        value = float(value)

                    ts = None
                    if dp.get("timeUnixNano"):
                        try:
                            ts = parse_timestamp(int(dp["timeUnixNano"]) / 1_000_000_000)
                        except (ValueError, TypeError):
                            pass

                    dp_attrs = _extract_attributes(dp.get("attributes"))

                    event = TelemetryEvent(
                        source=TelemetrySource.OPENTELEMETRY,
                        source_file=source_file,
                        timestamp=ts,
                        host=host,
                        service=service_name,
                        event_type="otel_metric",
                        severity=EventSeverity.INFO,
                        message=f"{metric_name}: {value} {unit}",
                        metric_name=metric_name,
                        metric_value=value,
                        metric_unit=unit,
                        tags={**resource_attrs, **dp_attrs},
                    )
                    events.append(event)

        return events

    # ── Logs ───────────────────────────────────────────────────

    def _parse_resource_logs(self, resource_log: dict, source_file: str) -> list[TelemetryEvent]:
        events = []
        resource = resource_log.get("resource", {})
        resource_attrs = _extract_attributes(resource.get("attributes"))

        service_name = resource_attrs.get("service.name", "")
        host = resource_attrs.get("host.name", "")

        for scope_log in resource_log.get("scopeLogs", []):
            for log_record in scope_log.get("logRecords", []):
                severity = _otel_severity(
                    log_record.get("severityNumber"),
                    log_record.get("severityText"),
                )

                ts = None
                if log_record.get("timeUnixNano"):
                    try:
                        ts = parse_timestamp(int(log_record["timeUnixNano"]) / 1_000_000_000)
                    except (ValueError, TypeError):
                        pass

                body = log_record.get("body", {})
                message = ""
                if isinstance(body, dict):
                    message = body.get("stringValue", str(body))
                elif isinstance(body, str):
                    message = body

                log_attrs = _extract_attributes(log_record.get("attributes"))

                event = TelemetryEvent(
                    source=TelemetrySource.OPENTELEMETRY,
                    source_file=source_file,
                    timestamp=ts,
                    host=host,
                    service=service_name,
                    event_type="otel_log",
                    severity=severity,
                    message=message,
                    trace_id=log_record.get("traceId", ""),
                    span_id=log_record.get("spanId", ""),
                    tags={**resource_attrs, **log_attrs},
                )
                events.append(event)

        return events

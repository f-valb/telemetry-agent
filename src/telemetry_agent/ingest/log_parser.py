"""
Raw log file parser for syslog, nginx, and generic application logs.
"""

from __future__ import annotations

from pathlib import Path

from telemetry_agent.models import (
    EventSeverity,
    TelemetryEvent,
    TelemetrySource,
)

from .base import (
    APP_LOG_PATTERN,
    NGINX_PATTERN,
    SYSLOG_PATTERN,
    BaseParser,
    parse_timestamp,
)


class LogFileParser(BaseParser):
    """
    Parses raw log files line-by-line.

    Supports:
      - Syslog format (RFC 3164)
      - Nginx/Apache combined log format
      - Generic application logs (timestamp + level + message)
    """

    @property
    def name(self) -> str:
        return "Log File Parser"

    def can_parse(self, file_path: Path, sample_data: str | None = None) -> bool:
        return file_path.suffix.lower() in (".log", ".txt", "")

    def parse(self, file_path: Path) -> list[TelemetryEvent]:
        events: list[TelemetryEvent] = []
        source_file = str(file_path)

        with open(file_path, "r", encoding="utf-8", errors="replace") as f:
            for line_no, line in enumerate(f, 1):
                line = line.rstrip("\n\r")
                if not line.strip():
                    continue

                event = (
                    self._try_nginx(line, source_file)
                    or self._try_app_log(line, source_file)
                    or self._try_syslog(line, source_file)
                    or self._fallback(line, source_file, line_no)
                )
                events.append(event)

        return events

    def _try_syslog(self, line: str, source_file: str) -> TelemetryEvent | None:
        m = SYSLOG_PATTERN.match(line)
        if not m:
            return None

        msg = m.group("message")
        severity = self._infer_severity_from_message(msg)

        return TelemetryEvent(
            source=TelemetrySource.INFRASTRUCTURE,
            source_file=source_file,
            timestamp=parse_timestamp(m.group("timestamp")),
            host=m.group("host"),
            service=m.group("service"),
            event_type="syslog",
            severity=severity,
            message=msg,
            raw_data={"raw_line": line},
            tags={"pid": m.group("pid") or ""},
        )

    def _try_nginx(self, line: str, source_file: str) -> TelemetryEvent | None:
        m = NGINX_PATTERN.match(line)
        if not m:
            return None

        status = int(m.group("status"))
        response_time = None
        if m.group("response_time"):
            try:
                response_time = float(m.group("response_time")) * 1000  # to ms
            except ValueError:
                pass

        severity = EventSeverity.INFO
        if status >= 500:
            severity = EventSeverity.ERROR
        elif status >= 400:
            severity = EventSeverity.WARNING

        return TelemetryEvent(
            source=TelemetrySource.APPLICATION,
            source_file=source_file,
            timestamp=parse_timestamp(m.group("timestamp")),
            host=m.group("ip"),
            event_type="http_request",
            severity=severity,
            message=f"{m.group('method')} {m.group('path')} -> {status}",
            status_code=status,
            duration_ms=response_time,
            raw_data={"raw_line": line},
            tags={
                "method": m.group("method"),
                "path": m.group("path"),
                "bytes": m.group("bytes"),
            },
        )

    def _try_app_log(self, line: str, source_file: str) -> TelemetryEvent | None:
        m = APP_LOG_PATTERN.match(line)
        if not m:
            return None

        level = (m.group("level") or "INFO").upper()
        severity_map = {
            "DEBUG": EventSeverity.DEBUG,
            "INFO": EventSeverity.INFO,
            "WARN": EventSeverity.WARNING,
            "WARNING": EventSeverity.WARNING,
            "ERROR": EventSeverity.ERROR,
            "FATAL": EventSeverity.CRITICAL,
            "CRITICAL": EventSeverity.CRITICAL,
        }

        return TelemetryEvent(
            source=TelemetrySource.APPLICATION,
            source_file=source_file,
            timestamp=parse_timestamp(m.group("timestamp")),
            service=m.group("service") or "",
            event_type="app_log",
            severity=severity_map.get(level, EventSeverity.INFO),
            message=m.group("message"),
            raw_data={"raw_line": line},
            tags={"level": level},
        )

    def _fallback(self, line: str, source_file: str, line_no: int) -> TelemetryEvent:
        severity = self._infer_severity_from_message(line)
        return TelemetryEvent(
            source=TelemetrySource.UNKNOWN,
            source_file=source_file,
            event_type="raw_log",
            severity=severity,
            message=line,
            raw_data={"raw_line": line, "line_number": line_no},
        )

    @staticmethod
    def _infer_severity_from_message(msg: str) -> EventSeverity:
        msg_lower = msg.lower()
        if any(w in msg_lower for w in ("panic", "fatal", "emergency")):
            return EventSeverity.CRITICAL
        if any(w in msg_lower for w in ("error", "fail", "exception", "refused", "timeout")):
            return EventSeverity.ERROR
        if any(w in msg_lower for w in ("warn", "deprecated", "retry")):
            return EventSeverity.WARNING
        return EventSeverity.INFO

"""
Base parser interface and common utilities for telemetry ingestion.
"""

from __future__ import annotations

import re
from abc import ABC, abstractmethod
from datetime import datetime
from pathlib import Path

from telemetry_agent.models import TelemetryEvent


class BaseParser(ABC):
    """Abstract base class for all telemetry parsers."""

    @abstractmethod
    def can_parse(self, file_path: Path, sample_data: str | None = None) -> bool:
        """Return True if this parser can handle the given file."""
        ...

    @abstractmethod
    def parse(self, file_path: Path) -> list[TelemetryEvent]:
        """Parse the file and return normalized TelemetryEvent objects."""
        ...

    @property
    @abstractmethod
    def name(self) -> str:
        """Human-readable name for this parser."""
        ...


def parse_timestamp(value: str | float | int | None) -> datetime | None:
    """
    Best-effort timestamp parsing from various formats.
    Supports ISO 8601, epoch seconds/milliseconds, and common log formats.
    """
    if value is None:
        return None

    # Epoch numeric timestamps
    if isinstance(value, (int, float)):
        # If > 1e12, it's likely milliseconds
        if value > 1e12:
            return datetime.fromtimestamp(value / 1000)
        return datetime.fromtimestamp(value)

    if isinstance(value, str):
        value = value.strip()

        # Try epoch string
        try:
            epoch = float(value)
            if epoch > 1e12:
                return datetime.fromtimestamp(epoch / 1000)
            return datetime.fromtimestamp(epoch)
        except ValueError:
            pass

        # Common datetime formats
        formats = [
            "%Y-%m-%dT%H:%M:%S.%fZ",
            "%Y-%m-%dT%H:%M:%SZ",
            "%Y-%m-%dT%H:%M:%S.%f",
            "%Y-%m-%dT%H:%M:%S",
            "%Y-%m-%dT%H:%M:%S%z",
            "%Y-%m-%dT%H:%M:%S.%f%z",
            "%Y-%m-%d %H:%M:%S.%f",
            "%Y-%m-%d %H:%M:%S",
            "%b %d %H:%M:%S",         # syslog: Mar 07 14:22:01
            "%d/%b/%Y:%H:%M:%S %z",   # Apache CLF
        ]
        for fmt in formats:
            try:
                return datetime.strptime(value, fmt)
            except ValueError:
                continue

    return None


def infer_severity_from_value(metric_name: str, value: float, threshold: float | None = None) -> str:
    """
    Infer severity based on common metric patterns.
    Returns severity string: 'critical', 'error', 'warning', 'info'.
    """
    metric_lower = metric_name.lower()

    # CPU / Memory / Disk usage (percentage-based)
    if any(k in metric_lower for k in ("cpu", "memory", "mem", "disk", "fs")):
        if "usage" in metric_lower or "percent" in metric_lower or "util" in metric_lower:
            if value >= 95:
                return "critical"
            elif value >= 90:
                return "error"
            elif value >= 80:
                return "warning"
            return "info"

    # Error rates
    if "error" in metric_lower and ("rate" in metric_lower or "ratio" in metric_lower):
        if value >= 10:
            return "critical"
        elif value >= 5:
            return "error"
        elif value >= 1:
            return "warning"
        return "info"

    # Latency (milliseconds)
    if any(k in metric_lower for k in ("latency", "response_time", "duration")):
        if value >= 5000:
            return "critical"
        elif value >= 2000:
            return "error"
        elif value >= 1000:
            return "warning"
        return "info"

    # Packet loss
    if "packet_loss" in metric_lower or "loss" in metric_lower:
        if value >= 5:
            return "critical"
        elif value >= 2:
            return "error"
        elif value >= 0.5:
            return "warning"
        return "info"

    # Use threshold if provided
    if threshold is not None and value > threshold:
        ratio = value / threshold if threshold > 0 else float("inf")
        if ratio >= 2.0:
            return "critical"
        elif ratio >= 1.5:
            return "error"
        return "warning"

    return "info"


SYSLOG_PATTERN = re.compile(
    r"^(?P<timestamp>\w{3}\s+\d+\s+\d{2}:\d{2}:\d{2})\s+"
    r"(?P<host>\S+)\s+"
    r"(?P<service>\S+?)(?:\[(?P<pid>\d+)\])?:\s+"
    r"(?P<message>.+)$"
)

NGINX_PATTERN = re.compile(
    r'^(?P<ip>\S+)\s+-\s+\S+\s+\[(?P<timestamp>[^\]]+)\]\s+'
    r'"(?P<method>\w+)\s+(?P<path>\S+)\s+\S+"\s+'
    r'(?P<status>\d+)\s+(?P<bytes>\d+)\s+'
    r'"[^"]*"\s+"[^"]*"\s*'
    r'(?:(?P<response_time>[\d.]+))?'
)

APP_LOG_PATTERN = re.compile(
    r"^(?P<timestamp>\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}[.\d]*)\s+"
    r"(?:\[?(?P<level>DEBUG|INFO|WARN(?:ING)?|ERROR|FATAL|CRITICAL)\]?)\s+"
    r"(?:\[(?P<service>[^\]]+)\])?\s*"
    r"(?P<message>.+)$"
)

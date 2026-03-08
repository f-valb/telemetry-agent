"""
CSV file parser for telemetry data.

Handles CSV/TSV files with headers. Converts each row into a
TelemetryEvent by delegating to the JSON normalizer logic.
"""

from __future__ import annotations

import csv
from pathlib import Path

from telemetry_agent.models import TelemetryEvent

from .base import BaseParser
from .json_parser import JsonTelemetryParser


class CsvTelemetryParser(BaseParser):
    """
    Parses CSV/TSV telemetry files.
    Reads each row as a dict and normalizes it through the JSON parser logic.
    """

    def __init__(self) -> None:
        self._json_parser = JsonTelemetryParser()

    @property
    def name(self) -> str:
        return "CSV Telemetry Parser"

    def can_parse(self, file_path: Path, sample_data: str | None = None) -> bool:
        return file_path.suffix.lower() in (".csv", ".tsv")

    def parse(self, file_path: Path) -> list[TelemetryEvent]:
        delimiter = "\t" if file_path.suffix.lower() == ".tsv" else ","
        events: list[TelemetryEvent] = []

        with open(file_path, "r", encoding="utf-8") as f:
            reader = csv.DictReader(f, delimiter=delimiter)
            for row in reader:
                # Convert numeric-looking values
                cleaned: dict = {}
                for k, v in row.items():
                    if v is None:
                        continue
                    v = v.strip()
                    # Try numeric conversion
                    try:
                        if "." in v:
                            cleaned[k] = float(v)
                        else:
                            cleaned[k] = int(v)
                        continue
                    except ValueError:
                        pass
                    cleaned[k] = v

                event = self._json_parser._normalize_record(cleaned, str(file_path))
                events.append(event)

        return events

"""Telemetry data ingestion parsers."""

from .registry import IngestorRegistry, ingest_files

__all__ = ["IngestorRegistry", "ingest_files"]

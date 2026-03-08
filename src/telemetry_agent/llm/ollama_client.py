"""
Ollama LLM client for root cause analysis.

Communicates with a local Ollama instance via HTTP API (localhost:11434).
"""

from __future__ import annotations

import json
import re

import httpx
from rich.console import Console

from telemetry_agent.models import (
    AnalysisReport,
    Criticality,
    Recommendation,
    RootCauseAnalysis,
)

from .prompts import SYSTEM_PROMPT, build_rca_prompt

console = Console(stderr=True)

DEFAULT_OLLAMA_URL = "http://localhost:11434"
DEFAULT_MODEL = "llama3.1:8b"


class OllamaClient:
    """Client for the Ollama REST API."""

    def __init__(
        self,
        base_url: str = DEFAULT_OLLAMA_URL,
        model: str = DEFAULT_MODEL,
        timeout: float = 300.0,
    ) -> None:
        self.base_url = base_url.rstrip("/")
        self.model = model
        self.timeout = timeout

    def is_available(self) -> bool:
        """Check if Ollama is running and the model is available."""
        try:
            resp = httpx.get(f"{self.base_url}/api/tags", timeout=5.0)
            if resp.status_code != 200:
                return False
            data = resp.json()
            models = [m.get("name", "") for m in data.get("models", [])]
            # Check if our model (or a variant) is available
            model_base = self.model.split(":")[0]
            return any(model_base in m for m in models)
        except Exception:
            return False

    def list_models(self) -> list[str]:
        """List available models in Ollama."""
        try:
            resp = httpx.get(f"{self.base_url}/api/tags", timeout=5.0)
            data = resp.json()
            return [m.get("name", "") for m in data.get("models", [])]
        except Exception:
            return []

    def run_rca(self, report: AnalysisReport) -> RootCauseAnalysis:
        """
        Send the analysis report to Ollama and get root cause analysis.
        Returns a structured RootCauseAnalysis object.
        """
        if not report.findings:
            return RootCauseAnalysis(
                summary="No anomalies detected. System appears healthy.",
                root_cause="N/A",
                impact="None",
                confidence="high",
            )

        prompt = build_rca_prompt(report)

        console.print(
            f"  [cyan]Sending analysis to Ollama[/cyan] "
            f"(model: {self.model})..."
        )
        console.print(
            f"  [dim]Prompt size: {len(prompt)} chars, "
            f"{len(report.findings)} findings[/dim]"
        )

        raw_response = self._chat(prompt)

        console.print("  [green]LLM response received.[/green] Parsing...")

        return self._parse_rca_response(raw_response)

    def _chat(self, user_prompt: str) -> str:
        """Send a chat completion request to Ollama."""
        payload = {
            "model": self.model,
            "messages": [
                {"role": "system", "content": SYSTEM_PROMPT},
                {"role": "user", "content": user_prompt},
            ],
            "stream": False,
            "options": {
                "temperature": 0.3,
                "num_predict": 4096,
            },
        }

        try:
            resp = httpx.post(
                f"{self.base_url}/api/chat",
                json=payload,
                timeout=self.timeout,
            )
            resp.raise_for_status()
            data = resp.json()
            return data.get("message", {}).get("content", "")
        except httpx.TimeoutException:
            console.print("[red]Ollama request timed out.[/red]")
            return '{"error": "LLM request timed out"}'
        except httpx.HTTPStatusError as e:
            console.print(f"[red]Ollama HTTP error: {e.response.status_code}[/red]")
            return f'{{"error": "HTTP {e.response.status_code}"}}'
        except httpx.ConnectError:
            console.print(
                "[red]Cannot connect to Ollama.[/red] "
                "Is it running? Start with: ollama serve"
            )
            return '{"error": "Cannot connect to Ollama"}'

    def _parse_rca_response(self, raw: str) -> RootCauseAnalysis:
        """Parse the LLM's JSON response into a RootCauseAnalysis."""
        rca = RootCauseAnalysis(raw_llm_response=raw)

        # Extract JSON from response (might be wrapped in markdown)
        json_str = raw.strip()

        # Try to find JSON block in markdown code fence
        json_match = re.search(r"```(?:json)?\s*\n?(.*?)\n?```", json_str, re.DOTALL)
        if json_match:
            json_str = json_match.group(1).strip()

        try:
            data = json.loads(json_str)
        except json.JSONDecodeError:
            # Try to find any JSON object in the response
            obj_match = re.search(r"\{.*\}", raw, re.DOTALL)
            if obj_match:
                try:
                    data = json.loads(obj_match.group())
                except json.JSONDecodeError:
                    console.print(
                        "[yellow]Warning: Could not parse LLM JSON response. "
                        "Using raw text.[/yellow]"
                    )
                    rca.summary = raw[:500]
                    rca.root_cause = raw
                    rca.confidence = "low"
                    return rca
            else:
                rca.summary = raw[:500]
                rca.root_cause = raw
                rca.confidence = "low"
                return rca

        # Map parsed JSON to RootCauseAnalysis
        rca.summary = data.get("summary", "")
        rca.root_cause = data.get("root_cause", "")
        rca.impact = data.get("impact", "")
        rca.timeline = data.get("timeline", [])
        rca.confidence = data.get("confidence", "medium")

        # Parse recommendations
        for rec_data in data.get("recommendations", []):
            priority_str = rec_data.get("priority", "medium").lower()
            priority_map = {
                "critical": Criticality.CRITICAL,
                "high": Criticality.HIGH,
                "medium": Criticality.MEDIUM,
                "low": Criticality.LOW,
                "info": Criticality.INFO,
            }

            rec = Recommendation(
                title=rec_data.get("title", ""),
                description=rec_data.get("description", ""),
                priority=priority_map.get(priority_str, Criticality.MEDIUM),
                category=rec_data.get("category", ""),
                action_items=rec_data.get("action_items", []),
            )
            rca.recommendations.append(rec)

        return rca

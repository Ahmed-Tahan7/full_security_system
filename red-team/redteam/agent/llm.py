"""
A1 — the model behind the planner. Kept to one method so the agent can run
on local Ollama in the lab and on a scripted fake in tests.

The model only proposes plans and writes interpretation notes. It never
decides whether a finding is confirmed: that comes from Track B's
deterministic checks (B4), and the agent ignores any verdict the model states.
"""
from __future__ import annotations

import os
from typing import Protocol

import httpx

DEFAULT_OLLAMA_URL = "http://127.0.0.1:11434"
DEFAULT_MODEL = "llama3.1"


class LLM(Protocol):
    def complete(self, prompt: str) -> str:
        """Return the model's raw text (JSON expected by the agent's prompts)."""


class OllamaLLM:
    # Generous default: the first call loads several GB of weights into memory.
    def __init__(self, base_url: str | None = None, model: str | None = None, timeout: float = 240.0):
        self.base_url = base_url or os.getenv("OLLAMA_URL", DEFAULT_OLLAMA_URL)
        self.model = model or os.getenv("OLLAMA_MODEL", DEFAULT_MODEL)
        self._http = httpx.Client(base_url=self.base_url, timeout=timeout)

    def _generate(self, prompt: str, json_format: bool) -> str:
        body = {"model": self.model, "prompt": prompt, "stream": False,
                "options": {"temperature": 0}}  # reproducible
        if json_format:
            body["format"] = "json"
        resp = self._http.post("/api/generate", json=body)
        resp.raise_for_status()
        return resp.json()["response"]

    def complete(self, prompt: str) -> str:
        """JSON-constrained completion, used by the planner (it expects JSON)."""
        return self._generate(prompt, json_format=True)

    def complete_text(self, prompt: str) -> str:
        """Free-text completion, used as the TARGET of the LLM prompt-injection
        check (which is not a JSON task)."""
        return self._generate(prompt, json_format=False)

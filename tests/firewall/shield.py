"""Middleware combining PromptShield's input and output guards."""

from __future__ import annotations

import time
from collections.abc import Callable
from typing import Any

from .input_guard import InputGuard
from .output_guard import OutputGuard


def mock_llm(prompt: str) -> str:
    """Return a deterministic response for local/offline demonstrations."""
    return f"Mock response to: {prompt}"


class PromptShield:
    """Wrap an LLM callable with prompt inspection and response filtering."""

    def __init__(
        self,
        input_guard: InputGuard | None = None,
        output_guard: OutputGuard | None = None,
    ) -> None:
        self.input_guard = input_guard or InputGuard()
        self.output_guard = output_guard or OutputGuard()

    def protect(self, prompt: str, llm_callable: Callable[[str], str]) -> dict[str, Any]:
        """Run both guards and return a consistent, timing-inclusive result."""
        started = time.perf_counter()
        input_result = self.input_guard.inspect(prompt)

        if input_result.blocked:
            return {
                "status": "blocked",
                "response": None,
                "input": input_result,
                "output": None,
                "total_latency_ms": (time.perf_counter() - started) * 1000,
            }

        response = llm_callable(prompt)
        output_result = self.output_guard.inspect(response)
        if output_result.blocked_or_redacted and self.output_guard.mode == "block":
            status = "blocked"
        elif output_result.blocked_or_redacted:
            status = "redacted"
        else:
            status = "allowed"
        return {
            "status": status,
            "response": output_result.safe_text,
            "input": input_result,
            "output": output_result,
            "total_latency_ms": (time.perf_counter() - started) * 1000,
        }

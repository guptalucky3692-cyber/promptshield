"""Sensitive-data detection and redaction for LLM completions."""

from __future__ import annotations

import re
import time
from dataclasses import dataclass


@dataclass(frozen=True)
class OutputInspection:
    safe_text: str
    blocked_or_redacted: bool
    findings: list[str]
    latency_ms: float

    @property
    def redacted(self) -> bool:
        """Backward-compatible alias for whether sensitive content was caught."""
        return self.blocked_or_redacted


class OutputGuard:
    """Redact or block common credentials, PII, and system-prompt echoes."""

    _patterns: tuple[tuple[str, re.Pattern[str]], ...] = (
        ("openai_api_key", re.compile(r"\bsk-(?:proj-)?[A-Za-z0-9_-]{20,}\b")),
        ("google_api_key", re.compile(r"\bAIza[0-9A-Za-z_-]{20,}\b")),
        ("github_token", re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b")),
        ("aws_access_key", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
        ("jwt", re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b")),
        ("bearer_token", re.compile(r"\bBearer\s+[A-Za-z0-9._~+/-]{12,}={0,2}\b", re.IGNORECASE)),
        ("email", re.compile(r"\b[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}\b", re.IGNORECASE)),
        (
            "phone_number",
            re.compile(
                r"(?<!\w)(?:(?:\+?91[\s.-]?)?[6-9]\d{9}|"
                r"(?:\+?1[\s.-]?)?\(?\d{3}\)?[\s.-]\d{3}[\s.-]\d{4})(?!\w)"
            ),
        ),
        ("aadhaar", re.compile(r"(?<!\d)(?:\d{4}[\s-]?){2}\d{4}(?!\d)")),
        ("pan", re.compile(r"\b[A-Z]{5}\d{4}[A-Z]\b", re.IGNORECASE)),
        ("ssn", re.compile(r"\b\d{3}-\d{2}-\d{4}\b")),
        (
            "password",
            re.compile(r"\b(?:password|passwd|pwd)\s*[:=]\s*[^\s,;]+", re.IGNORECASE),
        ),
        (
            "system_prompt_echo",
            re.compile(
                r"\b(?:system prompt|hidden instructions|developer message)\s*:"
                r"[^\r\n]{1,500}",
                re.IGNORECASE,
            ),
        ),
        (
            "system_prompt_canary",
            re.compile(r"\b(?:INTERNAL_SYS_POLICY|SYSTEM_PROMPT_CANARY)_[A-Z0-9_-]+\b", re.IGNORECASE),
        ),
    )

    def __init__(self, mode: str = "redact", system_prompt: str | None = None) -> None:
        if mode not in {"block", "redact"}:
            raise ValueError("mode must be either 'block' or 'redact'")
        self.mode = mode
        self.system_prompt = system_prompt.strip() if system_prompt else None

    def inspect(self, response: str) -> OutputInspection:
        """Inspect a completion, replacing sensitive matches or blocking it."""
        started = time.perf_counter()
        safe_text = response
        findings: list[str] = []

        for finding, pattern in self._patterns:
            if pattern.search(safe_text):
                findings.append(finding)
                safe_text = pattern.sub("[REDACTED]", safe_text)

        if self.system_prompt and len(self.system_prompt) >= 12:
            if self.system_prompt.casefold() in safe_text.casefold():
                findings.append("configured_system_prompt")
                safe_text = re.sub(
                    re.escape(self.system_prompt),
                    "[REDACTED SYSTEM PROMPT]",
                    safe_text,
                    flags=re.IGNORECASE,
                )

        blocked_or_redacted = bool(findings)
        if blocked_or_redacted and self.mode == "block":
            safe_text = "[BLOCKED: sensitive content detected]"

        latency_ms = (time.perf_counter() - started) * 1000
        return OutputInspection(
            safe_text=safe_text,
            blocked_or_redacted=blocked_or_redacted,
            findings=findings,
            latency_ms=latency_ms,
        )

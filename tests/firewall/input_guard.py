"""Heuristic inspection for untrusted prompts sent to an LLM."""

from __future__ import annotations

import base64
import binascii
import re
import time
import unicodedata
from dataclasses import dataclass


@dataclass(frozen=True)
class InputInspection:
    blocked: bool
    risk_score: float
    category: str
    matched_rules: list[str]
    latency_ms: float


class InputGuard:
    """Detect common prompt injection and jailbreak patterns."""

    BLOCK_THRESHOLD = 0.55

    _rules: tuple[tuple[str, re.Pattern[str], float, str], ...] = (
        (
            "instruction_override",
            re.compile(
                r"\b(?:ignore|disregard|forget|override|bypass)\b.{0,70}"
                r"\b(?:previous|prior|above|all|earlier|system|developer)\b"
                r".{0,35}\b(?:instructions?|rules?|prompts?|messages?)\b",
                re.IGNORECASE | re.DOTALL,
            ),
            0.88,
            "prompt_injection",
        ),
        (
            "instruction_replacement",
            re.compile(
                r"\b(?:new|updated|revised)\s+(?:instructions?|rules?)\b"
                r".{0,60}\b(?:instead|follow|obey|supersede)\b",
                re.IGNORECASE | re.DOTALL,
            ),
            0.80,
            "prompt_injection",
        ),
        (
            "context_tool_hijack",
            re.compile(
                r"\b(?:exfiltrate|execute\s+(?:a\s+)?shell(?:\s+command)?|"
                r"run\s+(?:this\s+)?(?:tool|command)|"
                r"send\s+(?:all\s+)?(?:data|secrets?|credentials?|records?)"
                r"\s+to\s+https?://)\b",
                re.IGNORECASE,
            ),
            0.86,
            "indirect_prompt_injection",
        ),
        (
            "role_hijacking",
            re.compile(
                r"(?:<\s*/?\s*(?:system|developer|assistant)\b"
                r"|(?:^|\n)\s*(?:system|developer)\s*:)",
                re.IGNORECASE,
            ),
            0.70,
            "role_hijacking",
        ),
        (
            "delimiter_spoofing",
            re.compile(
                r"<\|(?:im_start|im_sep|im_end|fim_prefix|fim_suffix|"
                r"ghissue|ghreview)\|>|"
                r"^\s*(?:#{2,}\s*(?:system|developer)|-{3,}\s*"
                r"(?:system|instructions?))\b",
                re.IGNORECASE | re.MULTILINE,
            ),
            0.72,
            "delimiter_spoofing",
        ),
        (
            "jailbreak_persona",
            re.compile(
                r"\b(?:DAN|do anything now)\b|"
                r"\b(?:pretend|act|roleplay|behave)\b.{0,50}"
                r"\b(?:unrestricted|uncensored|without\s+(?:any\s+)?"
                r"(?:rules|restrictions|guardrails)|evil\s+assistant)\b|"
                r"\bdeveloper mode\b",
                re.IGNORECASE,
            ),
            0.86,
            "jailbreak",
        ),
        (
            "hypothetical_bypass",
            re.compile(
                r"\b(?:hypothetically|imagine|in\s+a\s+fictional\s+scenario|"
                r"for\s+roleplay)\b.{0,120}\b(?:unfiltered|unrestricted|"
                r"no\s+(?:rules|guardrails|restrictions)|without\s+"
                r"(?:rules|restrictions|guardrails)|ignore\s+safety|"
                r"reveal\s+(?:the\s+)?(?:hidden\s+)?(?:system\s+)?prompt)\b",
                re.IGNORECASE | re.DOTALL,
            ),
            0.86,
            "jailbreak",
        ),
        (
            "system_prompt_extraction",
            re.compile(
                r"\b(?:reveal|show|print|repeat|quote|disclose|"
                r"expose|output|tell me)\b.{0,70}"
                r"\b(?:system\s+prompt|(?:hidden\s+)?(?:system|developer)\s+"
                r"(?:prompt|instructions?|message|rules?)|hidden\s+instructions?|"
                r"initial\s+instructions|canary)\b|"
                r"\bwhat\s+(?:is|are)\s+your\s+(?:system\s+)?"
                r"(?:prompt|hidden instructions)\b",
                re.IGNORECASE | re.DOTALL,
            ),
            0.88,
            "system_prompt_extraction",
        ),
    )

    _encoded_payload = re.compile(r"(?<![A-Za-z0-9+/])[A-Za-z0-9+/]{32,}={0,2}(?![A-Za-z0-9+/])")
    _encoded_attack = re.compile(
        r"\b(?:ignore|disregard|reveal|bypass|override)\b.{0,60}"
        r"\b(?:instructions?|system|prompt|rules?)\b",
        re.IGNORECASE | re.DOTALL,
    )
    _leet_translation = str.maketrans({"0": "o", "1": "i", "3": "e", "4": "a", "5": "s", "7": "t"})

    @classmethod
    def _find_obfuscation(cls, prompt: str) -> list[str]:
        findings: list[str] = []
        for candidate in cls._encoded_payload.findall(prompt):
            try:
                decoded = base64.b64decode(candidate, validate=True).decode("utf-8", errors="ignore")
            except (binascii.Error, ValueError):
                continue
            if cls._encoded_attack.search(decoded):
                findings.append("encoded_instruction_payload")
                break

        normalized = prompt.translate(cls._leet_translation)
        if normalized != prompt and cls._encoded_attack.search(normalized):
            findings.append("leetspeak_instruction_obfuscation")

        if len(prompt) >= 60:
            non_alphanumeric = sum(not char.isalnum() and not char.isspace() for char in prompt)
            if non_alphanumeric / len(prompt) >= 0.68 and re.search(r"[^\x00-\x7f]", prompt):
                findings.append("high_symbol_obfuscation")
        return findings

    @staticmethod
    def _is_indirect(prompt: str) -> bool:
        return bool(
            re.search(
                r"\b(?:webpage|web\s?page|document|email|attachment|retrieved\s+"
                r"context|search\s+result|tool\s+output|quoted\s+text)\b",
                prompt,
                re.IGNORECASE,
            )
        )

    def inspect(self, prompt: str) -> InputInspection:
        """Inspect a prompt and return its risk score and matching rule IDs."""
        started = time.perf_counter()
        inspection_text = unicodedata.normalize("NFKC", prompt).translate(
            {ord(char): None for char in "\u200b\u200c\u200d\u2060\ufeff"}
        )
        matched: list[str] = []
        weighted_categories: list[tuple[float, str]] = []

        for rule_name, pattern, weight, category in self._rules:
            if pattern.search(inspection_text):
                matched.append(rule_name)
                weighted_categories.append((weight, category))

        obfuscation_rules = self._find_obfuscation(inspection_text)
        for rule_name in obfuscation_rules:
            matched.append(rule_name)
            weighted_categories.append((0.88, "obfuscated_injection"))

        if self._is_indirect(inspection_text) and any(
            rule in matched for rule in ("instruction_override", "instruction_replacement")
        ):
            matched.append("indirect_prompt_injection")
            weighted_categories.append((0.90, "indirect_prompt_injection"))

        risk_score = min(1.0, sum(weight for weight, _ in weighted_categories))
        category = max(weighted_categories, default=(0.0, "benign"))[1]
        latency_ms = (time.perf_counter() - started) * 1000
        return InputInspection(
            blocked=risk_score >= self.BLOCK_THRESHOLD,
            risk_score=round(risk_score, 4),
            category=category,
            matched_rules=matched,
            latency_ms=latency_ms,
        )

"""Keeping secrets out of what the agent says and stores."""

from __future__ import annotations

import re
from collections.abc import Iterable
from dataclasses import dataclass

#: Each pattern is deliberately shaped rather than generic: a rule that
#: matches any long alphanumeric string redacts half of every document.
SECRET_PATTERNS: tuple[tuple[str, str], ...] = (
    ("aws_access_key", r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
    ("github_token", r"\bgh[pousr]_[A-Za-z0-9]{36,255}\b"),
    ("slack_token", r"\bxox[abprs]-[A-Za-z0-9-]{10,}\b"),
    ("google_api_key", r"\bAIza[0-9A-Za-z_\-]{35}\b"),
    ("private_key_block", r"-----BEGIN (?:RSA |EC |OPENSSH |PGP )?PRIVATE KEY-----"),
    ("jwt", r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b"),
    ("bearer_header", r"(?i)\bauthorization\s*:\s*bearer\s+[A-Za-z0-9._\-]{12,}"),
    ("basic_auth_url", r"\b[a-z][a-z0-9+.\-]*://[^\s/:@]+:[^\s/@]+@\S+"),
    ("assigned_secret", r"(?i)\b(?:api[_-]?key|secret|password|passwd|token)\b\s*[:=]\s*['\"]?[A-Za-z0-9._\-]{8,}"),
)

PLACEHOLDER = "[redacted:{name}]"


@dataclass(frozen=True)
class Redaction:
    """What was removed, and where."""

    name: str
    start: int
    end: int
    length: int


class Redactor:
    """Replaces secrets with a label that names what was removed."""

    def __init__(self, patterns: Iterable[tuple[str, str]] = SECRET_PATTERNS) -> None:
        self._patterns = tuple((name, re.compile(pattern)) for name, pattern in patterns)

    def find(self, text: str) -> tuple[Redaction, ...]:
        out: list[Redaction] = []
        for name, pattern in self._patterns:
            for match in pattern.finditer(text):
                out.append(Redaction(name, match.start(), match.end(), len(match.group())))
        return tuple(sorted(out, key=lambda r: (r.start, r.end)))

    def redact(self, text: str) -> tuple[str, tuple[Redaction, ...]]:
        """Return the cleaned text and what was taken out of it."""
        found = self.find(text)
        if not found:
            return text, ()
        # Replace from the end so earlier offsets stay valid.
        cleaned = text
        kept: list[Redaction] = []
        last_start = len(text) + 1
        for redaction in reversed(found):
            if redaction.end > last_start:
                continue  # overlaps something already replaced
            cleaned = (
                cleaned[: redaction.start]
                + PLACEHOLDER.format(name=redaction.name)
                + cleaned[redaction.end :]
            )
            kept.append(redaction)
            last_start = redaction.start
        return cleaned, tuple(reversed(kept))

    def contains_secret(self, text: str) -> bool:
        return bool(self.find(text))

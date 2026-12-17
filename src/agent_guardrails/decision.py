"""What a guardrail decides, and why."""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum


class Effect(str, Enum):
    """What a rule says should happen."""

    ALLOW = "allow"
    CONFIRM = "confirm"
    DENY = "deny"

    @property
    def severity(self) -> int:
        """Higher wins when rules disagree."""
        return {"allow": 0, "confirm": 1, "deny": 2}[self.value]

    def __lt__(self, other: object) -> bool:
        if not isinstance(other, Effect):
            return NotImplemented
        return self.severity < other.severity


@dataclass(frozen=True)
class Finding:
    """One reason a decision came out the way it did."""

    rule: str
    effect: Effect
    detail: str = ""
    where: str = ""

    def __str__(self) -> str:
        location = f" at {self.where}" if self.where else ""
        return f"[{self.effect.value}] {self.rule}{location}: {self.detail}"


@dataclass
class Decision:
    """The verdict on one tool call or one piece of content."""

    effect: Effect = Effect.ALLOW
    findings: tuple[Finding, ...] = ()
    subject: str = ""
    sanitised: str | None = field(default=None, repr=False)

    @property
    def allowed(self) -> bool:
        return self.effect is Effect.ALLOW

    @property
    def denied(self) -> bool:
        return self.effect is Effect.DENY

    @property
    def needs_confirmation(self) -> bool:
        return self.effect is Effect.CONFIRM

    @property
    def rules(self) -> tuple[str, ...]:
        return tuple(f.rule for f in self.findings)

    def explain(self) -> str:
        """A message a model or a person can act on."""
        if not self.findings:
            return f"{self.subject or 'call'}: allowed, no rule matched"
        head = f"{self.subject or 'call'}: {self.effect.value}"
        return "\n".join([head, *(f"  - {f}" for f in self.findings)])

    @classmethod
    def worst(cls, decisions: list[Decision] | tuple[Decision, ...], subject: str = "") -> Decision:
        """Combine decisions so that the strictest one wins."""
        findings = tuple(f for d in decisions for f in d.findings)
        effect = max((d.effect for d in decisions), key=lambda e: e.severity, default=Effect.ALLOW)
        return cls(effect=effect, findings=findings, subject=subject)

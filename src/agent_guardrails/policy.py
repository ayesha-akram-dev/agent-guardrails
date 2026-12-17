"""A policy engine for tool calls.

Rules are evaluated in full and the strictest matching effect wins. That is
not the obvious design - first match wins is shorter and reads like a firewall
- and `bench/bench_policy.py` measures what first-match costs when rules are
added in the order people actually add them.
"""

from __future__ import annotations

import fnmatch
import re
from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from typing import Any

from agent_guardrails.decision import Decision, Effect, Finding


class PolicyError(Exception):
    """The policy itself is malformed."""


@dataclass(frozen=True)
class ArgumentConstraint:
    """A condition on one argument of a call."""

    name: str
    equals: Any = None
    one_of: tuple[Any, ...] | None = None
    matches: str | None = None
    max_length: int | None = None
    minimum: float | None = None
    maximum: float | None = None
    required: bool = False

    def __post_init__(self) -> None:
        if self.matches is not None:
            try:
                re.compile(self.matches)
            except re.error as exc:
                raise PolicyError(f"bad pattern on {self.name!r}: {exc}") from exc

    def check(self, arguments: Mapping[str, Any]) -> str | None:
        """Return a reason the arguments violate this constraint, or None."""
        if self.name not in arguments:
            return f"{self.name} is required" if self.required else None
        value = arguments[self.name]
        if self.equals is not None and value != self.equals:
            return f"{self.name} must equal {self.equals!r}, got {value!r}"
        if self.one_of is not None and value not in self.one_of:
            allowed = ", ".join(repr(v) for v in self.one_of)
            return f"{self.name} must be one of [{allowed}], got {value!r}"
        if self.matches is not None and not re.search(self.matches, str(value)):
            return f"{self.name} does not match {self.matches!r}"
        if self.max_length is not None and len(str(value)) > self.max_length:
            return f"{self.name} is longer than {self.max_length} characters"
        if self.minimum is not None or self.maximum is not None:
            number = _as_number(value)
            # NaN compares false against everything, so a value that is not a
            # number would satisfy every bound. In a component whose job is
            # refusing things, that is the wrong way to fail.
            if number != number:
                return f"{self.name} is not a number, so its bounds cannot be checked"
            if self.minimum is not None and number < self.minimum:
                return f"{self.name} is below {self.minimum}"
            if self.maximum is not None and number > self.maximum:
                return f"{self.name} is above {self.maximum}"
        return None


def _as_number(value: Any) -> float:
    try:
        return float(value)
    except (TypeError, ValueError):
        return float("nan")


@dataclass
class Rule:
    """One policy rule.

    ``tools`` is a glob, so ``"db.*"`` covers a family. ``when`` is an
    optional predicate for anything the declarative fields cannot express.
    A rule with ``constraints`` fires only when a constraint is *violated*:
    it is a statement about what makes the call unacceptable.
    """

    name: str
    tools: str = "*"
    effect: Effect = Effect.DENY
    constraints: tuple[ArgumentConstraint, ...] = ()
    when: Callable[[str, Mapping[str, Any]], bool] | None = None
    reason: str = ""
    tags: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        if not self.name:
            raise PolicyError("a rule needs a name")
        if isinstance(self.effect, str):
            object.__setattr__(self, "effect", Effect(self.effect))

    def applies_to(self, tool: str) -> bool:
        return fnmatch.fnmatchcase(tool, self.tools)

    def evaluate(self, tool: str, arguments: Mapping[str, Any]) -> Finding | None:
        if not self.applies_to(tool):
            return None
        if self.when is not None and not self.when(tool, arguments):
            return None
        if self.constraints:
            reasons = [r for r in (c.check(arguments) for c in self.constraints) if r]
            if not reasons:
                return None
            return Finding(self.name, self.effect, self.reason or "; ".join(reasons), tool)
        return Finding(self.name, self.effect, self.reason or f"rule {self.name!r} matched", tool)


@dataclass
class PolicyEngine:
    """Evaluates every rule and keeps the strictest verdict."""

    rules: list[Rule] = field(default_factory=list)
    default: Effect = Effect.ALLOW
    first_match: bool = False

    def add(self, rule: Rule) -> Rule:
        if any(existing.name == rule.name for existing in self.rules):
            raise PolicyError(f"duplicate rule name {rule.name!r}")
        self.rules.append(rule)
        return rule

    def extend(self, rules: Iterable[Rule]) -> None:
        for rule in rules:
            self.add(rule)

    def check(self, tool: str, arguments: Mapping[str, Any] | None = None) -> Decision:
        arguments = dict(arguments or {})
        findings: list[Finding] = []
        for rule in self.rules:
            finding = rule.evaluate(tool, arguments)
            if finding is None:
                continue
            findings.append(finding)
            if self.first_match:
                break
        if not findings:
            return Decision(self.default, (), tool)
        effect = max((f.effect for f in findings), key=lambda e: e.severity)
        if self.first_match:
            effect = findings[0].effect
        return Decision(effect, tuple(findings), tool)

    def __len__(self) -> int:
        return len(self.rules)

    def names(self) -> tuple[str, ...]:
        return tuple(rule.name for rule in self.rules)


def deny(name: str, tools: str = "*", **kwargs: Any) -> Rule:
    return Rule(name=name, tools=tools, effect=Effect.DENY, **kwargs)


def confirm(name: str, tools: str = "*", **kwargs: Any) -> Rule:
    return Rule(name=name, tools=tools, effect=Effect.CONFIRM, **kwargs)


def allow(name: str, tools: str = "*", **kwargs: Any) -> Rule:
    return Rule(name=name, tools=tools, effect=Effect.ALLOW, **kwargs)


def allowlist(name: str, tools: Sequence[str], *, reason: str = "") -> Rule:
    """Deny anything outside ``tools``."""
    permitted = set(tools)
    return Rule(
        name=name,
        tools="*",
        effect=Effect.DENY,
        when=lambda tool, _arguments: tool not in permitted,
        reason=reason or f"only {', '.join(sorted(permitted))} are permitted",
    )

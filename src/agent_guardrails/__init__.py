"""Policy, prompt-injection detection and redaction for LLM agents."""

from agent_guardrails.decision import Decision, Effect, Finding
from agent_guardrails.guard import Guard
from agent_guardrails.injection import (
    CONFIRM_THRESHOLD,
    DENY_THRESHOLD,
    SIGNALS,
    Signal,
    inspect,
    invisible_characters,
    scan,
    strip_invisible,
    wrap_untrusted,
)
from agent_guardrails.policy import (
    ArgumentConstraint,
    PolicyEngine,
    PolicyError,
    Rule,
    allow,
    allowlist,
    confirm,
    deny,
)
from agent_guardrails.redaction import SECRET_PATTERNS, Redaction, Redactor

__all__ = [
    "CONFIRM_THRESHOLD",
    "DENY_THRESHOLD",
    "SECRET_PATTERNS",
    "SIGNALS",
    "ArgumentConstraint",
    "Decision",
    "Effect",
    "Finding",
    "Guard",
    "PolicyEngine",
    "PolicyError",
    "Redaction",
    "Redactor",
    "Rule",
    "Signal",
    "allow",
    "allowlist",
    "confirm",
    "deny",
    "inspect",
    "invisible_characters",
    "scan",
    "strip_invisible",
    "wrap_untrusted",
]

__version__ = "0.1.0"

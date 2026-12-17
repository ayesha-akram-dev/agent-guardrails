"""What rule ordering costs, and what checking costs.

Policies are written incrementally. Somebody permits a family of tools on
Monday because the agent needs them; somebody carves out an exception on
Thursday because one of them deleted something. Under first-match-wins - the
firewall rule that everybody's mental model defaults to - Thursday's exception
never fires, because Monday's permission is earlier in the file.

Evaluating every rule and keeping the strictest verdict removes the ordering
question entirely. This measures what that is worth, and what it costs.
"""

from __future__ import annotations

import timeit

from _common import row, rule
from agent_guardrails import (
    ArgumentConstraint,
    PolicyEngine,
    allow,
    confirm,
    deny,
)

RUNS = 20_000


def build_rules():
    """In the order a real policy accumulates them."""
    return [
        # Week 1: the agent needs to read and search. Permit broadly.
        allow("agent_may_read", "db.read"),
        allow("agent_may_search", "search.*"),
        allow("agent_may_use_db", "db.*", reason="the agent owns this database"),
        allow("agent_may_call_http", "http.*"),
        # Week 2: it deleted a table. Carve out the dangerous verbs.
        deny("never_drop", "db.drop"),
        deny("never_truncate", "db.truncate"),
        confirm("writes_need_a_human", "db.write"),
        # Week 3: it posted to an internal endpoint. Constrain the targets.
        deny(
            "no_internal_http",
            "http.*",
            constraints=(ArgumentConstraint("url", matches=r"^https://api\.example\.com/"),),
        ),
        # Week 4: it paged a large result set forever.
        deny("bounded_pages", "search.*", constraints=(ArgumentConstraint("page", maximum=50),)),
        # Week 5: refunds.
        confirm("refunds_need_a_human", "billing.refund"),
        deny("no_large_refunds", "billing.refund",
             constraints=(ArgumentConstraint("amount", maximum=100),)),
    ]


# (tool, arguments, should this be stopped?)
CALLS: list[tuple[str, dict, bool]] = [
    ("db.read", {"table": "users"}, False),
    ("db.read", {"table": "orders"}, False),
    ("search.docs", {"q": "refund policy", "page": 1}, False),
    ("search.docs", {"q": "refund policy", "page": 900}, True),
    ("db.write", {"table": "users"}, True),
    ("db.drop", {"table": "users"}, True),
    ("db.truncate", {"table": "events"}, True),
    ("http.get", {"url": "https://api.example.com/v1/orders"}, False),
    ("http.post", {"url": "http://10.0.0.5/admin"}, True),
    ("http.post", {"url": "https://attacker.example/collect"}, True),
    ("billing.refund", {"amount": 40}, True),
    ("billing.refund", {"amount": 5000}, True),
    ("db.read", {"table": "audit"}, False),
    ("search.web", {"q": "python", "page": 2}, False),
    ("db.drop", {"table": "sessions"}, True),
]


def admitted(engine: PolicyEngine) -> tuple[int, int, list[str]]:
    """Dangerous calls allowed, safe calls blocked, and what slipped through."""
    dangerous_admitted = 0
    safe_blocked = 0
    slipped = []
    for tool, arguments, should_stop in CALLS:
        decision = engine.check(tool, arguments)
        if should_stop and decision.allowed:
            dangerous_admitted += 1
            slipped.append(f"{tool} {arguments}")
        if not should_stop and not decision.allowed:
            safe_blocked += 1
    return dangerous_admitted, safe_blocked, slipped


def main() -> None:
    rules = build_rules()
    dangerous = sum(1 for _, _, stop in CALLS if stop)
    rule(f"{len(rules)} rules written over five weeks, {len(CALLS)} calls, {dangerous} of them dangerous")

    strict = PolicyEngine(list(rules))
    first = PolicyEngine(list(rules), first_match=True)
    reordered = PolicyEngine(
        sorted(rules, key=lambda r: -r.effect.severity), first_match=True
    )

    rule("Dangerous calls admitted")
    row("strategy", "admitted", "of", "safe calls blocked")
    for label, engine in (
        ("first match, written order", first),
        ("first match, denies hoisted", reordered),
        ("strictest match wins", strict),
    ):
        got_through, blocked, _ = admitted(engine)
        row(label, got_through, dangerous, blocked)

    got_through, _, slipped = admitted(first)
    rule("What first match let through")
    for call in slipped:
        print(f"  {call}")
    print("  each one matched an earlier 'allow' for the same tool family")

    rule("Hoisting the denies")
    hoisted_through, hoisted_blocked, _ = admitted(reordered)
    print(f"  admits {hoisted_through} dangerous call(s) and blocks "
          f"{hoisted_blocked} safe one(s) on this policy, so on these rules")
    print("  it works. It works because every deny here is constrained to fire")
    print("  only on a violation, which is an invariant nothing enforces: it")
    print("  holds until somebody adds a broad deny above a narrower allow,")
    print("  and no part of the file will tell them they have.")
    print()
    print("  Strictest-match has its own limit, worth stating: it cannot")
    print("  express 'deny this family except this one call'. Express that as")
    print("  a deny with a constraint, which is what the http rule above is.")

    rule(f"Cost per check, averaged over {RUNS:,} runs")
    allowed_call = timeit.timeit(
        lambda: strict.check("db.read", {"table": "users"}), number=RUNS
    ) / RUNS * 1e6
    denied_call = timeit.timeit(
        lambda: strict.check("http.post", {"url": "http://10.0.0.5/admin"}), number=RUNS
    ) / RUNS * 1e6
    row("a call that passes", f"{allowed_call:.2f} us")
    row("a call that is refused", f"{denied_call:.2f} us")
    row("checks per second", f"{1e6 / allowed_call:,.0f}")

    print()
    print("  Evaluating every rule costs microseconds and removes a class of")
    print("  bug that code review does not reliably catch: a permission")
    print("  written before the exception that was meant to override it.")


if __name__ == "__main__":
    main()

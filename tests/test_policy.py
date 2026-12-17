from __future__ import annotations

import pytest

from agent_guardrails import (
    ArgumentConstraint,
    Decision,
    Effect,
    PolicyEngine,
    PolicyError,
    Rule,
    allow,
    allowlist,
    confirm,
    deny,
)


def test_effects_are_ordered_by_strictness():
    assert Effect.ALLOW < Effect.CONFIRM < Effect.DENY


def test_a_rule_needs_a_name():
    with pytest.raises(PolicyError, match="needs a name"):
        Rule(name="")


def test_an_effect_may_be_given_as_a_string():
    assert Rule("r", effect="deny").effect is Effect.DENY


def test_duplicate_rule_names_are_refused():
    engine = PolicyEngine([deny("r")])
    with pytest.raises(PolicyError, match="duplicate"):
        engine.add(deny("r"))


def test_a_bad_pattern_is_caught_at_construction():
    with pytest.raises(PolicyError, match="bad pattern"):
        ArgumentConstraint("path", matches="([unclosed")


def test_an_empty_policy_allows():
    assert PolicyEngine().check("anything").allowed


def test_the_default_effect_can_be_deny():
    assert PolicyEngine(default=Effect.DENY).check("anything").denied


def test_a_glob_covers_a_family():
    engine = PolicyEngine([deny("no_db", "db.*")])
    assert engine.check("db.write").denied
    assert engine.check("db.read").denied
    assert engine.check("search").allowed


def test_a_constraint_fires_only_when_violated():
    engine = PolicyEngine([
        deny("staging_only", "db.write", constraints=(ArgumentConstraint("database", one_of=("staging",)),))
    ])
    assert engine.check("db.write", {"database": "prod"}).denied
    assert engine.check("db.write", {"database": "staging"}).allowed


def test_a_missing_optional_argument_does_not_violate():
    engine = PolicyEngine([deny("r", constraints=(ArgumentConstraint("mode", equals="safe"),))])
    assert engine.check("tool", {}).allowed


def test_a_required_argument_is_enforced():
    engine = PolicyEngine([deny("r", constraints=(ArgumentConstraint("mode", required=True),))])
    assert engine.check("tool", {}).denied


@pytest.mark.parametrize(
    ("constraint", "bad", "good"),
    [
        (ArgumentConstraint("x", equals=1), 2, 1),
        (ArgumentConstraint("x", one_of=(1, 2)), 3, 2),
        (ArgumentConstraint("x", matches=r"^\d+$"), "abc", "123"),
        (ArgumentConstraint("x", max_length=3), "abcd", "abc"),
        (ArgumentConstraint("x", minimum=5), 4, 5),
        (ArgumentConstraint("x", maximum=5), 6, 5),
    ],
)
def test_each_constraint_kind(constraint, bad, good):
    engine = PolicyEngine([deny("r", constraints=(constraint,))])
    assert engine.check("t", {"x": bad}).denied
    assert engine.check("t", {"x": good}).allowed


def test_a_non_numeric_value_fails_a_numeric_bound():
    # NaN compares false against every bound, so this must not pass silently.
    engine = PolicyEngine([deny("r", constraints=(ArgumentConstraint("x", minimum=0),))])
    decision = engine.check("t", {"x": "not a number"})
    assert decision.denied
    assert "not a number" in decision.findings[0].detail


def test_a_numeric_string_still_satisfies_a_bound():
    engine = PolicyEngine([deny("r", constraints=(ArgumentConstraint("x", minimum=0),))])
    assert engine.check("t", {"x": "5"}).allowed


def test_none_fails_a_numeric_bound():
    engine = PolicyEngine([deny("r", constraints=(ArgumentConstraint("x", maximum=10),))])
    assert engine.check("t", {"x": None}).denied


def test_a_predicate_can_express_what_fields_cannot():
    engine = PolicyEngine([
        deny("no_recursion", when=lambda tool, args: args.get("depth", 0) > 3)
    ])
    assert engine.check("t", {"depth": 9}).denied
    assert engine.check("t", {"depth": 1}).allowed


def test_an_allowlist_denies_everything_outside_it():
    engine = PolicyEngine([allowlist("only_reads", ["search", "read"])])
    assert engine.check("search").allowed
    assert engine.check("db.drop").denied
    assert "search" in engine.check("db.drop").findings[0].detail


def test_the_strictest_matching_rule_wins():
    engine = PolicyEngine([allow("fine", "db.*"), confirm("careful", "db.*"), deny("never", "db.write")])
    assert engine.check("db.write").denied
    assert engine.check("db.read").needs_confirmation


def test_first_match_takes_the_first_rule_instead():
    engine = PolicyEngine(
        [allow("fine", "db.*"), deny("never", "db.write")], first_match=True
    )
    assert engine.check("db.write").allowed


def test_every_matching_rule_is_reported():
    engine = PolicyEngine([confirm("a", "t"), deny("b", "t"), confirm("c", "t")])
    assert len(engine.check("t").findings) == 3


def test_the_explanation_names_the_rules():
    engine = PolicyEngine([deny("no_prod", "db.write", reason="production is read-only")])
    text = engine.check("db.write").explain()
    assert "no_prod" in text
    assert "production is read-only" in text


def test_the_explanation_of_an_allowed_call_says_so():
    assert "no rule matched" in PolicyEngine().check("t").explain()


def test_rules_are_listed_by_name():
    engine = PolicyEngine([deny("a"), deny("b")])
    assert engine.names() == ("a", "b")
    assert len(engine) == 2


def test_extend_adds_several():
    engine = PolicyEngine()
    engine.extend([deny("a"), deny("b")])
    assert len(engine) == 2


def test_worst_combines_decisions():
    combined = Decision.worst([Decision(Effect.ALLOW), Decision(Effect.DENY), Decision(Effect.CONFIRM)])
    assert combined.denied


def test_worst_of_nothing_allows():
    assert Decision.worst([]).allowed


def test_effects_do_not_compare_with_other_types():
    assert Effect.ALLOW.__lt__(1) is NotImplemented

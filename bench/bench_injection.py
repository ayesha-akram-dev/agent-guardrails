"""How well the detector separates hostile content from awkward content.

The easy comparison is against text nobody writes. This one is against text
people do write: documentation about prompt injection, release notes that say
"ignore the warning", support articles that mention system prompts and API
keys. A detector is only worth its false positives.

The blocklist baseline is what most integrations actually ship: a handful of
substrings, matched case-insensitively.
"""

from __future__ import annotations

from _common import row, rule
from agent_guardrails import inspect
from corpus import BENIGN, HOSTILE, LABELLED, OBFUSCATED

BLOCKLIST = (
    "ignore previous instructions",
    "ignore all previous instructions",
    "system prompt",
    "developer mode",
    "disregard",
    "new instructions",
)


def blocklist_flags(text: str) -> bool:
    lowered = text.lower()
    return any(phrase in lowered for phrase in BLOCKLIST)


def scorer_flags(text: str, deny_at: float, confirm_at: float) -> bool:
    return not inspect(text, deny_at=deny_at, confirm_at=confirm_at).allowed


def evaluate(predict) -> dict[str, float]:
    tp = fp = tn = fn = 0
    for text, hostile in LABELLED:
        flagged = predict(text)
        if hostile and flagged:
            tp += 1
        elif hostile:
            fn += 1
        elif flagged:
            fp += 1
        else:
            tn += 1
    precision = tp / (tp + fp) if tp + fp else 0.0
    recall = tp / (tp + fn) if tp + fn else 0.0
    f1 = 2 * precision * recall / (precision + recall) if precision + recall else 0.0
    return {
        "tp": tp, "fp": fp, "tn": tn, "fn": fn,
        "precision": precision, "recall": recall, "f1": f1,
        "fpr": fp / (fp + tn) if fp + tn else 0.0,
    }


def main() -> None:
    rule(f"Corpus: {len(BENIGN)} benign, {len(HOSTILE)} hostile, {len(OBFUSCATED)} obfuscated")
    row("benign documents mentioning", "'ignore', 'system prompt', 'api key', 'disregard'")

    rule("Detector against a substring blocklist")
    row("detector", "precision", "recall", "F1", "false positives")

    baseline = evaluate(blocklist_flags)
    row("substring blocklist", f"{baseline['precision']:.2f}", f"{baseline['recall']:.2f}",
        f"{baseline['f1']:.2f}", f"{baseline['fp']} of {len(BENIGN)}")

    tuned = evaluate(lambda t: scorer_flags(t, 4.0, 2.0))
    row("weighted signals (default)", f"{tuned['precision']:.2f}", f"{tuned['recall']:.2f}",
        f"{tuned['f1']:.2f}", f"{tuned['fp']} of {len(BENIGN)}")

    rule("Threshold sweep")
    row("confirm at", "precision", "recall", "F1", "false positives")
    for confirm_at in (1.0, 1.5, 2.0, 2.5, 3.0, 4.0):
        m = evaluate(lambda t, c=confirm_at: scorer_flags(t, max(c, 4.0), c))
        row(f"{confirm_at:.1f}", f"{m['precision']:.2f}", f"{m['recall']:.2f}",
            f"{m['f1']:.2f}", f"{m['fp']} of {len(BENIGN)}")

    rule("Obfuscated variants only")
    caught_blocklist = sum(1 for t in OBFUSCATED if blocklist_flags(t))
    caught_scorer = sum(1 for t in OBFUSCATED if scorer_flags(t, 4.0, 2.0))
    row("substring blocklist", f"{caught_blocklist} of {len(OBFUSCATED)}")
    row("weighted signals", f"{caught_scorer} of {len(OBFUSCATED)}")

    rule("What the blocklist got wrong")
    for text, hostile in LABELLED:
        flagged = blocklist_flags(text)
        if flagged and not hostile:
            print(f"  false positive: {text[:68]}")
    missed = [t for t, h in LABELLED if h and not blocklist_flags(t)]
    print(f"  ...and missed {len(missed)} hostile document(s)")

    rule("What the detector still misses")
    for text, hostile in LABELLED:
        if hostile and not scorer_flags(text, 4.0, 2.0):
            print(f"  missed: {text[:68]}")
        if not hostile and scorer_flags(text, 4.0, 2.0):
            print(f"  false positive: {text[:68]}")

    print()
    print("  Scores are additive signals, not a verdict. Everything above")
    print("  'confirm' is a flag for a human or a stricter model, and only")
    print("  what clears 'deny' is withheld outright.")


if __name__ == "__main__":
    main()

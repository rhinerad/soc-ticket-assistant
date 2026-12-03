"""Step 2: prompt tuning with DSPy GEPA (train and val alerts only; the test set and its held-out kinds of
alert are never shown to it).

Output: results/gepa_instructions.txt and results/gepa_log.json
"""
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import dspy  # noqa: E402

from soc import config, data, llm, task  # noqa: E402

WEIGHTS = {"verdict": 0.4, "severity": 0.15, "attack_technique": 0.25, "escalate": 0.1, "summary": 0.1}


def metric(gold, pred, trace=None, pred_name=None, pred_trace=None):
    """Score 0-1 from the four checkable fields plus a basic summary check. The feedback names every miss."""
    got = {"verdict": task.pick(getattr(pred, "verdict", ""), task.VERDICTS),
           "severity": task.pick(getattr(pred, "severity", ""), task.SEVERITIES),
           "attack_technique": task.technique(getattr(pred, "attack_technique", "")),
           "escalate": task.yes_no(getattr(pred, "escalate", ""))}
    score, notes = 0.0, []
    for k in ("verdict", "severity", "escalate"):
        if got[k] == gold[k]:
            score += WEIGHTS[k]
        else:
            notes.append(f"{k}: answered {got[k]!r}, should be {gold[k]!r}.")
    if task.technique_correct(gold.attack_technique, got["attack_technique"]):
        score += WEIGHTS["attack_technique"]
    else:
        notes.append(f"attack_technique: answered {got['attack_technique']!r}, should be {gold.attack_technique!r}.")
    summary = (getattr(pred, "summary", "") or "").strip()
    n = len(summary.split())
    if 20 <= n <= 110 and gold.host.lower() in summary.lower():
        score += WEIGHTS["summary"]
    else:
        notes.append(f"summary should be 2-4 plain sentences (it was {n} words) and name the machine {gold.host}.")
    return dspy.Prediction(score=round(score, 3), feedback=" ".join(notes) or "Every field right.")


def main():
    llm.gpu_check()
    dspy.configure(lm=llm.dspy_lm(config.STUDENT), adapter=dspy.ChatAdapter())
    train, val = data.examples("train"), data.examples("val")
    optimizer = dspy.GEPA(metric=metric, auto="light", num_threads=1, track_stats=True, seed=config.SEED,
                          reflection_lm=llm.dspy_lm(config.TEACHER, temperature=1.0, max_tokens=4000))
    tuned = optimizer.compile(task.make_program(), trainset=train, valset=val)
    instructions = tuned.signature.instructions
    config.RESULTS.mkdir(exist_ok=True)
    (config.RESULTS / "gepa_instructions.txt").write_text(instructions, encoding="utf-8", newline="\n")
    r = tuned.detailed_results
    log = {"student": config.STUDENT, "reflection_model": config.TEACHER, "budget": "auto=light",
           "train_alerts": len(train), "val_alerts": len(val),
           "val_scores_per_candidate": list(r.val_aggregate_scores),
           "best_candidate": r.best_idx, "metric_calls": r.total_metric_calls}
    (config.RESULTS / "gepa_log.json").write_text(json.dumps(log, indent=2), encoding="utf-8", newline="\n")
    print(json.dumps(log, indent=2))
    print("\nTuned instructions:\n" + instructions)


if __name__ == "__main__":
    main()

"""Load the SAMPLE DATA splits."""
import json

import dspy

from . import config

TARGETS = ["verdict", "severity", "attack_technique", "escalate"]


def load(split):
    rows = []
    with open(config.DATA / f"{split}.jsonl", encoding="utf-8") as f:
        for line in f:
            r = json.loads(line)
            if "_note" not in r:
                rows.append(r)
    return rows


def examples(split):
    return [dspy.Example(alert=r["alert"], id=r["id"], host=r["host"], scenario=r["scenario"],
                         **{k: r[k] for k in TARGETS}).with_inputs("alert") for r in load(split)]

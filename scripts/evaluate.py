"""Step 4: run one system over the test alerts and save every ticket.

Systems: baseline (small model, plain instructions), gepa (small model, tuned prompt), lora (fine-tuned
small model), reference (big model, plain instructions).
Output: results/predictions-<system>.jsonl
"""
import argparse
import json
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import dspy  # noqa: E402

from soc import config, data, llm, task  # noqa: E402

SYSTEMS = {
    "baseline": lambda: (config.STUDENT, None),
    "gepa": lambda: (config.STUDENT, (config.RESULTS / "gepa_instructions.txt").read_text(encoding="utf-8")),
    "lora": lambda: (config.LORA_MODEL, None),
    "reference": lambda: (config.TEACHER, None),
}


def parse(p):
    return {"verdict": task.pick(p.verdict, task.VERDICTS), "severity": task.pick(p.severity, task.SEVERITIES),
            "attack_technique": task.technique(p.attack_technique), "escalate": task.yes_no(p.escalate),
            "summary": (p.summary or "").strip()}


def run(system, split="test"):
    model, instructions = SYSTEMS[system]()
    program = task.make_program(instructions)
    rows = data.load(split)
    config.RESULTS.mkdir(exist_ok=True)
    out_path = config.RESULTS / f"predictions-{system}.jsonl"
    with dspy.context(lm=llm.dspy_lm(model), adapter=dspy.ChatAdapter()):
        program(alert=rows[0]["alert"])                      # warm-up: load the model before timing
        with open(out_path, "w", encoding="utf-8", newline="\n") as out:
            for i, r in enumerate(rows, 1):
                t0 = time.perf_counter()
                try:
                    got, ok = parse(program(alert=r["alert"])), True
                except Exception as e:                          # a broken answer counts against the system
                    got, ok = {k: None for k in data.TARGETS} | {"summary": ""}, False
                    print(f"  {r['id']}: unparseable answer ({type(e).__name__})")
                secs = time.perf_counter() - t0
                correct = {"verdict": got["verdict"] == r["verdict"], "severity": got["severity"] == r["severity"],
                           "attack_technique": task.technique_correct(r["attack_technique"], got["attack_technique"]),
                           "escalate": got["escalate"] == r["escalate"]}
                rec = {"id": r["id"], "scenario": r["scenario"], "unseen": r["unseen_kind"], "tricky": r["tricky"],
                       "gold": {k: r[k] for k in data.TARGETS}, "got": got, "correct": correct, "parsed": ok,
                       "seconds": round(secs, 3)}
                out.write(json.dumps(rec, ensure_ascii=False) + "\n")
                print(f"{i:3d}/{len(rows)} {system:9s} {r['verdict']:10s} -> {got['verdict'] or '?':10s} "
                      f"{got['attack_technique'] or '?':10s} {secs:4.1f}s", flush=True)
    return out_path


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("system", choices=SYSTEMS)
    ap.add_argument("--split", default="test")
    a = ap.parse_args()
    llm.gpu_check()
    print("saved", run(a.system, a.split))

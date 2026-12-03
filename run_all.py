"""One command for the whole comparison: python run_all.py

Steps that already have output are skipped, so you can stop and re-run. Pass --fresh to redo everything.
The fine-tune step needs a separate Python with Unsloth: set TRAIN_PYTHON to it (see README).
"""
import argparse
import os
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent
PY = sys.executable
TRAIN_PY = os.environ.get("TRAIN_PYTHON", PY)

STEPS = [
    ("make the sample alerts", [PY, "scripts/generate_data.py"], "data/test.jsonl"),
    ("tune the prompt (GEPA)", [PY, "scripts/tune_prompt.py"], "results/gepa_instructions.txt"),
    ("prepare fine-tune data", [PY, "scripts/prepare_finetune.py"], "data/finetune.jsonl"),
    ("fine-tune (LoRA)", [TRAIN_PY, "scripts/train_lora.py"], "results/lora_train.json"),
    ("score: plain model", [PY, "scripts/evaluate.py", "baseline"], "results/predictions-baseline.jsonl"),
    ("score: prompt-tuned", [PY, "scripts/evaluate.py", "gepa"], "results/predictions-gepa.jsonl"),
    ("score: fine-tuned", [PY, "scripts/evaluate.py", "lora"], "results/predictions-lora.jsonl"),
    ("score: big reference model", [PY, "scripts/evaluate.py", "reference"], "results/predictions-reference.jsonl"),
    ("judge the summaries", [PY, "scripts/judge_summaries.py", "baseline", "gepa", "lora", "reference"],
     "results/judged-reference.jsonl"),
    ("scoreboard and chart", [PY, "scripts/scoreboard.py"], None),
]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--fresh", action="store_true")
    a = ap.parse_args()
    for name, cmd, done in STEPS:
        if done and not a.fresh and (ROOT / done).exists():
            print(f"== skip: {name} ({done} exists)")
            continue
        print(f"== {name}", flush=True)
        subprocess.run(cmd, cwd=ROOT, check=True)


if __name__ == "__main__":
    main()

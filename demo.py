"""Try it on alerts: python demo.py [--system gepa|lora|baseline|reference] alert.json [...]

Each file holds one Wazuh-style alert as JSON. Prints the ticket. The model is loaded first and that time is
shown on its own line.
"""
import argparse
import sys
import textwrap
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import dspy  # noqa: E402

from soc import config, llm, task  # noqa: E402


def pick(system):
    if system == "gepa":
        return config.STUDENT, (config.RESULTS / "gepa_instructions.txt").read_text(encoding="utf-8")
    return {"baseline": config.STUDENT, "lora": config.LORA_MODEL, "reference": config.TEACHER}[system], None


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--system", default="reference", choices=["baseline", "gepa", "lora", "reference"])
    ap.add_argument("alerts", nargs="+")
    a = ap.parse_args()
    model, instr = pick(a.system)
    t0 = time.perf_counter()
    llm.chat(model, [{"role": "user", "content": "hi"}], num_predict=1)   # load the model once
    print(f"Model loaded ({time.perf_counter() - t0:.1f} s)")
    program = task.make_program(instr)
    with dspy.context(lm=llm.dspy_lm(model), adapter=dspy.ChatAdapter()):
        for f in a.alerts:
            alert = Path(f).read_text(encoding="utf-8")
            t0 = time.perf_counter()
            p = program(alert=alert)
            secs = time.perf_counter() - t0
            print(f"\n{Path(f).name}   ({secs:.1f} s, {a.system})")
            print(f"  Verdict:   {task.pick(p.verdict, task.VERDICTS) or p.verdict}")
            print(f"  Severity:  {task.pick(p.severity, task.SEVERITIES) or p.severity}")
            print(f"  ATT&CK:    {task.technique(p.attack_technique) or p.attack_technique}")
            print(f"  Escalate:  {task.yes_no(p.escalate) or p.escalate}")
            print(textwrap.fill((p.summary or "").strip(), 88, initial_indent="  Summary:   ",
                                subsequent_indent="             "))


if __name__ == "__main__":
    main()

"""Step 5: grade the plain-English ticket summaries with a judge model from a different family.

The judge sees the alert, the correct assessment and the summary, and gives 1-5.
Output: results/judged-<system>.jsonl
"""
import argparse
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from soc import config, data, llm  # noqa: E402

RUBRIC = """You review tickets written by a level-1 SOC analyst for a small office. Be strict and consistent.

Alert:
{alert}

Correct assessment: verdict {verdict}, severity {severity}, ATT&CK {attack_technique}, escalate {escalate}.

Ticket summary to grade:
---
{summary}
---

Score 1-5:
5 = accurate, names the machine and what happened, explains why it matters in plain English a business owner
    could follow, gives a sensible next step, invents nothing
4 = good, one small gap (e.g. vague next step)
3 = usable after a quick edit
2 = misleading or mostly jargon, or the wrong level of alarm
1 = wrong (calls an attack harmless or the reverse), invents facts, or empty
Return JSON: {{"score": 1-5, "reason": "one sentence"}}"""


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("systems", nargs="+")
    a = ap.parse_args()
    llm.gpu_check()
    alerts = {r["id"]: r for r in data.load("test")}
    for system in a.systems:
        preds = [json.loads(line) for line in open(config.RESULTS / f"predictions-{system}.jsonl", encoding="utf-8")]
        out_path = config.RESULTS / f"judged-{system}.jsonl"
        with open(out_path, "w", encoding="utf-8", newline="\n") as out:
            for p in preds:
                r = alerts[p["id"]]
                if not p["got"]["summary"]:
                    score, reason = 1, "no summary"
                else:
                    prompt = RUBRIC.format(alert=r["alert"], summary=p["got"]["summary"],
                                           **{k: r[k] for k in data.TARGETS})
                    score, reason = None, ""
                    for _ in range(3):
                        text, _ = llm.chat(config.JUDGE, [{"role": "user", "content": prompt}], fmt="json",
                                           num_predict=200)
                        try:
                            j = json.loads(text)
                            score, reason = int(j["score"]), str(j.get("reason", ""))
                            if 1 <= score <= 5:
                                break
                        except (ValueError, KeyError, TypeError):
                            pass
                    if score is None:
                        score, reason = 1, "judge gave no valid score"
                out.write(json.dumps({"id": p["id"], "score": score, "reason": reason}, ensure_ascii=False) + "\n")
                print(f"{system:9s} {p['id']} {score}  {reason[:90]}", flush=True)
        print("saved", out_path)


if __name__ == "__main__":
    main()

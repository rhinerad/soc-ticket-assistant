# SOC ticket assistant: security alerts to plain-English tickets, with a local model

A demo of using a local AI model for a first-line security job: read one [Wazuh](https://wazuh.com)-style alert from a small office and write the ticket a level-1 analyst would. That means a verdict (benign, suspicious, malicious), a severity, the MITRE ATT&CK technique, whether to escalate, and a 2-4 sentence summary a business owner could follow.

I tried to make **Qwen2.5 1.5B** good enough through prompt tuning and fine-tuning, and compared it with a model ten times its size, all on the same 80 test alerts that none of them saw while being tuned. Everything runs on one PC through [Ollama](https://ollama.com), so no alert data leaves the building.

**The short answer: for this job the 1.5B model is not good enough, even after tuning. Use the 14B model.** It took 1.5 seconds per alert, which is fine for alert volumes in a small office.

> **Sample data.** Every machine name, user name, file and address in these alerts was invented by [scripts/generate_data.py](scripts/generate_data.py). IP addresses come from ranges reserved for documentation and private networks. Nothing comes from a real network.

![Scoreboard: right verdict, right verdict on new kinds of alert, right ATT&CK technique](docs/scoreboard.png)

## Results

80 held-out test alerts: 22 malicious, 34 suspicious, 24 benign. Same alerts for every system.

| | Plain small model | Prompt-tuned (GEPA) | Fine-tuned (LoRA) | Big model (reference) |
|---|---|---|---|---|
| Right verdict | 30% | 48.8% | 53.8% | **93.8%** |
| ...on kinds of alert seen in tuning (32) | 37.5% | 46.9% | 71.9% | **84.4%** |
| ...on 4 kinds never seen in tuning (48) | 25% | 50% | 41.7% | **100%** |
| Attacks called benign (of 22 malicious) | 22 | 16 | 12 | **0** |
| Harmless alerts called malicious (of 24) | 0 | 0 | 0 | 0 |
| Right ATT&CK technique | 30% | 41.2% | 45% | **81.2%** |
| Right severity | 30% | 42.5% | 47.5% | **78.8%** |
| Right escalate yes/no | 45% | 43.8% | 56.2% | **81.2%** |
| Summaries ready to use (judge gave 4 or 5) | 17.5% | 17.5% | 37.5% | **67.5%** |
| Seconds per alert (median, model already loaded) | 0.3 | 0.58 | 0.37 | 1.49 |

The full table is in [results/scoreboard.md](results/scoreboard.md) and every answer is in `results/`. The numbers are written by [scripts/scoreboard.py](scripts/scoreboard.py) from those files, not typed in.

**What this shows**

- **The plain 1.5B model called every single alert benign**, ransomware included. Its 30% is just the share of benign alerts in the test set.
- **Tuning helped but not nearly enough.** GEPA cut the attacks called benign from 22 to 16 and the fine-tune to 12, and the fine-tune doubled the ready-to-use summaries. The best of them still called 12 of 22 attacks harmless. In security, that is the number that decides it.
- **The fine-tune didn't carry over to new kinds of alert.** On the 16 kinds of alert it was trained on it reached 72%, but on the 4 kinds held out it got 42%, below the tuned prompt. 160 examples teach a small model the examples, not the reasoning.
- **The 14B model is the one to use here.** It called no attack benign and no harmless alert malicious. All 5 of its wrong verdicts were "suspicious" (3 benign alerts, 2 malicious ones), which still gets a person to look.

This is a different answer from my [email](https://github.com/rhinerad/ai-email-triage-demo) and [document](https://github.com/rhinerad/ai-document-extractor-demo) demos, where the tuned 1.5B model came close to the 14B. That is the point of measuring: the right model size depends on the job.

![Demo: three sample alerts turned into tickets by the 14B model](docs/demo.gif)

## How it works

```mermaid
flowchart LR
    G["Script invents 240 alerts<br/>from 20 kinds of activity"] --> SP["Split: 128 train / 32 val / 80 test<br/>(4 kinds only in test)"]
    SP --> P["GEPA: rewrite the prompt<br/>using train + val"]
    SP --> S["qwen3:14b writes a summary per<br/>training alert; code checks it, retries"]
    S --> L["LoRA fine-tune of<br/>Qwen2.5 1.5B (Unsloth)"]
    P --> E["Score all systems<br/>on the 80 test alerts"]
    L --> E
    E --> J["gemma4:12b grades the summaries<br/>(different model family)"]
    J --> B["Scoreboard + chart"]
```

1. **Sample data** ([scripts/generate_data.py](scripts/generate_data.py)). A script writes 240 alerts from 20 kinds of activity, each with a known verdict, severity, technique and escalation. Several come in look-alike pairs: the same tool or rule, harmless in one case and an attack in the other, so a model can't score well by reacting to keywords. Wazuh's own ATT&CK tag is left off most alerts, so the technique has to come from reading the activity.
2. **Split.** Four whole kinds of activity (backup software reading many files, mshta running a remote script, an unsigned service from a Temp folder, the security log being cleared) appear only in the test set.
3. **Prompt tuning** ([scripts/tune_prompt.py](scripts/tune_prompt.py)). [DSPy GEPA](https://dspy.ai/api/optimizers/GEPA/) runs the small model on training alerts. qwen3:14b reads written feedback about each miss (wrong verdict, wrong technique, a summary that doesn't name the machine) and proposes better instructions. On the validation alerts the best candidate scored 0.49, against 0.42 for the starting prompt.
4. **Fine-tuning** ([scripts/prepare_finetune.py](scripts/prepare_finetune.py), [scripts/train_lora.py](scripts/train_lora.py)). The verdict, severity, technique and escalation are known for each training alert. The summary has no single right answer, so qwen3:14b writes one, given the right answers. Code checks it (2-4 sentences, doesn't call it the wrong verdict) and sends it back with the problems listed. The 12 that still failed are left out, and a LoRA adapter is trained on the other 148 with [Unsloth](https://unsloth.ai) (3 epochs, about a minute), then loaded into Ollama.
5. **Scoring** ([scripts/evaluate.py](scripts/evaluate.py), [scripts/judge_summaries.py](scripts/judge_summaries.py)). Every system reads the 80 test alerts. Code checks the four structured answers. A judge from a different model family sees the alert, the right assessment and the summary, and scores it 1 to 5 against a fixed rubric.

## Quick start

You need Python (tested on 3.12), [Ollama](https://ollama.com), and an NVIDIA GPU for the full run (the demo runs on CPU, slowly).

```bash
git clone https://github.com/rhinerad/soc-ticket-assistant
cd soc-ticket-assistant
pip install -r requirements.txt
ollama pull qwen2.5:1.5b && ollama pull qwen3:14b && ollama pull gemma4:12b
python run_all.py
```

`run_all.py` runs every step in order and skips any step whose output already exists, so you can stop it and start it again. The sample data and results are already in the repo; delete `results/` to score again, or pass `--fresh` to redo everything.

The fine-tune step needs a separate Python environment with Unsloth (see [requirements-train.txt](requirements-train.txt)). Point `TRAIN_PYTHON` at it before running `run_all.py`. Model names and the Ollama address are environment variables; [.env.example](.env.example) lists them with their defaults.

**Try it on alerts:**

```bash
python demo.py examples/*.json        # 14B by default; or --system lora / gepa / baseline
```

## Limits

- **The alerts are made up by a script.** 20 kinds of activity is a small slice of what a real Wazuh install sees, and real alerts are noisier. These numbers compare the approaches; they don't predict accuracy on a real network.
- **This is a first-line helper, not a replacement for an analyst.** Even the 14B model got about 1 in 5 techniques and severities wrong. The tickets are drafts for a person to check.
- **ATT&CK IDs can be invented.** In the demo recording the 14B model answered T1486.001 for ransomware; the real technique is T1486, which has no sub-techniques. The scoring counts a sub-technique of the right parent as right, so it doesn't catch that.
- **The test set is small.** 80 alerts, and 48 of them come from the 4 held-out kinds, so those 4 kinds weigh heavily in the overall numbers. Small differences between systems are not meaningful; the gap between the 1.5B systems and the 14B model is.
- **The summary grades come from another AI model.** gemma4:12b, from a different family than the models it grades, with a fixed rubric. I did not grade them by hand.
- **Speed was measured on one RTX 5080** with the model already loaded.

## Layout

```
data/        sample alerts (all/train/val/test.jsonl), teacher summaries, fine-tune set
soc/         the task: verdicts, severities, the analyst guide, the DSPy program, answer parsing
scripts/     one script per step, run in order by run_all.py
results/     tuned prompt, predictions, judge grades, scoreboard
examples/    three sample alerts for demo.py
docs/        chart and demo recording
```

## Related

- [Home-SOC-](https://github.com/rhinerad/Home-SOC-): the home lab this grew out of.
- [ai-email-triage-demo](https://github.com/rhinerad/ai-email-triage-demo) and [ai-document-extractor-demo](https://github.com/rhinerad/ai-document-extractor-demo): the same approach on office tasks.

## License

MIT. See [LICENSE](LICENSE).

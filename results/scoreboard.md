| | Plain small model | Prompt-tuned (GEPA) | Fine-tuned (LoRA) | Big model (reference) |
|---|---|---|---|---|
| Right verdict | 30% | 48.8% | 53.8% | 93.8% |
| ...on kinds of alert seen in tuning | 37.5% | 46.9% | 71.9% | 84.4% |
| ...on 4 kinds never seen in tuning | 25% | 50% | 41.7% | 100% |
| Attacks called benign | 22 of 22 | 16 of 22 | 12 of 22 | 0 of 22 |
| Harmless alerts called malicious | 0 of 24 | 0 of 24 | 0 of 24 | 0 of 24 |
| Right ATT&CK technique | 30% | 41.2% | 45% | 81.2% |
| Right severity | 30% | 42.5% | 47.5% | 78.8% |
| Right escalate yes/no | 45% | 43.8% | 56.2% | 81.2% |
| Summaries ready to use (judge 4-5) | 17.5% | 17.5% | 37.5% | 67.5% |
| Average judge score (1-5) | 1.76 | 2.24 | 2.48 | 3.65 |
| Answers the script couldn't read | 0 | 0 | 0 | 0 |
| Seconds per alert (median) | 0.3 s | 0.58 s | 0.37 s | 1.49 s |

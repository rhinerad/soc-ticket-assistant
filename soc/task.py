"""The task: read one security alert and write the ticket a level-1 analyst would.

Shared by every system being compared, the fine-tune and the scoring.
"""
import re

import dspy

VERDICTS = ["benign", "suspicious", "malicious"]
SEVERITIES = ["low", "medium", "high", "critical"]

GUIDE = """\
How to decide:
- benign: expected activity with a clear, harmless explanation (a known updater, an IT script, a typo).
- suspicious: could be an attack, needs a person to look (unusual parent process, download from an unknown
  host, a burst of failed logons).
- malicious: clearly an attack technique doing harm (credential dumping, deleting backups/shadow copies,
  mass file encryption, a new admin account plus remote access).
Severity: benign -> low; suspicious -> medium, or high if it touches credentials or persistence;
malicious -> high, or critical if data is being destroyed or encrypted.
ATT&CK technique: the MITRE ATT&CK ID of what the activity is (e.g. T1059.001), or "none" for benign.
Escalate: yes for anything malicious or high/critical, otherwise no.
Summary: 2-4 plain-English sentences a business owner could follow: what happened, on which machine, why it
matters, and the next step. Use only facts from the alert."""


class WriteTicket(dspy.Signature):
    """Turn a Wazuh security alert into a level-1 SOC ticket."""

    alert: str = dspy.InputField(desc="the alert as JSON")
    verdict: str = dspy.OutputField(desc="one of: " + ", ".join(VERDICTS))
    severity: str = dspy.OutputField(desc="one of: " + ", ".join(SEVERITIES))
    attack_technique: str = dspy.OutputField(desc='MITRE ATT&CK technique ID like T1059.001, or "none"')
    escalate: str = dspy.OutputField(desc="yes or no")
    summary: str = dspy.OutputField(desc="2-4 plain-English sentences")


def base_instructions():
    return WriteTicket.__doc__.strip() + "\n\n" + GUIDE


def make_program(instructions=None):
    return dspy.Predict(WriteTicket.with_instructions(instructions or base_instructions()))


def pick(text, options):
    t = re.sub(r"[^a-z]", " ", (text or "").lower()).split()
    hits = [o for o in options if o in t]
    return hits[0] if len(hits) == 1 else None


def technique(text):
    t = (text or "").strip().upper()
    if t in ("", "NONE", "N/A", "NA", "NULL"):
        return "none"
    m = re.search(r"T\d{4}(?:\.\d{3})?", t)
    return m.group(0) if m else None


def yes_no(text):
    t = (text or "").strip().lower()
    return "yes" if t.startswith(("yes", "true")) else "no" if t.startswith(("no", "false")) else None


def technique_correct(gold, got):
    """Exact ID, or the right parent technique when the sub-technique differs (T1059 vs T1059.001)."""
    if got is None:
        return False
    return got == gold or (gold != "none" and got != "none" and got.split(".")[0] == gold.split(".")[0])

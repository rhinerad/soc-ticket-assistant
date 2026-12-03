"""Settings, read from environment variables (see .env.example). Nothing secret lives here."""
import os
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DATA = ROOT / "data"
RESULTS = ROOT / "results"

OLLAMA_URL = os.environ.get("OLLAMA_URL", "http://127.0.0.1:11434")

# The small model being tuned (runs on an ordinary office PC), and its Hugging Face twin for the fine-tune.
STUDENT = os.environ.get("STUDENT_MODEL", "qwen2.5:1.5b")
STUDENT_HF = os.environ.get("STUDENT_HF_MODEL", "Qwen/Qwen2.5-1.5B-Instruct")
LORA_MODEL = os.environ.get("LORA_MODEL", "soc-ticket-lora")

# A bigger model: proposes better prompts during tuning, and is the reference row.
TEACHER = os.environ.get("TEACHER_MODEL", "qwen3:14b")
# The judge comes from a different model family than the models it grades.
JUDGE = os.environ.get("JUDGE_MODEL", "gemma4:12b")

SEED = int(os.environ.get("SEED", "7"))

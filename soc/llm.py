"""Small helpers for talking to Ollama: plain chat calls, DSPy language models, and a GPU guard."""
import json
import os
import shutil
import subprocess
import sys
import time
import urllib.request

from . import config


def chat(model, messages, temperature=0.0, num_predict=700, fmt=None, think=False):
    """One Ollama chat call. Returns (text, seconds)."""
    body = {"model": model, "messages": messages, "stream": False, "think": think,
            "options": {"temperature": temperature, "num_predict": num_predict, "seed": config.SEED}}
    if fmt:
        body["format"] = fmt
    req = urllib.request.Request(config.OLLAMA_URL + "/api/chat", data=json.dumps(body).encode(),
                                 headers={"Content-Type": "application/json"})
    t0 = time.perf_counter()
    with urllib.request.urlopen(req, timeout=600) as r:
        out = json.load(r)
    return out["message"]["content"], time.perf_counter() - t0


def dspy_lm(model, temperature=0.0, max_tokens=700):
    """A DSPy LM for an Ollama model. Thinking is off so every model answers the same way."""
    import dspy  # here, so the fine-tune Python (no DSPy) can still use this module

    return dspy.LM("ollama_chat/" + model, api_base=config.OLLAMA_URL, api_key="",
                   temperature=temperature, max_tokens=max_tokens, cache=False,
                   think=False)


def gpu_check():
    """Refuse to start GPU work while another job is using the card.

    Optional: GPU_LOCK_FILE names a lock file another project takes during its GPU jobs (JSON with a "pid").
    If that process is alive, wait for it.
    """
    lock = os.environ.get("GPU_LOCK_FILE")
    waited = False
    while lock and os.path.exists(lock):
        try:
            pid = json.load(open(lock, encoding="utf-8")).get("pid")
        except (OSError, ValueError):
            break
        if not _alive(pid):
            break
        if not waited:
            print(f"GPU lock held by pid {pid}; waiting for it to finish...", flush=True)
            waited = True
        time.sleep(30)
    if shutil.which("nvidia-smi"):
        out = subprocess.run(["nvidia-smi", "--query-gpu=utilization.gpu", "--format=csv,noheader,nounits"],
                             capture_output=True, text=True).stdout.strip().splitlines()
        if out and int(out[0] or 0) > 20:
            sys.exit(f"GPU is busy ({out[0]}% used by another job). Try again when it is free.")


def _alive(pid):
    if not isinstance(pid, int) or pid <= 0:
        return False
    if sys.platform == "win32":
        import ctypes
        k32 = ctypes.windll.kernel32
        h = k32.OpenProcess(0x1000, False, pid)
        if not h:
            return False
        try:
            code = ctypes.c_ulong()
            return bool(k32.GetExitCodeProcess(h, ctypes.byref(code))) and code.value == 259
        finally:
            k32.CloseHandle(h)
    try:
        os.kill(pid, 0)
        return True
    except OSError:
        return False

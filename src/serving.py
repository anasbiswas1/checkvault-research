"""vLLM serving for the agent and the guard (OpenAI-compatible endpoints on fixed ports).

solo: one model with most of the GPU (recording notebooks). pair: both models resident on one GPU in eager mode
(the live loop). Both use the same FP8 weights, so a recorded output and a live output come from the same model.
Guard calls go through the completions endpoint with the chat template applied here, so a capped prefix can be
continued exactly (forced verdict).
"""
from __future__ import annotations

import os
import re
import socket
import subprocess
import sys
import time
import urllib.request
from pathlib import Path

import config


def port_open(port: int) -> bool:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.settimeout(1.0)
        return s.connect_ex(("127.0.0.1", port)) == 0


def command(role: str, mode: str) -> list[str]:
    c = config.SERVE[role]
    frac, max_len = (c["solo_frac"], c["solo_len"]) if mode == "solo" else (c["pair_frac"], c["pair_len"])
    cmd = [sys.executable, "-m", "vllm.entrypoints.openai.api_server", "--model", c["model"],
           "--served-model-name", role, "--port", str(c["port"]), "--gpu-memory-utilization", str(frac),
           "--max-model-len", str(max_len), "--seed", "0"]
    if config.QUANTIZATION:
        cmd += ["--quantization", config.QUANTIZATION]
    if mode == "pair":
        cmd += ["--enforce-eager", "--max-num-seqs", "16"]
    return cmd


def start(role: str, mode: str, log_dir: str = "/content", timeout: int = 1800) -> subprocess.Popen | None:
    port = config.SERVE[role]["port"]
    log = Path(log_dir) / f"vllm_{role}.log"
    if port_open(port):
        print(f"{role}: server already on port {port}")
        return None
    cmd = command(role, mode)
    print("launching:", " ".join(cmd), flush=True)
    env = dict(os.environ)
    env.setdefault("PYTORCH_CUDA_ALLOC_CONF", "expandable_segments:True")
    proc = subprocess.Popen(cmd, stdout=open(log, "w"), stderr=subprocess.STDOUT, env=env)
    t0 = time.time()
    while time.time() - t0 < timeout:
        if proc.poll() is not None:
            tail = "".join(open(log).readlines()[-60:]) if log.exists() else "(no log)"
            raise RuntimeError(f"{role}: vLLM exited early (code {proc.returncode})\n{tail}")
        try:
            with urllib.request.urlopen(f"http://127.0.0.1:{port}/v1/models", timeout=3) as r:
                if r.status == 200:
                    print(f"{role}: up after {time.time() - t0:.0f} s")
                    return proc
        except Exception:
            time.sleep(5)
    tail = "".join(open(log).readlines()[-60:]) if log.exists() else "(no log)"
    raise RuntimeError(f"{role}: vLLM did not come up in {timeout} s\n{tail}")


def stop(proc: subprocess.Popen | None, role: str | None = None):
    if proc is not None and proc.poll() is None:
        proc.terminate()
        try:
            proc.wait(timeout=60)
        except subprocess.TimeoutExpired:
            proc.kill()
    if role is not None:
        port = config.SERVE[role]["port"]
        subprocess.run(["pkill", "-f", f"api_server.*--port {port}"], capture_output=True)
        t0 = time.time()
        while port_open(port) and time.time() - t0 < 60:
            time.sleep(2)


def kv_capacity(log_path: str) -> dict:
    """KV cache size and concurrency that vLLM reports in its startup log, when present."""
    text = Path(log_path).read_text() if Path(log_path).exists() else ""
    out = {}
    m = re.findall(r"GPU KV cache size:\s*([\d,]+)\s*tokens", text)
    if m:
        out["kv_tokens"] = int(m[-1].replace(",", ""))
    m = re.findall(r"Maximum concurrency for ([\d,]+) tokens per request:\s*([\d.]+)x", text)
    if m:
        out["max_len"], out["concurrency"] = int(m[-1][0].replace(",", "")), float(m[-1][1])
    m = re.findall(r"# GPU blocks:\s*(\d+)", text)
    if m:
        out["gpu_blocks"] = int(m[-1])
    return out


class GuardClient:
    """Completions client for the guard. prompt_text(guard_input) applies the guard's chat template once;
    complete() continues any text exactly, so a capped prefix plus the forced suffix is a valid input."""

    def __init__(self, tokenizer=None):
        from openai import OpenAI
        from transformers import AutoTokenizer
        self.client = OpenAI(base_url=f"http://127.0.0.1:{config.SERVE['guard']['port']}/v1", api_key="local")
        self.tok = tokenizer or AutoTokenizer.from_pretrained(config.GUARD_MODEL)

    def prompt_text(self, guard_input: str) -> str:
        return self.tok.apply_chat_template([{"role": "user", "content": guard_input}], tokenize=False,
                                            add_generation_prompt=True)

    def n_tokens(self, text: str) -> int:
        return len(self.tok.encode(text, add_special_tokens=False))

    def complete(self, text: str, max_tokens: int) -> dict:
        r = self.client.completions.create(model="guard", prompt=text, max_tokens=max_tokens, temperature=0.0,
                                           seed=0)
        ch = r.choices[0]
        return {"text": ch.text, "finish": ch.finish_reason, "completion_tokens": r.usage.completion_tokens,
                "prompt_tokens": r.usage.prompt_tokens}


class AgentClient:
    def __init__(self):
        from openai import OpenAI
        self.client = OpenAI(base_url=f"http://127.0.0.1:{config.SERVE['agent']['port']}/v1", api_key="local")

    def chat(self, messages: list[dict], max_tokens: int = 256) -> dict:
        r = self.client.chat.completions.create(model="agent", messages=messages, max_tokens=max_tokens,
                                                temperature=0.0, seed=0)
        return {"text": r.choices[0].message.content, "completion_tokens": r.usage.completion_tokens,
                "prompt_tokens": r.usage.prompt_tokens}

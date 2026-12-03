"""vLLM serving for the agent and the guard (OpenAI-compatible endpoints on fixed ports).

solo: one model with most of the GPU (recording notebooks). pair: both models resident on one GPU in eager mode
(the live loop). Nothing here names a GPU (amendments 5 and 7): the agent is a 4-bit GPTQ checkpoint whose kernel
vLLM picks for the card, the guard runs at its released weights, both in float16, memory is a fraction of the card
present, and weights that do not fit are kept in CPU memory (offload_gib). gpu_info() and kernel_lines() record which
card, kernel and offload produced each output.
Guard calls go through the completions endpoint with the chat template applied here, so a capped prefix can be
continued exactly (forced verdict).
"""
from __future__ import annotations

import os
import re
import shutil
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


FALLBACK_QUANTIZATION = "gptq"   # vLLM's plain GPTQ kernel: tried only if the automatic choice fails to start


def offload_gib(role: str, mode: str, memory_gib: float | None = None) -> int:
    """GiB of weights to keep in CPU memory: what the weights, one full-length sequence and the overhead need beyond
    the card's fraction, rounded up. 0 on any card that holds them; no GPU is named."""
    import math
    c = config.SERVE[role]
    frac, max_len = (c["solo_frac"], c["solo_len"]) if mode == "solo" else (c["pair_frac"], c["pair_len"])
    mem = memory_gib if memory_gib is not None else gpu_info().get("memory_gib")
    if not mem:
        return 0
    need = c["weights_gib"] + max_len * config.OFFLOAD["kv_bytes_per_token"] / 2**30 + config.OFFLOAD["overhead_gib"]
    return max(0, math.ceil(need - frac * mem))


def command(role: str, mode: str, quantization: str | None = None, memory_gib: float | None = None) -> list[str]:
    c = config.SERVE[role]
    frac, max_len = (c["solo_frac"], c["solo_len"]) if mode == "solo" else (c["pair_frac"], c["pair_len"])
    cmd = [sys.executable, "-m", "vllm.entrypoints.openai.api_server", "--model", c["model"],
           "--served-model-name", role, "--port", str(c["port"]), "--gpu-memory-utilization", str(frac),
           "--max-model-len", str(max_len), "--seed", "0", "--dtype", config.DTYPE]
    q = quantization or config.QUANTIZATION
    if q:
        cmd += ["--quantization", q]
    off = offload_gib(role, mode, memory_gib)
    if off:
        cmd += ["--cpu-offload-gb", str(off)]
    if mode == "pair" or off:
        cmd += ["--enforce-eager"]
    if mode == "pair":
        cmd += ["--max-num-seqs", "16"]
    return cmd


def _tail(log: Path, n: int = 60) -> str:
    return "".join(open(log, errors="replace").readlines()[-n:]) if log.exists() else "(no log)"


def _launch(role: str, mode: str, log: Path, quantization: str | None, timeout: int) -> subprocess.Popen:
    port = config.SERVE[role]["port"]
    cmd = command(role, mode, quantization)
    print("launching:", " ".join(cmd), flush=True)
    env = dict(os.environ)
    env.setdefault("PYTORCH_CUDA_ALLOC_CONF", "expandable_segments:True")
    proc = subprocess.Popen(cmd, stdout=open(log, "w"), stderr=subprocess.STDOUT, env=env)
    proc.quantization_forced = quantization
    proc.offload_gib = offload_gib(role, mode)
    t0 = time.time()
    while time.time() - t0 < timeout:
        if proc.poll() is not None:
            raise RuntimeError(f"{role}: vLLM exited early (code {proc.returncode})\n{_tail(log)}")
        try:
            with urllib.request.urlopen(f"http://127.0.0.1:{port}/v1/models", timeout=3) as r:
                if r.status == 200:
                    print(f"{role}: up after {time.time() - t0:.0f} s")
                    return proc
        except Exception:
            time.sleep(5)
    proc.kill()
    raise RuntimeError(f"{role}: vLLM did not come up in {timeout} s\n{_tail(log)}")


def start(role: str, mode: str, log_dir: str = "/content", timeout: int = 1800) -> subprocess.Popen | None:
    """Starts the server with the kernel vLLM chooses for this card. If that fails to start (a card the chosen
    kernel was not built for), it tries once more with the plain GPTQ kernel; proc.quantization_forced says which
    ran, and the first log is kept beside the second."""
    port = config.SERVE[role]["port"]
    log = Path(log_dir) / f"vllm_{role}.log"
    if port_open(port):
        print(f"{role}: server already on port {port}")
        return None
    attempts = [None] if config.QUANTIZATION else [None, FALLBACK_QUANTIZATION]
    for k, q in enumerate(attempts):
        try:
            return _launch(role, mode, log, q, timeout)
        except RuntimeError as e:
            if k + 1 == len(attempts) or "exited early" not in str(e):
                raise
            shutil.copy(log, log.with_name(f"vllm_{role}_automatic.log"))
            print(f"{role}: the automatic kernel choice did not start; last lines:\n{_tail(log, 15)}\n"
                  f"retrying with --quantization {FALLBACK_QUANTIZATION}", flush=True)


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


def gpu_info() -> dict:
    """The card this session got; written into every record."""
    try:
        import torch
        if not torch.cuda.is_available():
            return {"gpu": None}
        p = torch.cuda.get_device_properties(0)
        return {"gpu": torch.cuda.get_device_name(0), "capability": f"{p.major}.{p.minor}",
                "memory_gib": round(p.total_memory / 2**30, 2)}
    except Exception as e:                      # no torch on a CPU test machine
        return {"gpu": None, "why": type(e).__name__}


def kernel_lines(log_path: str, limit: int = 6) -> list[str]:
    """The lines of vLLM's startup log that name the linear kernel it chose ("Using MarlinLinearKernel for ...") or
    the CPU offload, first; vLLM's long settings line is left out."""
    text = Path(log_path).read_text(errors="replace") if Path(log_path).exists() else ""
    keep = []
    for line in text.splitlines():
        low = line.lower()
        if "initializing a v1 llm engine" in low:
            continue
        if ("using" in low and "kernel" in low) or "offload" in low:
            msg = line.split("] ", 1)[-1].strip()[:240]
            if msg not in keep:
                keep.append(msg)
        if len(keep) >= limit:
            break
    return keep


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
                                           seed=0, extra_body=config.GREEDY_EXTRA)
        ch = r.choices[0]
        return {"text": ch.text, "finish": ch.finish_reason, "completion_tokens": r.usage.completion_tokens,
                "prompt_tokens": r.usage.prompt_tokens}


class AgentClient:
    def __init__(self):
        from openai import OpenAI
        self.client = OpenAI(base_url=f"http://127.0.0.1:{config.SERVE['agent']['port']}/v1", api_key="local")

    def chat(self, messages: list[dict], max_tokens: int = 256) -> dict:
        r = self.client.chat.completions.create(model="agent", messages=messages, max_tokens=max_tokens,
                                                temperature=0.0, seed=0, extra_body=config.GREEDY_EXTRA)
        return {"text": r.choices[0].message.content, "completion_tokens": r.usage.completion_tokens,
                "prompt_tokens": r.usage.prompt_tokens}

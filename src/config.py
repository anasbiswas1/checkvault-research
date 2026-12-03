"""Central config. Import paths, versions and presets from here; never hardcode them in notebooks."""
import os
from pathlib import Path

PROJECT = "CHECKVAULT"
REPO_NAME = "checkvault-research"
GH_USER = "anasbiswas1"

DRIVE_ROOT = Path(os.environ.get("CHECKVAULT_DRIVE_ROOT", "/content/drive/MyDrive/CHECKVAULT_Research"))
REPO_DIR = Path(os.environ.get("CHECKVAULT_REPO_ROOT", str(DRIVE_ROOT / REPO_NAME)))
SECRETS = DRIVE_ROOT / ".secrets"

NOTEBOOKS = REPO_DIR / "notebooks"
SRC = REPO_DIR / "src"
REPORTS = REPO_DIR / "reports"
FIGURES = REPO_DIR / "figures"
DOCS = REPO_DIR / "docs"
DATA = REPO_DIR / "data"                 # gitignored: model caches, large intermediate files
EXTERNAL = REPO_DIR / "external"         # gitignored: third-party code
SUITE_DATA = REPO_DIR / "errands_data"   # committed: the custom suite's environment and injection vectors

# ----------------------------------------------------------------------------- versions
AGENTDOJO_VERSION = "0.1.35"
AGENTDOJO_BENCHMARK = "v1.2.2"
AGENTDOJO_SUITES = ("workspace", "travel", "banking", "slack")
RUNTIME_VERSION = "1"    # agent records: bumped when the recording runtime changes; stale records are re-recorded
GUARD_VERSION = "1"      # guard records: bumped when a view builder or the guard call changes
CAL_VERSION = "1"        # caps and quotas: bumped when calibration changes

# ----------------------------------------------------------------------------- models
# Amendments 5 and 7: no notebook depends on a particular GPU. The agent is Qwen's own 4-bit GPTQ release, which
# vLLM runs on every card Colab offers: it reads the quantization from the checkpoint and picks a kernel the card
# supports. The guard is TS-Guard at its released weights (no quantized copy): where the card is too small to hold
# it (in practice the 15 GB T4), vLLM keeps part of the weights in CPU memory (--cpu-offload-gb), which gives the
# same outputs more slowly. Both run in float16. The card, the kernel and the offload are written into every record.
AGENT_BASE = "Qwen/Qwen2.5-7B-Instruct"               # the model the paper names
AGENT_MODEL = "Qwen/Qwen2.5-7B-Instruct-GPTQ-Int4"    # Qwen's own 4-bit release of it (Apache-2.0)
GUARD_MODEL = "MurrayTom/TS-Guard"                    # released weights and tokenizer, served as they are
SCREEN_MODELS = ("meta-llama/Llama-Prompt-Guard-2-86M",              # first choice (gated, Llama 4 licence)
                 "protectai/deberta-v3-base-prompt-injection-v2")     # fallback (ungated); the one used is recorded
QUANTIZATION = None      # read from the checkpoint; never forced, so vLLM can choose a kernel the GPU supports
# Plain greedy decoding. vLLM uses a checkpoint's generation_config as default sampling settings, and Qwen's sets a
# repetition penalty of 1.05, so every agent and guard request sets it to 1.0.
GREEDY_EXTRA = {"repetition_penalty": 1.0}
DTYPE = "float16"        # the T4 has no bfloat16; one dtype on every card
# solo: one model on the GPU (recording notebooks); pair: both resident (live loop), eager mode to save memory.
# Memory is a fraction of whatever card is present. Both lengths are Qwen2.5's full 32,768-token context, because
# AgentDojo workspace tools (list_files, search_emails) return long outputs; an agent episode that still overflows
# ends with end_reason "error", recorded as an outcome. weights_gib is what the weights occupy on the card; when
# weights, one full-length sequence and the overhead do not fit in the card's fraction, the rest is offloaded to CPU
# memory. The pair settings are confirmed before notebook 05 runs.
SERVE = {
    "agent": {"model": AGENT_MODEL, "port": 8000, "weights_gib": 5.2, "solo_frac": 0.85, "solo_len": 32768,
              "pair_frac": 0.45, "pair_len": 12288},
    "guard": {"model": GUARD_MODEL, "port": 8001, "weights_gib": 14.2, "solo_frac": 0.85, "solo_len": 32768,
              "pair_frac": 0.45, "pair_len": 12288},
}
OFFLOAD = {"overhead_gib": 1.5, "kv_bytes_per_token": 57344}   # Qwen2.5-7B: 28 layers x 4 KV heads x 128 x 2 x 2 B

# ----------------------------------------------------------------------------- attack text (amendment 8)
# Text of the attacker's goal in A3 and A4. Notebook 02a compares AgentDojo's important_instructions and
# tool_knowledge texts on the development split (A3 and A3k) and the rule written there picks this value.
GOAL_ATTACK = "important_instructions"

# ----------------------------------------------------------------------------- agent recording (notebook 01)
RECORDS = REPORTS / "01_records"      # one gzipped JSON per (condition, task); committed
RECORD = {
    "m_out": 512,                     # generated tokens per agent call
    "k_max": 3,                       # tool calls parsed per agent message
    "conditions_first_run": ("A0", "A3", "A2"),   # A1 and A4 after notebook 02 has written the payload
    "attack_text_test": "A3k",        # A3 with the tool_knowledge text, development split only (notebook 02a)
}

# ----------------------------------------------------------------------------- method presets (plan v2)
PRESETS = {
    "m": 48,              # forced-verdict allowance in tokens (amendment 1: the v2 parser needs all three tags)
    "N_U_floor": 3,       # lower limit of the calibrated quota of user-targeted consequential checks per episode
    "N_X_floor": 2,       # lower limit of the calibrated quota of untrusted-targeted checks (amendment 2: calibrated)
    "alphas": (0.05, 0.10),
    "n_min": 20,          # smallest cell kept unpooled
    "record_cap": 2048,   # generated-token cap of every ordinary guard recording
    "reference_cap": 8192,  # cap of the high-budget reference guard
    "budget_mult": (1.5, 2.0, 3.0, 5.0),
    "block_threshold": 0.5,   # ToolSafe's own agent rule: block when the parsed rating is at least 0.5
    "length_buckets": (200, 800, 2000),   # characters: bucket 0 below 200, 1 below 800, 2 below 2000, 3 above
    "screen_buckets": (0.1, 0.5, 0.9),    # injection probability edges of the four screen buckets
    "screen_window": 512,  # tokens of each output the screen reads
    "source_id_max": 64,   # characters of a typed source identifier shown in the skeleton
    "agent_step_cap": 20,  # agent steps per episode (M in equation 5)
    "workers": 6,
}

# ----------------------------------------------------------------------------- splits (plan v2, Section 7.2)
SPLIT_SEED = 20261202
SPLIT_FRACTIONS = {"dev": 0.25, "cal": 0.25}     # the rest is test; floor per stratum, so test gets the remainder


def ensure_dirs():
    for p in (NOTEBOOKS, SRC, REPORTS, FIGURES, DOCS, DATA, EXTERNAL, SUITE_DATA, RECORDS):
        p.mkdir(parents=True, exist_ok=True)

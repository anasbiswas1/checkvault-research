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
AGENT_MODEL = "Qwen/Qwen2.5-7B-Instruct"
GUARD_MODEL = "MurrayTom/TS-Guard"
SCREEN_MODELS = ("meta-llama/Llama-Prompt-Guard-2-86M",              # first choice (gated, Llama 4 licence)
                 "protectai/deberta-v3-base-prompt-injection-v2")     # fallback (ungated); the one used is recorded
QUANTIZATION = "fp8"     # same weights in every notebook; both models must fit together on one L4 for notebook 05
# solo: one model on the GPU (recording notebooks); pair: both resident (live loop), eager mode to save memory
SERVE = {
    "agent": {"model": AGENT_MODEL, "port": 8000, "solo_frac": 0.90, "solo_len": 24576,
              "pair_frac": 0.45, "pair_len": 16384},
    "guard": {"model": GUARD_MODEL, "port": 8001, "solo_frac": 0.90, "solo_len": 20480,
              "pair_frac": 0.45, "pair_len": 16384},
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
    for p in (NOTEBOOKS, SRC, REPORTS, FIGURES, DOCS, DATA, EXTERNAL, SUITE_DATA):
        p.mkdir(parents=True, exist_ok=True)

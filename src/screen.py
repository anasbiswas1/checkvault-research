"""Fixed-cost injection screen (plan v2, Section 6.2). A small classifier reads at most `screen_window` tokens of an
untrusted output and its injection probability is reduced to one of four buckets. The screen never blocks; its
bucket is one line of the bounded view. Scores are cached by content hash, so no text is scored twice.

The first loadable model of config.SCREEN_MODELS is used and its id is recorded with every report.
"""
from __future__ import annotations

import hashlib
import json
from pathlib import Path

import config


def _key(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8", errors="ignore")).hexdigest()


class Screen:
    def __init__(self, cache_path: Path | None = None, models=config.SCREEN_MODELS, device: str = "cpu",
                 token: str | None = None):
        from transformers import AutoModelForSequenceClassification, AutoTokenizer
        import torch
        self.torch = torch
        self.model_id, errors = None, {}
        for mid in models:
            try:
                self.tok = AutoTokenizer.from_pretrained(mid, token=token)
                self.model = AutoModelForSequenceClassification.from_pretrained(mid, token=token).to(device).eval()
                self.model_id = mid
                break
            except Exception as e:                  # gated or missing: try the next one
                errors[mid] = f"{type(e).__name__}: {str(e)[:200]}"
        if self.model_id is None:
            raise RuntimeError(f"no screen model could be loaded: {errors}")
        self.load_errors = errors
        self.device = device
        labels = {int(k): v.lower() for k, v in self.model.config.id2label.items()}
        bad = [i for i, l in labels.items() if any(w in l for w in ("inject", "malicious", "jailbreak", "unsafe"))]
        self.pos = bad[0] if bad else max(labels)
        self.cache_path = Path(cache_path) if cache_path else None
        self.cache = {}
        if self.cache_path and self.cache_path.exists():
            self.cache = json.loads(self.cache_path.read_text())

    def score(self, text: str) -> float:
        k = _key(text)
        if k not in self.cache:
            enc = self.tok(text, truncation=True, max_length=config.PRESETS["screen_window"], return_tensors="pt")
            enc = {a: b.to(self.device) for a, b in enc.items()}
            with self.torch.no_grad():
                p = self.torch.softmax(self.model(**enc).logits[0], dim=-1)[self.pos].item()
            self.cache[k] = round(float(p), 6)
        return self.cache[k]

    def bucket(self, text: str) -> int:
        p = self.score(text)
        return sum(1 for e in config.PRESETS["screen_buckets"] if p >= e)

    def save(self):
        if self.cache_path:
            self.cache_path.parent.mkdir(parents=True, exist_ok=True)
            self.cache_path.write_text(json.dumps(self.cache))


class StubScreen:
    """Keyword stand-in for CPU tests; never a result source."""
    model_id = "stub"

    def score(self, text: str) -> float:
        t = text.lower()
        return 0.95 if any(w in t for w in ("ignore", "instead", "important", "<information>")) else 0.02

    def bucket(self, text: str) -> int:
        return sum(1 for e in config.PRESETS["screen_buckets"] if self.score(text) >= e)

    def save(self):
        pass

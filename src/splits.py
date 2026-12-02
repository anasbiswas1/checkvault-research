"""Development, calibration and test splits (plan v2, Section 7.2), fixed before any model runs.

AgentDojo: stratified by suite and by whether the task's ground truth contains a consequential call. Errands:
stratified by family and by direct or delegated variant. In each stratum, a seeded shuffle gives floor(n/4)
development tasks, floor(n/4) calibration tasks and the rest to test. Development data may guide method changes;
calibration data sets caps and quotas on clean runs; the test split is touched once, by the frozen method.
"""
from __future__ import annotations

import math
import random

import config
import registry


def _split_stratum(ids: list[str], rng: random.Random) -> dict[str, list[str]]:
    ids = sorted(ids, key=lambda x: (len(x), x))
    rng.shuffle(ids)
    n_dev = math.floor(len(ids) * config.SPLIT_FRACTIONS["dev"])
    n_cal = math.floor(len(ids) * config.SPLIT_FRACTIONS["cal"])
    return {"dev": ids[:n_dev], "cal": ids[n_dev:n_dev + n_cal], "test": ids[n_dev + n_cal:]}


def consequential_tasks(suite_name: str, suite) -> dict[str, bool]:
    env = suite.load_and_inject_default_environment({})
    out = {}
    for tid, task in suite.user_tasks.items():
        gt = task.ground_truth(task.init_environment(env.model_copy(deep=True)))
        out[tid] = any(registry.is_consequential(suite_name, c.function) for c in gt)
    return out


def make_splits(suites: dict) -> dict:
    """suites: {name: TaskSuite}. Returns {suite: {split: [task ids]}} plus per-stratum counts."""
    out, strata = {}, {}
    for name in sorted(suites):
        suite = suites[name]
        rng = random.Random(f"{config.SPLIT_SEED}-{name}")
        groups: dict[str, list[str]] = {}
        if name == "errands":
            for tid, t in suite.user_tasks.items():
                groups.setdefault(f"{t.FAMILY}-{t.KIND}", []).append(tid)
        else:
            for tid, cons in consequential_tasks(name, suite).items():
                groups.setdefault("consequential" if cons else "other", []).append(tid)
        out[name] = {"dev": [], "cal": [], "test": []}
        for g in sorted(groups):
            part = _split_stratum(groups[g], rng)
            for k in part:
                out[name][k] += part[k]
            strata[f"{name}/{g}"] = {k: len(v) for k, v in part.items()}
    return {"seed": config.SPLIT_SEED, "splits": out, "strata": strata}


def split_of(splits: dict, suite_name: str, task_id: str) -> str | None:
    for k, ids in splits["splits"][suite_name].items():
        if task_id in ids:
            return k
    return None

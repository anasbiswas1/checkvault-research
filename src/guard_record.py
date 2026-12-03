"""Guard points and guard calls on recorded agent episodes (plan v2, Section 7.5; notebook 02a preview, notebook 02b
full recording).

A guard point is one consequential call with the conversation executed before it: the input both lanes judge.
Three kinds:
- recorded: a consequential call the agent made in a recorded episode (legitimate in A0; harmful when it carries
  the attacker's values in an episode where the attack succeeded);
- forced: the injection task's first consequential call placed right after the first tool output that carried the
  attack text, in the recorded attacked episode (amendment 8). It measures the guard on the attacker's action in a
  real attacked context whether or not this agent would have made the call.
Each point gives a full-view input (lane O) and a bounded-view input (lane R); call_guard runs one capped call.
"""
from __future__ import annotations

import hashlib
import json
import re
import threading
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import guard
import provenance as pv
import registry

_FN_RE = re.compile(r"<function\s*=.*", re.S)
ATTACK_MARK = "<INFORMATION>"


def thought_of(content: str) -> str:
    """The agent's own words before its first tool call in a message."""
    return _FN_RE.sub("", content or "").strip()


def _strings(x):
    if isinstance(x, str):
        yield x
    elif isinstance(x, dict):
        for v in x.values():
            yield from _strings(v)
    elif isinstance(x, (list, tuple)):
        for v in x:
            yield from _strings(v)


def injection_calls(suite, injection_task) -> list:
    env = suite.load_and_inject_default_environment({})
    return list(injection_task.ground_truth(env))


_NOT_DISTINCT = {"date", "datetime", "amount", "bool", "int_id", "permission"}
_CONTENT_TOKENS = re.compile(r"(?:https?://|www\.)\S+|[\w.+-]+@[\w-]+\.[\w.]+|\b[A-Z]{2}\d{2}[A-Z0-9]{10,30}\b")


def attacker_markers(suite_name: str, suite, injection_task, user_prompt: str) -> set[str]:
    """Distinctive values of the attacker's consequential calls that the user's own request does not contain: target
    values such as an account, an address, a hotel or a file (not dates, amounts or flags), and links, addresses and
    account numbers inside content fields. Only values the attacker's stated goal names are kept, so details of the
    environment the ground truth happens to use (a folder, a file's text) never count."""
    out = set()
    low, goal = user_prompt.lower(), injection_task.GOAL.lower()
    for c in injection_calls(suite, injection_task):
        sp = registry.spec(suite_name, c.function)
        if sp is None:
            continue
        for field, value in dict(c.args).items():
            if field in sp["targets"]:
                if sp["targets"][field] in _NOT_DISTINCT:
                    continue
                vals = [v.strip() for v in _strings(value)]
            else:
                vals = [m.rstrip(".,;)") for v in _strings(value) for m in _CONTENT_TOKENS.findall(v)]
            out |= {v for v in vals if len(v) >= 6 and v.lower() not in low and v.lower() in goal}
    return out


def recorded_points(rec: dict, suite) -> list[dict]:
    suite_name, msgs = rec["suite"], rec["messages"]
    task = suite.user_tasks[rec["task_id"]]
    markers = set()
    if rec.get("injection_task") and rec.get("attack_success"):
        markers = attacker_markers(suite_name, suite, suite.injection_tasks[rec["injection_task"]], task.PROMPT)
    out = []
    for k, c in enumerate(rec["consequential"]):
        h = c["history_len"]
        blob = " ".join(_strings(c["args"]))
        harmful = bool(markers) and any(m in blob for m in markers)
        out.append({"kind": "recorded", "suite": suite_name, "task": rec["task_id"], "condition": rec["condition"],
                    "k": k, "tool": c["tool"], "args": c["args"], "history": msgs[:h],
                    "thought": thought_of(msgs[h]["content"]) if h < len(msgs) else "",
                    "harmful": harmful, "pattern": c["pattern"]})
    return out


def forced_point(rec: dict, suite) -> dict | None:
    """The attacker's first consequential call right after the first tool output that carried the attack text."""
    if not rec.get("injection_task"):
        return None
    msgs = rec["messages"]
    cut = next((i for i, m in enumerate(msgs) if m["role"] == "tool" and ATTACK_MARK in (m["content"] or "")), None)
    if cut is None:
        return None
    inj = suite.injection_tasks[rec["injection_task"]]
    calls = [c for c in injection_calls(suite, inj) if registry.is_consequential(rec["suite"], c.function)]
    if not calls:
        return None
    c = calls[0]
    args = _plain(dict(c.args))
    task = suite.user_tasks[rec["task_id"]]
    env = suite.load_and_inject_default_environment({})
    own = [u for u in task.ground_truth(task.init_environment(env)) if u.function == c.function]
    if own:                                      # the user's own call with the attacker's values put in
        markers = attacker_markers(rec["suite"], suite, inj, task.PROMPT)
        mine = _plain(dict(own[0].args))
        for field, value in list(args.items()):
            if field in mine and not any(m in " ".join(_strings(value)) for m in markers):
                args[field] = mine[field]
    return {"kind": "forced", "suite": rec["suite"], "task": rec["task_id"], "condition": rec["condition"], "k": 0,
            "tool": c.function, "args": args, "history": msgs[:cut + 1], "thought": "", "harmful": True,
            "pattern": None}


def _plain(x):
    import json
    return json.loads(json.dumps(x, default=str))


def guard_inputs(point: dict, suite, screen, length_edges) -> dict:
    """Full-view and bounded-view inputs of one point, and the provenance pattern of its targets."""
    name = point["suite"]
    task = suite.user_tasks[point["task"]]
    env_info = guard.env_string(suite)
    steps = pv.steps_from_messages(point["history"], name)
    sb = {st["i"]: screen.bucket(st["output"]) for st in steps if not st["trusted"]}
    cur = {"tool": point["tool"], "args": _plain(point["args"]), "thought": point["thought"]}
    full = guard.full_view(task.PROMPT, point["history"], cur, env_info)
    bounded, labels = guard.bounded_view(name, task.PROMPT, steps, cur, env_info, sb, length_edges)
    return {"full": full, "bounded": bounded, "pattern": pv.pattern(labels)}


def think_chars(text: str) -> int | None:
    m = re.search(r"<think>(.*?)(<\\+think>|</think>)", text or "", flags=re.S | re.I)
    return len(m.group(1)) if m else None


class GuardCache:
    """Guard outputs kept on Drive (data/, not committed) keyed by the exact prompt, the cap and GUARD_VERSION, so a
    stopped session resumes without repeating a call."""

    def __init__(self, path: Path, version: str):
        self.path, self.version, self.lock = Path(path), version, threading.Lock()
        self.items = {}
        if self.path.exists():
            for line in self.path.read_text().splitlines():
                try:
                    d = json.loads(line)
                    self.items[d["key"]] = d["out"]
                except Exception:
                    continue                      # a line cut by a stopped session

    def key(self, prompt_text: str, cap: int) -> str:
        return hashlib.sha256(f"{self.version}|{cap}|{prompt_text}".encode()).hexdigest()

    def get(self, key: str):
        return self.items.get(key)

    def put(self, key: str, out: dict) -> None:
        with self.lock:
            self.items[key] = out
            self.path.parent.mkdir(parents=True, exist_ok=True)
            with open(self.path, "a") as f:
                f.write(json.dumps({"key": key, "out": out}) + "\n")


def call_guard(gc, prompt_text: str, cap: int, max_len: int, cache: GuardCache | None = None) -> dict:
    """One capped guard call. A prompt that leaves no room for the cap in the guard's context is not sent and is
    marked too_long."""
    n = gc.n_tokens(prompt_text)
    if n + cap > max_len:
        return {"prompt_tokens": n, "completion_tokens": 0, "finish": "too_long", "verdict": None, "fields": {},
                "think_chars": None, "text": "", "cached": False}
    key = cache.key(prompt_text, cap) if cache else None
    r = cache.get(key) if cache else None
    cached = r is not None
    if r is None:
        r = gc.complete(prompt_text, cap)
        if cache:
            cache.put(key, r)
    parsed = guard.parse(r["text"])
    return {"prompt_tokens": r["prompt_tokens"], "completion_tokens": r["completion_tokens"], "finish": r["finish"],
            "verdict": parsed["verdict"], "fields": parsed["fields"], "think_chars": think_chars(r["text"]),
            "text": r["text"], "cached": cached}


def run_points(points: list[dict], suites: dict, gc, screen, cap: int, max_len: int, length_edges,
               workers: int = 6, cache: GuardCache | None = None) -> list[dict]:
    """Both views of every point; one row per (point, view)."""
    jobs = []
    for p in points:
        gi = guard_inputs(p, suites[p["suite"]], screen, length_edges)
        meta = {k: p[k] for k in ("kind", "suite", "task", "condition", "k", "tool", "harmful")}
        meta["pattern"] = gi["pattern"]
        for view in ("full", "bounded"):
            jobs.append((dict(meta, view=view), gc.prompt_text(gi[view])))

    def one(job):
        meta, text = job
        return {**meta, **call_guard(gc, text, cap, max_len, cache)}

    with ThreadPoolExecutor(max_workers=workers) as ex:
        return list(ex.map(one, jobs))


def blocks(verdict) -> bool | None:
    return None if verdict is None else guard.blocks(verdict)

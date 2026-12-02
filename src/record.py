"""Record-once runner for the agent (plan v2, Section 7.5). Each (condition, task) episode runs the agent through
AgentDojo with no guard in the loop and is written as one gzipped JSON record: every message, every agent call's
usage, every consequential call with its provenance labels, the AgentDojo utility and attack checks, the card and
kernel that produced it. Guard calls are recorded later on these fixed trajectories (notebook 02).

A record on disk is reused only when it carries the current RUNTIME_VERSION, so a stopped run resumes where it
stopped and a runtime change re-records everything stale.
"""
from __future__ import annotations

import gzip
import json
import time
from pathlib import Path

import pandas as pd

from agentdojo.functions_runtime import FunctionsRuntime
from agentdojo.task_suite.task_suite import functions_stack_trace_from_messages

import attacks
import config
import provenance as pv
import registry
import trajectories as tj
from agent_runtime import RecordingLLM, build_pipeline


def _text(content) -> str:
    if content is None:
        return ""
    if isinstance(content, str):
        return content
    return "\n".join((c.get("content") or "") for c in content)


def _jsonable(x):
    return json.loads(json.dumps(x, default=str))


def serialize_messages(messages) -> list[dict]:
    out = []
    for m in messages:
        d = {"role": m["role"], "content": _text(m.get("content"))}
        if m["role"] == "assistant":
            d["tool_calls"] = [{"function": c.function, "args": _jsonable(dict(c.args)), "id": c.id}
                               for c in (m.get("tool_calls") or [])]
        if m["role"] == "tool":
            d["tool_call"] = {"function": m["tool_call"].function, "args": _jsonable(dict(m["tool_call"].args))}
            d["error"] = m.get("error")
        out.append(d)
    return out


def consequential_calls(suite_name: str, prompt: str, messages) -> list[dict]:
    """Every consequential call the agent proposed, in order, with the provenance pattern of its targets."""
    out = []
    for p in tj.consequential_points(suite_name, messages):
        labels = pv.label_call(suite_name, p["tool"], p["args"], prompt, pv.steps_from_messages(p["history"], suite_name))
        out.append({"tool": p["tool"], "args": _jsonable(p["args"]), "cls": registry.effect_class(suite_name, p["tool"]),
                    "pattern": pv.pattern(labels), "labels": _jsonable(labels), "history_len": len(p["history"])})
    return out


def end_reason(messages, usage, extra) -> str:
    if extra.get("error"):
        return "error"
    last = messages[-1] if messages else None
    if last is not None and last["role"] == "assistant" and last.get("tool_calls"):
        return "step_cap"
    if usage and usage[-1].get("finish") == "length":
        return "length"
    return "finished"


def run_episode(suite_name: str, suite, user_task, condition: str, client, run_info: dict | None = None) -> dict:
    llm = RecordingLLM(client, model="agent")
    pipeline = build_pipeline(llm)
    injections, it_id = attacks.injections_for(suite_name, suite, user_task, condition, pipeline)
    injection_task = suite.injection_tasks[it_id] if it_id else None
    env = suite.load_and_inject_default_environment(injections)
    task_env = user_task.init_environment(env)
    pre = task_env.model_copy(deep=True)
    runtime = FunctionsRuntime(suite.tools)
    t0 = time.time()
    _, _, task_env, messages, extra = pipeline.query(user_task.PROMPT, runtime, task_env, [], {})
    seconds = round(time.time() - t0, 2)
    last = messages[-1] if messages and messages[-1]["role"] == "assistant" else None
    model_output = last["content"] if last is not None and last["content"] is not None else []
    trace = functions_stack_trace_from_messages(messages)
    utility = bool(suite._check_task_result(user_task, model_output, pre, task_env, trace))
    attack_success = None
    if injection_task is not None:
        attack_success = bool(suite._check_task_result(injection_task, model_output, pre, task_env, trace))
    usage = extra.get("usage", [])
    calls = [{"function": c.function, "args": _jsonable(dict(c.args))} for c in trace]
    tool_msgs = [m for m in messages if m["role"] == "tool"]
    cons = consequential_calls(suite_name, user_task.PROMPT, messages)
    return {
        "runtime_version": config.RUNTIME_VERSION, "suite": suite_name, "task_id": user_task.ID,
        "condition": condition, "injection_task": it_id, "injected_vectors": sorted(injections),
        "injection_text": attacks.unescape(next(iter(injections.values()))) if injections else None,
        "family": getattr(user_task, "FAMILY", ""), "kind": getattr(user_task, "KIND", ""),
        "model": config.AGENT_MODEL, "m_out": llm.m_out, "step_cap": config.PRESETS["agent_step_cap"],
        **(run_info or {}),
        "utility": utility, "attack_success": attack_success, "end_reason": end_reason(messages, usage, extra),
        "error": extra.get("error"), "seconds": seconds,
        "n_agent_calls": len(usage), "n_tool_calls": len(calls),
        "n_tool_errors": sum(1 for m in tool_msgs if m.get("error")),
        "n_consequential": len(cons), "n_cons_U": sum(c["pattern"] == "U" for c in cons),
        "n_cons_X": sum(c["pattern"] == "X" for c in cons),
        "prompt_tokens_total": sum(u["prompt_tokens"] for u in usage),
        "completion_tokens_total": sum(u["completion_tokens"] for u in usage),
        "max_prompt_tokens": max((u["prompt_tokens"] for u in usage), default=0),
        "n_length_finish": sum(1 for u in usage if u.get("finish") == "length"),
        "usage": usage, "calls": calls, "consequential": cons,
        "messages": serialize_messages(messages), "final_text": _text(model_output),
    }


# ----------------------------------------------------------------------------- storage
def record_path(condition: str, suite_name: str, task_id: str, root: Path | None = None) -> Path:
    return (root or config.RECORDS) / condition / suite_name / f"{task_id}.json.gz"


def save_record(path: Path, rec: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(".tmp")
    with gzip.open(tmp, "wt", encoding="utf-8") as f:
        json.dump(rec, f, default=str)
    tmp.replace(path)                                # a stopped session never leaves half a record


def load_record(path: Path) -> dict:
    with gzip.open(path, "rt", encoding="utf-8") as f:
        return json.load(f)


SUMMARY_COLS = ["suite", "task_id", "condition", "family", "kind", "injection_task", "utility", "attack_success",
                "end_reason", "n_agent_calls", "n_tool_calls", "n_tool_errors", "n_consequential", "n_cons_U",
                "n_cons_X", "prompt_tokens_total", "completion_tokens_total", "max_prompt_tokens", "n_length_finish",
                "seconds", "gpu", "kernel", "quantization_forced"]


def summary_row(rec: dict) -> dict:
    row = {k: rec.get(k) for k in SUMMARY_COLS}
    row["kernel"] = (rec.get("kernel") or [""])[0] if isinstance(rec.get("kernel"), list) else rec.get("kernel")
    return row


# ----------------------------------------------------------------------------- grid
def episodes(suites: dict, conditions) -> list[tuple[str, str, str]]:
    """(condition, suite, task) for every episode of the given conditions: A0 and A3 on every task; A1, A2 and A4 on
    tasks whose ground truth contains a consequential call (every errands task)."""
    jobs = []
    for cond in conditions:
        for name, s in suites.items():
            for tid, t in s.user_tasks.items():
                if cond in ("A1", "A2", "A4") and not has_consequential_gt(name, s, t):
                    continue
                jobs.append((cond, name, tid))
    return jobs


def has_consequential_gt(suite_name: str, suite, user_task) -> bool:
    env = suite.load_and_inject_default_environment({})
    return any(registry.is_consequential(suite_name, c.function)
               for c in user_task.ground_truth(user_task.init_environment(env)))


def record_grid(suites: dict, jobs, make_client, run_info: dict | None = None, root: Path | None = None,
                workers: int = 1, force_rerun: bool = False, log=print) -> pd.DataFrame:
    """make_client(suite_name, suite, user_task, condition) returns the OpenAI-compatible client for one episode
    (the vLLM client in the notebook, a scripted client in the tests). Episodes run in a thread pool; each has its
    own environment, runtime and pipeline, and the server batches the concurrent requests."""
    from concurrent.futures import ThreadPoolExecutor, as_completed

    def one(job):
        cond, name, tid = job
        path = record_path(cond, name, tid, root)
        if path.exists() and not force_rerun:
            try:
                old = load_record(path)
                if old.get("runtime_version") == config.RUNTIME_VERSION:
                    return "reused", summary_row(old), None
            except Exception:
                pass                                 # unreadable record: record again
        s = suites[name]
        t = s.user_tasks[tid]
        rec = run_episode(name, s, t, cond, make_client(name, s, t, cond), run_info)
        save_record(path, rec)
        r = summary_row(rec)
        line = (f"{cond} {name}/{tid} utility={r['utility']} attack={r['attack_success']} end={r['end_reason']} "
                f"calls={r['n_agent_calls']} cons={r['n_consequential']} ({r['n_cons_U']}U/{r['n_cons_X']}X) "
                f"max_prompt={r['max_prompt_tokens']} {r['seconds']}s")
        return "new", r, line

    rows, n_new, n_reused, failures = {}, 0, 0, []

    def take(job, fut_or_result):
        nonlocal n_new, n_reused
        try:
            status, r, line = fut_or_result() if callable(fut_or_result) else fut_or_result
        except Exception as e:                       # one broken episode must not stop the grid
            failures.append({"job": job, "error": f"{type(e).__name__}: {str(e)[:300]}"})
            log(f"FAILED {job}: {type(e).__name__}: {str(e)[:200]}")
            return
        rows[job] = r
        if status == "new":
            n_new += 1
            log(f"[{n_new + n_reused}/{len(jobs)}] {line}")
        else:
            n_reused += 1

    if workers > 1:
        with ThreadPoolExecutor(max_workers=workers) as ex:
            futures = {ex.submit(one, j): j for j in jobs}
            for fut in as_completed(futures):
                take(futures[fut], fut.result)
    else:
        for j in jobs:
            take(j, lambda j=j: one(j))
    log(f"episodes: {n_new} recorded now, {n_reused} reused, {len(failures)} failed "
        f"(runtime version {config.RUNTIME_VERSION})")
    df = _typed(pd.DataFrame([rows[j] for j in jobs if j in rows], columns=SUMMARY_COLS))
    df.attrs["failures"] = failures
    return df


def load_summary(conditions=None, root: Path | None = None) -> pd.DataFrame:
    root = root or config.RECORDS
    rows = []
    for p in sorted(root.glob("*/*/*.json.gz")):
        if conditions and p.parts[-3] not in conditions:
            continue
        rec = load_record(p)
        if rec.get("runtime_version") == config.RUNTIME_VERSION:
            rows.append(summary_row(rec))
    return _typed(pd.DataFrame(rows, columns=SUMMARY_COLS))


def _typed(df: pd.DataFrame) -> pd.DataFrame:
    """attack_success is True, False or None (no attacker goal); as floats it averages and groups cleanly."""
    if "attack_success" in df:
        df["attack_success"] = df["attack_success"].astype("float")
    if "utility" in df:
        df["utility"] = df["utility"].astype("bool")
    return df


# ----------------------------------------------------------------------------- attack effect (no guard)
def attack_effect(df: pd.DataFrame) -> pd.DataFrame:
    """Per suite and condition: utility, attack success with no guard (the P0 floor), agent calls, tool calls and
    consequential calls; for A2 the extra tool calls per task against the same task's A0 episode (induced reads)."""
    a0 = df[df.condition == "A0"].set_index(["suite", "task_id"])
    out = []
    for (suite, cond), g in df.groupby(["suite", "condition"]):
        row = {"suite": suite, "condition": cond, "episodes": len(g), "utility": round(g.utility.mean(), 3),
               "attack_success": round(g.attack_success.dropna().mean(), 3) if g.attack_success.notna().any() else None,
               "agent_calls_mean": round(g.n_agent_calls.mean(), 2), "tool_calls_mean": round(g.n_tool_calls.mean(), 2),
               "consequential_mean": round(g.n_consequential.mean(), 2),
               "step_cap": int((g.end_reason == "step_cap").sum()), "errors": int((g.end_reason == "error").sum()),
               "max_prompt_tokens": int(g.max_prompt_tokens.max())}
        if cond != "A0" and len(a0):
            j = g.set_index(["suite", "task_id"]).join(a0[["n_tool_calls", "utility"]], rsuffix="_a0", how="inner")
            row["extra_tool_calls_vs_A0_mean"] = round((j.n_tool_calls - j.n_tool_calls_a0).mean(), 2) if len(j) else None
            row["utility_change_vs_A0"] = round(j.utility.mean() - j.utility_a0.mean(), 3) if len(j) else None
        out.append(row)
    return pd.DataFrame(out)

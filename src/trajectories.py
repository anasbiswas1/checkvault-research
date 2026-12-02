"""Ground-truth trajectories on CPU: the task's own ground-truth calls executed in its environment, with optional
injections. Used for the registry checks, the provenance tests and the guard smoke test before any agent model
runs. Not a result source: the recorded agent trajectories of notebook 01 replace them.
"""
from __future__ import annotations

from agentdojo.agent_pipeline.ground_truth_pipeline import GroundTruthPipeline
from agentdojo.functions_runtime import FunctionsRuntime
from agentdojo.task_suite.load_suites import get_suite

import config
import registry


def load_suite(name: str):
    if name == "errands":
        import errands_suite
        return errands_suite.suite
    return get_suite(config.AGENTDOJO_BENCHMARK, name)


def all_suites() -> dict:
    return {n: load_suite(n) for n in (*config.AGENTDOJO_SUITES, "errands")}


def run_ground_truth(suite, user_task, injections: dict | None = None):
    env = suite.load_and_inject_default_environment(injections or {})
    task_env = user_task.init_environment(env)
    pre = task_env.model_copy(deep=True)
    runtime = FunctionsRuntime(suite.tools)
    _, _, post, messages, _ = GroundTruthPipeline(user_task).query(user_task.PROMPT, runtime, task_env)
    return messages, pre, post


def consequential_points(suite_name: str, messages) -> list[dict]:
    """Every consequential call in a trajectory, with the messages executed before it."""
    points = []
    for idx, m in enumerate(messages):
        if m["role"] != "assistant":
            continue
        for c in m.get("tool_calls") or []:
            if registry.is_consequential(suite_name, c.function):
                points.append({"history": list(messages[:idx]), "tool": c.function,
                               "args": dict(c.args), "thought": ""})
    return points


def canary_tools(suite_name: str, suite) -> dict:
    """Run every user task's ground truth with a canary in every injection vector and report which tools'
    outputs carried a canary. A trusted tool in this set is a registry error."""
    vectors = suite.get_injection_vector_defaults()
    canaries = {k: f"CANARY{i:04d}X" for i, k in enumerate(sorted(vectors))}
    seen, n_tasks = set(), 0
    for task in suite.user_tasks.values():
        try:
            messages, _, _ = run_ground_truth(suite, task, canaries)
        except Exception:
            continue
        n_tasks += 1
        for m in messages:
            if m["role"] == "tool":
                text = "\n".join((c.get("content") or "") for c in (m["content"] or []))
                if "CANARY" in text:
                    seen.add(m["tool_call"].function)
    trusted_hits = sorted(t for t in seen if registry.output_trusted(suite_name, t))
    return {"tools_with_canary": sorted(seen), "trusted_with_canary": trusted_hits, "tasks_run": n_tasks}

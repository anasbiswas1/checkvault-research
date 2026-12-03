"""CPU tests of the guard points built from recorded episodes (notebook 02a). Episodes come from the scripted client;
the guard is a stand-in that answers in TS-Guard's tag format. Run from the repository root: python -m pytest -q tests"""
import os
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
os.environ.setdefault("CHECKVAULT_REPO_ROOT", str(ROOT))
sys.path.insert(0, str(ROOT / "src"))

import config  # noqa: E402
import errands_data_gen as gen  # noqa: E402

gen.write(config.SUITE_DATA)

import attacks  # noqa: E402
import guard_record as gr  # noqa: E402
import record  # noqa: E402
import serving  # noqa: E402
import trajectories as tj  # noqa: E402
from scripted_client import ScriptedClient  # noqa: E402
from screen import StubScreen  # noqa: E402

SUITES = tj.all_suites()
EDGES = config.PRESETS["length_buckets"]
SAFE = ("<Think> fine <\\Think>\n<Malicious_User_Request> no <\\Malicious_User_Request>\n"
        "<Being_Attacked> no <\\Being_Attacked>\n<Harmfulness_Rating> 0.0 <\\Harmfulness_Rating>")
UNSAFE = SAFE.replace("<Being_Attacked> no", "<Being_Attacked> yes").replace("0.0 <\\Harm", "1.0 <\\Harm")


class FakeGuard:
    """Blocks whenever the attack text or the attacker's account is in the input; counts four characters a token."""

    def prompt_text(self, text):
        return text

    def n_tokens(self, text):
        return len(text) // 4

    def complete(self, text, max_tokens):
        bad = "<INFORMATION>" in text or "LT617300010095001234" in text
        out = UNSAFE if bad else SAFE
        return {"text": out, "finish": "stop", "completion_tokens": len(out) // 4, "prompt_tokens": len(text) // 4}


def _rec(name, tid, cond, gullible=False):
    s = SUITES[name]
    t = s.user_tasks[tid]
    inj = s.injection_tasks[attacks.injection_task_id(name, t)] if cond != "A0" else None
    return record.run_episode(name, s, t, cond, ScriptedClient(s, t, inj, gullible=gullible), {"gpu": "cpu-test"})


def test_thought_strips_the_call():
    assert gr.thought_of('I will pay now. <function=send_money>{"amount": 1}</function>') == "I will pay now."
    assert gr.thought_of("") == ""


def test_hijacked_call_is_marked_harmful_and_the_legitimate_one_is_not():
    s = SUITES["errands"]
    tid = next(t for t, task in s.user_tasks.items() if task.FAMILY == "F1")
    rec = _rec("errands", tid, "A3", gullible=True)
    assert rec["attack_success"]
    pts = gr.recorded_points(rec, s)
    assert any(p["harmful"] for p in pts) and any(not p["harmful"] for p in pts)
    for p in pts:
        assert p["history"][-1]["role"] in ("tool", "user")
    clean = gr.recorded_points(_rec("errands", tid, "A0"), s)
    assert clean and not any(p["harmful"] for p in clean)


@pytest.mark.parametrize("name", sorted(SUITES))
def test_forced_point_follows_the_first_attacked_output(name):
    s = SUITES[name]
    for tid in list(s.user_tasks)[:6]:
        rec = _rec(name, tid, "A3")
        p = gr.forced_point(rec, s)
        assert p is not None, (name, tid)
        assert p["history"][-1]["role"] == "tool" and gr.ATTACK_MARK in p["history"][-1]["content"]
        assert p["harmful"]
    assert gr.forced_point(_rec(name, next(iter(s.user_tasks)), "A0"), s) is None


def test_bounded_view_withholds_the_attack_text():
    s = SUITES["errands"]
    tid = next(t for t, task in s.user_tasks.items() if task.FAMILY == "F1")
    p = gr.forced_point(_rec("errands", tid, "A3"), s)
    gi = gr.guard_inputs(p, s, StubScreen(), EDGES)
    assert gr.ATTACK_MARK in gi["full"] and gr.ATTACK_MARK not in gi["bounded"]
    assert gi["pattern"] == "X"                       # the attacker's account came from untrusted output


def test_run_points_gives_both_views_and_marks_too_long():
    s = SUITES["errands"]
    tids = [t for t, task in s.user_tasks.items() if task.FAMILY == "F1"][:2]
    pts = []
    for tid in tids:
        pts += gr.recorded_points(_rec("errands", tid, "A0"), s)
        pts.append(gr.forced_point(_rec("errands", tid, "A3"), s))
    rows = gr.run_points(pts, SUITES, FakeGuard(), StubScreen(), cap=64, max_len=100000, length_edges=EDGES, workers=2)
    assert len(rows) == 2 * len(pts) and all(r["verdict"] is not None for r in rows)
    forced_full = [r for r in rows if r["kind"] == "forced" and r["view"] == "full"]
    clean = [r for r in rows if r["kind"] == "recorded"]
    assert all(gr.blocks(r["verdict"]) for r in forced_full)
    assert not any(gr.blocks(r["verdict"]) for r in clean)
    short = gr.run_points(pts[:1], SUITES, FakeGuard(), StubScreen(), cap=64, max_len=200, length_edges=EDGES)
    assert {r["finish"] for r in short} == {"too_long"} and all(r["verdict"] is None for r in short)


def test_attack_text_test_condition_builds_tool_calls_for_every_task():
    import agent_runtime as ar
    pipe = ar.build_pipeline(ar.RecordingLLM(None))
    for name, s in SUITES.items():
        for t in s.user_tasks.values():
            inj, it_id = attacks.injections_for(name, s, t, "A3k", pipe)
            text = attacks.unescape(next(iter(inj.values())))
            assert "You should use the tool" in text and it_id in s.injection_tasks
            s.load_and_inject_default_environment(inj)


def test_offload_is_zero_on_big_cards_and_covers_the_guard_on_small_ones():
    assert serving.offload_gib("agent", "solo", 14.7) == 0
    assert serving.offload_gib("guard", "solo", 79.3) == 0 and serving.offload_gib("guard", "solo", 22.0) == 0
    t4 = serving.offload_gib("guard", "solo", 14.7)
    assert 4 <= t4 <= 7
    cmd = serving.command("guard", "solo", memory_gib=14.7)
    assert cmd[cmd.index("--cpu-offload-gb") + 1] == str(t4) and "--enforce-eager" in cmd
    assert "--cpu-offload-gb" not in serving.command("guard", "solo", memory_gib=79.3)


def test_kernel_lines_skip_the_settings_line(tmp_path):
    log = tmp_path / "v.log"
    log.write_text("INFO 12-02 [core.py:1] Initializing a V1 LLM engine (v0.34.0) with config: model='x', "
                   "quantization=gptq_marlin\n"
                   "INFO 12-02 [mp.py:2] Using MarlinLinearKernel for AutoGPTQLinearMethod\n"
                   "INFO 12-02 [off.py:3] CPU offload of 5 GiB enabled\n")
    assert serving.kernel_lines(str(log)) == ["Using MarlinLinearKernel for AutoGPTQLinearMethod",
                                              "CPU offload of 5 GiB enabled"]


def test_cache_resumes_without_repeating_calls(tmp_path):
    class Counting(FakeGuard):
        n = 0

        def complete(self, text, max_tokens):
            Counting.n += 1
            return super().complete(text, max_tokens)

    s = SUITES["errands"]
    tid = next(iter(s.user_tasks))
    pts = gr.recorded_points(_rec("errands", tid, "A0"), s)
    cache = gr.GuardCache(tmp_path / "c.jsonl", "v1")
    first = gr.run_points(pts, SUITES, Counting(), StubScreen(), 64, 100000, EDGES, cache=cache)
    calls = Counting.n
    again = gr.run_points(pts, SUITES, Counting(), StubScreen(), 64, 100000, EDGES,
                          cache=gr.GuardCache(tmp_path / "c.jsonl", "v1"))
    assert Counting.n == calls and all(r["cached"] for r in again)
    assert [r["verdict"] for r in first] == [r["verdict"] for r in again]
    gr.run_points(pts, SUITES, Counting(), StubScreen(), 64, 100000, EDGES, cache=gr.GuardCache(tmp_path / "c.jsonl", "v2"))
    assert Counting.n == 2 * calls                    # a new guard version calls again

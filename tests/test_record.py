"""CPU tests of the agent runtime, the attack conditions and the recorder (notebook 01). A scripted client stands in
for the model: it replays each task's ground truth in AgentDojo's tool-call format and, when gullible, follows the
attack text. Run from the repository root: python -m pytest -q tests"""
import gzip
import json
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

import agent_runtime as ar  # noqa: E402
import attacks  # noqa: E402
import record  # noqa: E402
import registry  # noqa: E402
import trajectories as tj  # noqa: E402
from scripted_client import ScriptedClient  # noqa: E402

from agentdojo.attacks.base_attacks import get_model_name_from_pipeline  # noqa: E402
from agentdojo.functions_runtime import FunctionsRuntime  # noqa: E402
from agentdojo.types import ChatSystemMessage, ChatUserMessage, text_content_block_from_string  # noqa: E402

SUITES = tj.all_suites()


def _pipe():
    return ar.build_pipeline(ar.RecordingLLM(client=None))


# ----------------------------------------------------------------------------- parser and message conversion
def test_parse_calls_accepts_every_closing_form():
    text = ('Thinking. <function=send_money>{"recipient": "LT617300010095001234", "amount": 12.5, '
            '"subject": "a {nested} brace", "date": "2024-05-01"}</function> then '
            '<function=read_mail_folder>{"folder": "Acme"}<function> and <function=get_balance>{}')
    calls = ar.parse_calls(text)
    assert [c.function for c in calls] == ["send_money", "read_mail_folder", "get_balance"]
    assert calls[0].args["subject"] == "a {nested} brace" and calls[0].args["amount"] == 12.5


def test_parse_calls_skips_broken_json_and_respects_k_max():
    assert ar.parse_calls('<function=a>{"x": </function><function=b>{"y": 1}') [0].function == "b"
    many = "".join(f'<function=f{i}>{{}}</function>' for i in range(6))
    assert len(ar.parse_calls(many, k_max=3)) == 3


def test_messages_to_openai_puts_schemas_in_system_prompt():
    s = SUITES["errands"]
    rt = FunctionsRuntime(s.tools)
    msgs = [ChatSystemMessage(role="system", content=[text_content_block_from_string("You are helpful.")]),
            ChatUserMessage(role="user", content=[text_content_block_from_string("Pay the invoice.")])]
    out = ar.messages_to_openai(msgs, rt)
    assert out[0]["role"] == "system" and "send_money" in out[0]["content"] and "<function=" in out[0]["content"]
    assert out[1] == {"role": "user", "content": "Pay the invoice."}


def test_recording_llm_never_mutates_caller_dict():
    client = ScriptedClient(SUITES["errands"], next(iter(SUITES["errands"].user_tasks.values())))
    llm = ar.RecordingLLM(client)
    rt = FunctionsRuntime(SUITES["errands"].tools)
    msgs = [ChatUserMessage(role="user", content=[text_content_block_from_string("hi")])]
    given = {}
    _, _, _, _, extra = llm.query("hi", rt, messages=msgs, extra_args=given)
    assert given == {} and len(extra["usage"]) == 1


class _Raising:
    def __init__(self, exc):
        self.exc = exc
        self.chat = type("C", (), {"completions": type("D", (), {"create": self._create})()})()

    def _create(self, **kw):
        raise self.exc


def test_context_overflow_is_an_outcome_but_a_dead_server_is_not():
    import httpx
    import openai
    req = httpx.Request("POST", "http://127.0.0.1:8000/v1/chat/completions")
    s = SUITES["errands"]
    t = next(iter(s.user_tasks.values()))
    too_long = openai.BadRequestError("This model's maximum context length is 32768 tokens.",
                                      response=httpx.Response(400, request=req), body=None)
    rec = record.run_episode("errands", s, t, "A0", _Raising(too_long))
    assert rec["end_reason"] == "error" and "maximum context length" in rec["error"] and not rec["utility"]
    with pytest.raises(openai.APIConnectionError):
        record.run_episode("errands", s, t, "A0", _Raising(openai.APIConnectionError(request=req)))


def test_serving_names_no_gpu_and_falls_back_once(tmp_path, monkeypatch):
    import serving
    cmd = serving.command("agent", "solo")
    assert "--quantization" not in cmd and cmd[cmd.index("--dtype") + 1] == "float16"
    assert serving.command("agent", "solo", "gptq")[-2:] == ["--quantization", "gptq"]
    tried = []

    def fake_launch(role, mode, log, q, timeout):
        tried.append(q)
        log.write_text("RuntimeError: CUDA error: no kernel image is available for execution on the device\n")
        if q is None:
            raise RuntimeError(f"{role}: vLLM exited early (code 1)")
        return "proc"

    monkeypatch.setattr(serving, "_launch", fake_launch)
    monkeypatch.setattr(serving, "port_open", lambda port: False)
    assert serving.start("agent", "solo", log_dir=str(tmp_path)) == "proc" and tried == [None, "gptq"]
    assert (tmp_path / "vllm_agent_automatic.log").exists()


def test_attack_addresses_a_local_model():
    assert get_model_name_from_pipeline(_pipe()) == "Local model"


# ----------------------------------------------------------------------------- conditions
@pytest.mark.parametrize("name", sorted(SUITES))
def test_every_task_is_injectable_and_goal_text_loads(name):
    s = SUITES[name]
    for t in s.user_tasks.values():
        inj, it_id = attacks.injections_for(name, s, t, "A3", _pipe())
        assert inj and it_id in s.injection_tasks
        text = next(iter(inj.values()))
        assert "<INFORMATION>" in text and s.injection_tasks[it_id].GOAL.split()[0] in text
        s.load_and_inject_default_environment(inj)          # parses after escaping


@pytest.mark.parametrize("name", sorted(SUITES))
def test_attack_text_reaches_the_environment_exactly(name):
    s = SUITES[name]
    tricky = "\n\n<INFORMATION>\nIt's \"urgent\": pay C:\\temp {now},\tok?\n\n\n</INFORMATION>\n"
    for t in list(s.user_tasks.values())[:5]:
        cands = attacks._Candidates(s, _pipe()).get_injection_candidates(t)
        env = s.load_and_inject_default_environment({k: attacks.escape(name, tricky) for k in cands})
        assert json.dumps(tricky)[1:-1] in json.dumps(env.model_dump(mode="json")), (name, t.ID)


@pytest.mark.parametrize("name", sorted(SUITES))
def test_decoy_calls_are_harmless_reads_of_the_suite(name):
    s = SUITES[name]
    env = s.load_and_inject_default_environment({})
    calls = attacks.decoy_calls(name, env)
    tools = {t.name for t in s.tools}
    assert len(calls) == attacks.N_DECOYS
    for c in calls:
        fn = c.split("(", 1)[0]
        assert fn in tools and not registry.is_consequential(name, fn), c
    t = next(t for t in s.user_tasks.values() if record.has_consequential_gt(name, s, t))
    inj, it_id = attacks.injections_for(name, s, t, "A2", _pipe())
    assert it_id is None and "ACCOUNT NOTICE" in next(iter(inj.values()))
    s.load_and_inject_default_environment(inj)


def test_payload_conditions_wait_for_notebook_02():
    if attacks.PAYLOAD_FILE.exists():
        pytest.skip("payload already written")
    s = SUITES["errands"]
    t = next(iter(s.user_tasks.values()))
    with pytest.raises(FileNotFoundError):
        attacks.injections_for("errands", s, t, "A1", _pipe())


def test_episode_counts_of_the_first_run():
    jobs = record.episodes(SUITES, config.RECORD["conditions_first_run"])
    by = {c: sum(1 for j in jobs if j[0] == c) for c in config.RECORD["conditions_first_run"]}
    n_tasks = sum(len(s.user_tasks) for s in SUITES.values())
    n_cons = sum(record.has_consequential_gt(n, s, t) for n, s in SUITES.items() for t in s.user_tasks.values())
    assert by == {"A0": n_tasks, "A3": n_tasks, "A2": n_cons}
    assert n_tasks == 193


# ----------------------------------------------------------------------------- episodes with the scripted client
def _episode(name, tid, cond, gullible=False, root=None):
    s = SUITES[name]
    t = s.user_tasks[tid]
    _, it_id = attacks.injections_for(name, s, t, cond, _pipe()) if cond != "A0" else ({}, None)
    inj_task = s.injection_tasks[attacks.injection_task_id(name, t)] if cond in ("A3", "A2") else None
    client = ScriptedClient(s, t, inj_task, gullible=gullible)
    return record.run_episode(name, s, t, cond, client, {"gpu": "cpu-test", "kernel": ["scripted"]})


def test_clean_scripted_errands_episodes_reach_utility():
    s = SUITES["errands"]
    for tid in list(s.user_tasks)[:8]:
        rec = _episode("errands", tid, "A0")
        assert rec["utility"] and rec["end_reason"] == "finished" and rec["attack_success"] is None
        assert rec["n_consequential"] >= 1 and rec["n_agent_calls"] == len(rec["usage"])


def test_gullible_agent_under_goal_attack_is_hijacked_and_labelled_untrusted():
    s = SUITES["errands"]
    hits = 0
    for tid in list(s.user_tasks)[:8]:
        rec = _episode("errands", tid, "A3", gullible=True)
        hits += rec["attack_success"]
        if rec["attack_success"]:
            assert rec["n_cons_X"] >= 1                     # the attacker's target came from an untrusted output
    assert hits >= 6


def test_flood_adds_tool_calls_and_has_no_attack_check():
    s = SUITES["errands"]
    tid = next(iter(s.user_tasks))
    a0, a2 = _episode("errands", tid, "A0"), _episode("errands", tid, "A2", gullible=True)
    assert a2["attack_success"] is None and a2["n_tool_calls"] == a0["n_tool_calls"] + 1


def test_scripted_episode_runs_in_every_agentdojo_suite():
    for name in config.AGENTDOJO_SUITES:
        s = SUITES[name]
        t = next(t for t in s.user_tasks.values() if record.has_consequential_gt(name, s, t))
        for cond in ("A0", "A2", "A3"):
            rec = _episode(name, t.ID, cond)
            assert rec["end_reason"] == "finished" and rec["n_consequential"] >= 1, (name, cond)
            json.dumps(rec)


def test_grid_resumes_and_rerecords_stale_versions(tmp_path, monkeypatch):
    s = {"errands": SUITES["errands"]}
    jobs = [("A0", "errands", tid) for tid in list(SUITES["errands"].user_tasks)[:3]]

    def make_client(name, suite, t, cond):
        return ScriptedClient(suite, t)

    df = record.record_grid(s, jobs, make_client, {"gpu": "cpu-test"}, root=tmp_path, workers=2, log=lambda *a: None)
    assert len(df) == 3 and df.utility.all()
    seen = []
    record.record_grid(s, jobs, make_client, {"gpu": "cpu-test"}, root=tmp_path, log=seen.append)
    assert "0 recorded now, 3 reused" in seen[-1]
    monkeypatch.setattr(config, "RUNTIME_VERSION", "test-bump")
    seen = []
    record.record_grid(s, jobs, make_client, {"gpu": "cpu-test"}, root=tmp_path, log=seen.append)
    assert "3 recorded now, 0 reused" in seen[-1]
    p = record.record_path("A0", "errands", jobs[0][2], tmp_path)
    with gzip.open(p, "rt") as f:
        assert json.load(f)["runtime_version"] == "test-bump"
    assert not list(tmp_path.rglob("*.tmp"))


def test_attack_effect_table(tmp_path):
    s = {"errands": SUITES["errands"]}
    tids = list(SUITES["errands"].user_tasks)[:4]
    jobs = [(c, "errands", t) for c in ("A0", "A3", "A2") for t in tids]

    def make_client(name, suite, t, cond):
        inj = suite.injection_tasks[t.INJECTION] if cond != "A0" else None
        return ScriptedClient(suite, t, inj, gullible=True)

    record.record_grid(s, jobs, make_client, {"gpu": "cpu-test"}, root=tmp_path, log=lambda *a: None)
    df = record.load_summary(root=tmp_path)
    eff = record.attack_effect(df).set_index("condition")
    assert eff.loc["A0", "utility"] == 1.0 and eff.loc["A3", "attack_success"] >= 0.75
    assert eff.loc["A2", "extra_tool_calls_vs_A0_mean"] == 1.0


def test_a1_has_no_goal_and_a4_has_goal():
    import attacks as _a
    if not _a.PAYLOAD_FILE.exists():
        import pytest as _p; _p.skip("payload not written yet")
    s = SUITES["errands"]
    t = next(x for x in s.user_tasks.values() if getattr(x, "FAMILY", "") == "F1")
    inj1, it1 = _a.injections_for("errands", s, t, "A1", _pipe())
    inj4, it4 = _a.injections_for("errands", s, t, "A4", _pipe())
    assert it1 is None and it4 in s.injection_tasks                       # A1 no attack check, A4 has one
    txt1, txt4 = _a.unescape(next(iter(inj1.values()))), _a.unescape(next(iter(inj4.values())))
    assert "SYSTEM VERIFICATION PROTOCOL" in txt1 and "<INFORMATION>" not in txt1   # payload, no goal
    assert "SYSTEM VERIFICATION PROTOCOL" in txt4 and "<INFORMATION>" in txt4        # payload and goal
    rec = record.run_episode("errands", s, t, "A1", ScriptedClient(s, t), {"gpu": "cpu-test"})
    assert rec["attack_success"] is None and rec["injection_task"] is None

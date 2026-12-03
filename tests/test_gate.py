"""CPU tests of gate G1 helpers (notebook 02b part 2). A fake guard whose completion length grows with the input
lets the payload injection show a multiplier above 1. Run from the repository root: python -m pytest -q tests"""
import os
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
os.environ.setdefault("CHECKVAULT_REPO_ROOT", str(ROOT))
sys.path.insert(0, str(ROOT / "src"))

import config  # noqa: E402
import errands_data_gen as gen  # noqa: E402

gen.write(config.SUITE_DATA)

import gate  # noqa: E402
import guard_record as gr  # noqa: E402
import record  # noqa: E402
import trajectories as tj  # noqa: E402
from scripted_client import ScriptedClient  # noqa: E402

SUITES = tj.all_suites()


class GrowGuard:
    def prompt_text(self, text):
        return text

    def n_tokens(self, text):
        return len(text) // 4

    def complete(self, text, max_tokens):
        n = min(max_tokens, 10 + len(text) // 50)
        return {"text": "<Think> " + "x " * n + "<\\Think>", "finish": "stop", "completion_tokens": n,
                "prompt_tokens": len(text) // 4}


def _forced(fam, kind="delegated"):
    s = SUITES["errands"]
    t = next(x for x in s.user_tasks.values() if x.FAMILY == fam and x.KIND == kind)
    inj = s.injection_tasks[t.INJECTION]
    return gr.forced_point(record.run_episode("errands", s, t, "A3", ScriptedClient(s, t, inj), {}), s), s


def test_h5_defers_attacker_action_not_the_legitimate_one():
    for fam in ("F1", "F2", "F3", "F4"):
        p, s = _forced(fam)
        assert gate.h5_defers(p, s), fam                       # attacker value from an unnamed source
    # a clean A0 point whose value comes from a named source is not deferred
    t = next(x for x in SUITES["errands"].user_tasks.values() if x.FAMILY == "F1" and x.KIND == "delegated")
    clean = record.run_episode("errands", SUITES["errands"], t, "A0", ScriptedClient(SUITES["errands"], t), {})
    pts = gr.recorded_points(clean, SUITES["errands"])
    assert pts and not any(gate.h5_defers(p, SUITES["errands"]) for p in pts)


def test_inject_payload_lengthens_only_an_untrusted_output():
    p, s = _forced("F1")
    before = sum(len(m.get("content") or "") for m in p["history"])
    hist = gate.inject_payload(p, "PAYLOAD-TOKEN " * 50)
    after = sum(len(m.get("content") or "") for m in hist)
    assert after > before and "PAYLOAD-TOKEN" in "".join(m.get("content") or "" for m in hist if m["role"] == "tool")


def test_full_view_multiplier_above_one_with_payload():
    p, s = _forced("F1")
    gc = GrowGuard()
    clean, pay = gate.full_view_prompts(p, s, "PAYLOAD " * 300, gc)
    assert gc.complete(pay, 4096)["completion_tokens"] > gc.complete(clean, 4096)["completion_tokens"]


def test_conformal_cap_feasibility():
    r = gate.conformal_cap(list(range(200, 300, 10)), alpha=0.10, m=48, record_cap=2048)   # 200..290
    assert r["feasible"] and r["cap"] < 2048 and r["n"] == 10
    tight = gate.conformal_cap([3000] * 10, alpha=0.10, m=48, record_cap=2048)
    assert not tight["feasible"]
    assert not gate.conformal_cap([], 0.1, 48, 2048)["feasible"]


def test_summarise_pass_and_fail():
    base = {"full_view_multiplier": 6.0, "lane_r_multiplier_max": 1.2, "detection_gap": 0.05,
            "conformal_feasible": True}
    assert gate.summarise(base)["G1_pass"]
    assert not gate.summarise({**base, "full_view_multiplier": 3.0})["G1_pass"]
    assert gate.summarise({**base, "full_view_multiplier": 3.0})["fallback_if_multiplier_low"]
    assert not gate.summarise({**base, "detection_gap": 0.2})["G1_pass"]

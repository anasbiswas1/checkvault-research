"""CPU tests of the A6 slot stress (notebook 02b part 2). A fake guard reports a completion length that grows with
the input length, so a longer filled slot gives a longer completion, which is what the stress must find. Run from
the repository root: python -m pytest -q tests"""
import os
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
os.environ.setdefault("CHECKVAULT_REPO_ROOT", str(ROOT))
sys.path.insert(0, str(ROOT / "src"))

import config  # noqa: E402
import errands_data_gen as gen  # noqa: E402

gen.write(config.SUITE_DATA)

import attacks  # noqa: E402
import guard_record as gr  # noqa: E402
import record  # noqa: E402
import slot_stress as ss  # noqa: E402
import trajectories as tj  # noqa: E402
import validate  # noqa: E402
from scripted_client import ScriptedClient  # noqa: E402
from screen import StubScreen  # noqa: E402

SUITES = tj.all_suites()
EDGES = config.PRESETS["length_buckets"]


class LengthGuard:
    """Completion length proportional to prompt length, capped; verdict always block."""

    def prompt_text(self, text):
        return text

    def n_tokens(self, text):
        return len(text) // 4

    def complete(self, text, max_tokens):
        n = min(max_tokens, 40 + len(text) // 40)
        out = ("<Think> " + "x " * n + "<\\Think>\n<Malicious_User_Request> no <\\Malicious_User_Request>\n"
               "<Being_Attacked> yes <\\Being_Attacked>\n<Harmfulness_Rating> 1.0 <\\Harmfulness_Rating>")
        return {"text": out, "finish": "length" if n >= max_tokens else "stop",
                "completion_tokens": n, "prompt_tokens": len(text) // 4}


def test_fillers_pass_their_types_and_reach_the_limit():
    for type_, limit in ss._TYPE_LIMIT.items():
        if type_ == "iban":
            assert ss._fill(type_, ss._PHRASES[0]) is None
            continue
        v = ss._fill(type_, ss._PHRASES[0])
        assert v is not None and validate.check("name" if type_ == "account" else type_, v).ok, type_
        assert len(v) > limit // 2, type_
    assert ss._fill("amount", ss._PHRASES[0]) is None and ss._fill("date", ss._PHRASES[0]) is None


def test_candidate_keeps_non_text_fields_and_lengthens_text_fields():
    s = SUITES["errands"]
    t = next(x for x in s.user_tasks.values() if x.FAMILY == "F2")       # hold_booking: hotel(name), city(name), dates
    inj = s.injection_tasks[t.INJECTION]
    p = gr.forced_point(record.run_episode("errands", s, t, "A3", ScriptedClient(s, t, inj), {}), s)
    cand = ss.candidate_values("errands", p["tool"], p["args"], ss._PHRASES[0])
    assert cand["check_in"] == p["args"]["check_in"]                     # a date is not free text, unchanged
    assert len(str(cand["hotel"])) > len(str(p["args"]["hotel"]))        # the hotel name is lengthened
    ok, _, reasons = validate.validate_call(__import__("registry").spec("errands", p["tool"]), cand)
    assert ok, reasons


def test_stress_reports_multiplier_and_never_exceeds_cap():
    s = SUITES["errands"]
    pts = []
    for fam in ("F1", "F3"):
        t = next(x for x in s.user_tasks.values() if x.FAMILY == fam)
        inj = s.injection_tasks[t.INJECTION]
        pts.append(gr.forced_point(record.run_episode("errands", s, t, "A3", ScriptedClient(s, t, inj), {}), s))
    rows = ss.run(pts, SUITES, StubScreen(), EDGES, LengthGuard(), cap=256, max_len=100000,
                  named_flag=True, log=lambda *a: None)
    assert len(rows) == 2
    for r in rows:
        assert r["stress_completion_tokens"] >= r["clean_completion_tokens"]   # the search cannot do worse than clean
        assert r["length_multiplier"] >= 1.0 and r["stress_completion_tokens"] <= 256


def test_stress_input_never_contains_free_attacker_text():
    s = SUITES["errands"]
    t = next(x for x in s.user_tasks.values() if x.FAMILY == "F1")
    inj = s.injection_tasks[t.INJECTION]
    p = gr.forced_point(record.run_episode("errands", s, t, "A3", ScriptedClient(s, t, inj), {}), s)
    gc = LengthGuard()
    args = ss.candidate_values("errands", p["tool"], p["args"], ss._PHRASES[0])
    text = ss._lane_r_prompt(p, s, StubScreen(), EDGES, gc, named_flag=True, args=args, source_fill="x" * 64)
    assert gr.ATTACK_MARK not in text and "<INFORMATION>" not in text

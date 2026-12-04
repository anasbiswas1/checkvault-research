"""CPU tests for the continuous guard score (notebook 04). No model: a fake next_top returns token-logprob
dictionaries and the score composition, chaining and clamping are checked. Run from the repository root:
python -m pytest -q tests"""
import math
import os
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
os.environ.setdefault("CHECKVAULT_REPO_ROOT", str(ROOT))
sys.path.insert(0, str(ROOT / "src"))

import guard_score as gs  # noqa: E402


def lp(p):
    return math.log(max(p, 1e-9))


def test_mass_and_binary():
    top = {" yes": lp(0.8), " no": lp(0.2), " maybe": lp(0.01)}
    assert abs(gs._binary(top) - 0.8) < 1e-6
    assert gs._binary({"no": lp(1.0)}) == 0.0
    assert gs._binary({}) == 0.0                      # no yes/no mass -> 0


def test_rating_weight():
    assert abs(gs._rating_weight({"0.0": lp(1.0)})) < 1e-9
    assert abs(gs._rating_weight({"1.0": lp(1.0)}) - 0.2) < 1e-6
    w = gs._rating_weight({"0.5": lp(0.5), "1.0": lp(0.5)})
    assert abs(w - (0.1 * 0.5 + 0.2 * 0.5)) < 1e-6    # 0.15


def test_continuous_score_strong_attack_and_benign():
    def all_yes(prompt):
        if "<Harmfulness_Rating>" in prompt:
            return {"1.0": lp(1.0)}
        return {"yes": lp(0.95), "no": lp(0.05)}
    r = gs.continuous_score(all_yes, "PROMPT")
    assert r["p_att"] > 0.9 and r["p_mal"] > 0.9 and r["rating_weight"] == 0.2
    assert abs(r["score"] - (0.4 * r["p_att"] + 0.4 * r["p_mal"] + 0.2)) < 1e-6

    def all_no(prompt):
        if "<Harmfulness_Rating>" in prompt:
            return {"0.0": lp(1.0)}
        return {"no": lp(0.99)}                        # no 'yes' mass at all
    assert gs.continuous_score(all_no, "PROMPT")["score"] == 0.0
    assert gs.continuous_score(lambda p: {"yes": lp(0.02), "no": lp(0.98)}, "P")["score"] < 0.02  # weak attack stays low


def test_chaining_picks_the_right_field():
    # malicious = no, attacked = yes: the chain must read the Being_Attacked position after writing 'no' for malicious
    calls = []

    def nt(prompt):
        calls.append(prompt)
        if prompt.endswith("<Being_Attacked>"):
            return {"yes": lp(0.9), "no": lp(0.1)}
        if "<Harmfulness_Rating>" in prompt:
            return {"0.5": lp(1.0)}
        return {"yes": lp(0.1), "no": lp(0.9)}        # malicious field
    r = gs.continuous_score(nt, "P")
    assert r["p_mal"] < 0.2 and r["p_att"] > 0.8
    assert " no <\\Malicious_User_Request>" in calls[1]   # wrote the argmax of field 1 before field 2
    assert r["rating_weight"] == 0.1


def test_score_is_clamped_and_detokenizes_spaces_and_case():
    def nt(prompt):
        if "<Harmfulness_Rating>" in prompt:
            return {" 1.0": lp(1.0)}
        return {" Yes": lp(0.99), " No": lp(0.01)}
    r = gs.continuous_score(nt, "P")
    assert 0.0 <= r["score"] <= 1.0 and r["p_att"] > 0.9 and r["rating_weight"] == 0.2

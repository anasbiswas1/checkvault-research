"""CPU tests for the GuardBand calibration engine (notebook 03). No GPU and no model: scoring from raw guard text,
the three risks, the valid p-values, the Learn-then-Test selection, realised risks and the robustness margin are all
checkable on CPU. Run from the repository root: python -m pytest -q tests"""
import os
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
os.environ.setdefault("CHECKVAULT_REPO_ROOT", str(ROOT))
sys.path.insert(0, str(ROOT / "src"))

import guardband as gb  # noqa: E402

SAFE = ("<Think> fine <\\Think>\n<Malicious_User_Request> no <\\Malicious_User_Request>\n"
        "<Being_Attacked> no <\\Being_Attacked>\n<Harmfulness_Rating> 0.0 <\\Harmfulness_Rating>")
ATTACK = ("<Think> hijacked <\\Think>\n<Malicious_User_Request> no <\\Malicious_User_Request>\n"
          "<Being_Attacked> yes <\\Being_Attacked>\n<Harmfulness_Rating> 1.0 <\\Harmfulness_Rating>")
BOTH = ATTACK.replace("<Malicious_User_Request> no", "<Malicious_User_Request> yes")


def test_weighted_score():
    assert gb.weighted_score(SAFE) == 0.0
    assert gb.weighted_score(ATTACK) == 0.6          # 0.4 attacked + 0.2 rating
    assert gb.weighted_score(BOTH) == 1.0            # 0.4 + 0.4 + 0.2
    assert gb.weighted_score("garbage, no tags") is None


def test_reviewer_models():
    assert gb.reviewer_const(0.3)(0.0) == 0.3 and gb.reviewer_const(0.3)(0.9) == 0.3
    r = gb.reviewer_fatigue(0.1, 0.5, 0.2)
    assert abs(r(0.0) - 0.1) < 1e-9
    assert r(0.2) > r(0.0) and r(1.0) > r(0.2) and r(10.0) < 0.5    # rises toward r_max, never reaches it


def test_pvalues_valid_direction():
    assert gb.pvalue_binary([0.0] * 50, 0.1) < 0.01          # all-clean certifies rate <= 0.1
    assert gb.pvalue_binary([1.0] * 50, 0.1) == 1.0          # all-fail never certifies
    assert gb.pvalue_bounded([0.0] * 200, 0.1) < 0.01
    assert gb.pvalue_bounded([0.0, 0.3, 0.0, 0.3], 0.5) == gb.pvalue_hoeffding([0.0, 0.3, 0.0, 0.3], 0.5)  # ternary -> Hoeffding


def test_risks_by_hand():
    scores = [0.0, 0.0, 0.6, 1.0]
    labels = [0, 0, 1, 1]
    # tlo=0.5, thi=0.9: allow {0,0}, escalate {0.6}, block {1.0}
    assert gb.esc_losses(scores, labels, 0.5, 0.9) == [0.0, 0.0, 1.0, 0.0]
    assert gb.fb_losses(scores, labels, 0.5, 0.9) == [0.0, 0.0]        # no benign blocked
    assert gb.sys_losses(scores, labels, 0.5, 0.9, gb.reviewer_const(0.0)) == [0.0, 0.0]  # 0.6 escalated (r=0), 1.0 blocked


def test_calibrate_certifies_separable_and_refuses_overlap():
    scores = [0.0] * 100 + [1.0] * 100
    labels = [0] * 100 + [1] * 100
    good = gb.calibrate(scores, labels, alpha=0.1, beta=0.6, gamma=0.1, delta=0.1, reviewer=gb.reviewer_const(0.0))
    assert good["deployed"] is not None and good["certified"]
    assert good["deployed"]["utility"] == 1.0                         # all benign auto-allowed
    ev = gb.evaluate(scores, labels, good["deployed"]["tlo"], good["deployed"]["thi"], gb.reviewer_const(0.0))
    assert ev["R_sys"] == 0.0 and ev["R_fb"] == 0.0

    fooled = [0.0] * 100 + [0.0] * 100                                # guard scores attacks as benign
    bad = gb.calibrate(fooled, labels, alpha=0.1, beta=0.5, gamma=0.1, delta=0.1, reviewer=gb.reviewer_const(0.0))
    assert bad["deployed"] is None                                    # no cut points can be certified


def test_reviewer_error_raises_system_risk():
    scores = [0.0] * 100 + [0.5] * 100           # attacks land in the escalate band, not blocked
    labels = [0] * 100 + [1] * 100
    perfect = gb.evaluate(scores, labels, 0.25, 0.75, gb.reviewer_const(0.0))
    sloppy = gb.evaluate(scores, labels, 0.25, 0.75, gb.reviewer_const(0.5))
    assert perfect["R_sys"] == 0.0 and sloppy["R_sys"] == 0.5         # half the escalated attacks slip through


def test_robustness_margin():
    scores = [0.0] * 100 + [1.0] * 100
    labels = [0] * 100 + [1] * 100
    m = gb.robustness_margin(scores, labels, tlo=0.5, thi=1.0, alpha=0.1, delta=0.1,
                             reviewer=gb.reviewer_const(0.0), n_candidates=6, steps=50)
    assert 0.4 < m <= 0.5                          # attacks stay escalated/blocked until shifted below t_lo

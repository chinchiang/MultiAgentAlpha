"""The pooled alpha of a calibration (#700): Krippendorff's alpha once over the units of every review it reads, beside
the mean of the reviews' own alpha, in the report's sections 3 and 8, calib/history.json and calib/latest.json."""

import json
import random
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))

import calibrate  # noqa: E402

from mara.schemas import JudgeVote  # noqa: E402
from mara.scoring import jury  # noqa: E402

FIXTURE = ROOT / "tests" / "fixtures" / "pooled-alpha-2026-12-24.json"


def _runs_of_2026_12_24():
    doc = json.loads(FIXTURE.read_text(encoding="utf-8"))
    return [(r["sample"], {"bias_audit": r["bias_audit"], "findings": r["findings"], "votes": r["votes"]}, []) for r in doc["runs"]]


def _vote(finding, family, pass_id, verdict):
    return JudgeVote(finding_id=finding, verdict=verdict, severity_band="Low", reason="", judge_family=family,
                     judge_model=family, presentation_order=0, pass_id=pass_id)


def _review(sample, labels):
    """A review whose every finding has both passes of each family give the label `labels[finding][family]`."""
    votes = [_vote(f, fam, p, v).model_dump() for f, by in labels.items() for fam, v in by.items() for p in ("forward", "reverse")]
    return sample, {"bias_audit": {"global_krippendorff_alpha": "n/a"}, "findings": [{"id": f} for f in labels], "votes": votes}, []


def test_a_finding_s_alpha_units_are_one_label_per_family_whose_two_passes_agree():
    votes = [_vote("F-1", "anthropic", "forward", "true_positive"), _vote("F-1", "anthropic", "reverse", "true_positive"),
             _vote("F-1", "glm", "forward", "true_positive"), _vote("F-1", "glm", "reverse", "false_positive"),
             _vote("F-2", "gemini", "forward", "needs_human")]
    assert jury.alpha_units(["F-1", "F-2", "F-3"], votes) == {"F-1": ["true_positive"], "F-2": [], "F-3": []}


def test_the_pooled_alpha_of_2026_12_24_is_taken_over_every_review_s_units_not_their_mean():
    pool = calibrate.alpha_pool(_runs_of_2026_12_24())
    assert pool.pooled == 0.5208
    assert round(pool.mean, 6) == 0.287025  # what calib/latest.json of 2026-12-24 holds as global_alpha
    assert [(s.sample, s.alpha, s.pairable, s.agreeing) for s in pool.samples] == [
        ("s1-fastapi-inventory", None, 19, 19), ("s2-express-notes", 0.5063, 33, 26), ("s3-django-orders", 0.0, 10, 9),
        ("s4-flask-files", 0.0, 4, 3), ("s5-node-webhooks", 0.6418, 30, 28)]
    assert (pool.pairable, pool.agreeing) == (96, 85)


def test_a_pool_whose_every_label_is_the_same_has_no_alpha():
    pool = calibrate.alpha_pool([_review("s1", {"F-1": {"anthropic": "true_positive", "glm": "true_positive"}}),
                                 _review("s2", {"F-1": {"anthropic": "true_positive", "gemini": "true_positive"}})])
    assert pool.pooled is None and (pool.pairable, pool.agreeing) == (2, 2)


def test_findings_of_two_reviews_with_one_id_are_two_units_of_the_pool():
    pool = calibrate.alpha_pool([_review("s1", {"F-1": {"anthropic": "true_positive", "glm": "true_positive"}}),
                                 _review("s2", {"F-1": {"anthropic": "false_positive", "glm": "false_positive"}})])
    assert pool.pooled == 1.0 and pool.pairable == 2


def _render(**kw):
    return calibrate.render(runs=[], stats={}, families=[], rates={}, rel={}, n_items=0, weights={}, date="2026-12-26", **kw)


def test_section_3_gives_the_pooled_alpha_and_what_each_sample_gives_it():
    section = _render(mode="mock", pair={}, pool=calibrate.alpha_pool(_runs_of_2026_12_24())).split("## 3.")[1].split("## 4.")[0]
    assert "合併 α" in section and "0.521" in section
    table = [[c.strip() for c in ln.strip("|").split("|")] for ln in section.splitlines()
             if ln.startswith("|") and "---" not in ln and "α" not in ln.split("|")[1]]
    rows = [r for r in table if r[0].startswith("s") or r[0] == "合計"]
    assert rows == [["s1-fastapi-inventory", "n/a", "19", "19"], ["s2-express-notes", "0.506", "33", "26"],
                    ["s3-django-orders", "0.000", "10", "9"], ["s4-flask-files", "0.000", "4", "3"],
                    ["s5-node-webhooks", "0.642", "30", "28"], ["合計", "0.521", "96", "85"]]


def _section_8(history, pair=None):
    text = _render(mode="live", version=8, history=history, pair=pair or {}, pool=calibrate.alpha_pool(_runs_of_2026_12_24()))
    return text.split("## 8.")[1].split("## 9.")[0]


def test_section_8_compares_the_pooled_alpha_with_the_last_row_of_the_version_that_holds_it():
    section = _section_8([{"date": "2026-12-01", "mode": "live", "exchange_version": 8, "global_alpha": 0.2, "pooled_alpha": 0.7,
                           "judge_agreement": {}},
                          {"date": "2026-12-10", "mode": "live", "exchange_version": 8, "global_alpha": 0.9, "judge_agreement": {}}])
    assert "-0.1792" in section and "2026-12-01" in section and "下降超過 0.1" in section
    assert "2026-12-10" not in section  # a row without the pooled alpha is not compared for alpha (its pairwise agreement is empty here)


def test_section_8_says_so_when_no_row_of_the_version_holds_the_pooled_alpha():
    section = _section_8([{"date": "2026-12-10", "mode": "live", "exchange_version": 8, "global_alpha": 0.9, "judge_agreement": {}}])
    assert "沒有同一 exchange 版本（v8）且記有合併 α 的前期紀錄" in section and "差值" not in section


def test_a_history_row_holds_the_pooled_alpha_beside_the_mean_and_the_rows_before_it_stay(tmp_path):
    path = tmp_path / "history.json"
    old = [{"date": "2026-12-24", "mode": "live", "exchange_version": 8, "global_alpha": 0.287, "judge_agreement": {"a~b": 0.8}}]
    path.write_text(json.dumps(old), encoding="utf-8")
    calibrate.append_history(path, "2027-01-20", "live", 0.31, {"a~b": 0.7}, 8, pooled_alpha=0.55)
    rows = calibrate.load_history(path)
    assert rows[0] == old[0]
    assert rows[1] == {"date": "2027-01-20", "mode": "live", "exchange_version": 8, "global_alpha": 0.31, "pooled_alpha": 0.55,
                       "judge_agreement": {"a~b": 0.7}}


def test_the_latest_json_holds_the_pooled_alpha_beside_the_mean():
    record = calibrate.latest_record("2027-01-20", "live", ["glm", "anthropic"], {"passed": False}, 0.31, pooled_alpha=0.55)
    assert list(record) == ["date", "mode", "families", "aat", "global_alpha", "pooled_alpha"]
    assert (record["global_alpha"], record["pooled_alpha"]) == (0.31, 0.55)


def test_section_8_compares_no_row_of_another_exchange_version_even_one_holding_the_pooled_alpha():
    section = _section_8([{"date": "2026-12-01", "mode": "live", "exchange_version": 7, "global_alpha": 0.2, "pooled_alpha": 0.9,
                           "judge_agreement": {}}])
    assert "沒有同一 exchange 版本（v8）的前期紀錄" in section and "差值" not in section and "2026-12-01" not in section


def test_section_8_compares_the_pairwise_agreement_with_the_last_row_of_the_version_whether_it_holds_the_pooled_alpha_or_not():
    section = _section_8([{"date": "2026-12-24", "mode": "live", "exchange_version": 8, "global_alpha": 0.287,
                           "judge_agreement": {"anthropic~glm": 0.756}}], pair={"anthropic~glm": 0.8})
    assert "| anthropic~glm | 0.800 | 0.756 | +0.044 |" in section and "2026-12-24" in section


def test_findings_with_one_id_in_generated_reviews_stay_apart_in_the_pool():
    """However the reviews are drawn, the pool is the one their units make with every finding id told apart: findings
    sharing an id across reviews are as many units as findings."""
    rng = random.Random(700)
    verdicts, families = ("true_positive", "false_positive", "needs_human"), ("anthropic", "gemini", "glm")
    for _ in range(2000):
        reviews = [{f"F-{j}": {fam: rng.choice(verdicts) for fam in rng.sample(families, rng.randint(0, 3))}
                    for j in range(rng.randint(0, 4))} for _ in range(rng.randint(1, 3))]
        apart = {f"{i}-{fid}": by for i, labels in enumerate(reviews) for fid, by in labels.items()}
        runs = [_review(f"s{i}", labels) for i, labels in enumerate(reviews)]
        pool, one = calibrate.alpha_pool(runs), calibrate.alpha_pool([_review("all", apart)])
        assert (pool.pooled, pool.pairable, pool.agreeing) == (one.pooled, one.pairable, one.agreeing), reviews

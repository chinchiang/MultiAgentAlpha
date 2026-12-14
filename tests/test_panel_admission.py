"""tests the panel admission threshold (GLOSSARY.md; docs/adr/0014-panel-panel_admission.md): `mara.panel_admission.judge`
reads each family's measurements against the threshold, rate by rate, `from_record` reads them back from a front
matter's record, and `shared_hosts` finds the reviewers, and the judges, whose endpoints are on one host. The rates are
written out here, not read from the module: they are the owner's decision of 2026-12-14. Pure."""

from __future__ import annotations

import random
from fractions import Fraction

import pytest
import yaml

from mara import panel_admission
from mara.config import MaraConfig
from mara.panel_admission import Measurement, Verdict

PASS, BREACH, INSUFFICIENT = Verdict.PASS, Verdict.BREACH, Verdict.INSUFFICIENT

RATES = ("reviewer_refusal", "skeptic_refusal", "redteam_refusal", "judge_refusal", "unverified_quote")


def _all(count: int, sample: int | None) -> dict[str, Measurement]:
    return {rate: Measurement(count, sample) for rate in RATES}


def test_the_threshold_is_the_one_the_owner_set_on_2026_12_14():
    assert panel_admission.THRESHOLD.max_rate == {"reviewer_refusal": 0.10, "skeptic_refusal": 0.10, "redteam_refusal": 0.10,
                                            "judge_refusal": 0.10, "unverified_quote": 0.20}
    assert panel_admission.THRESHOLD.min_sample == 20


@pytest.mark.parametrize("rate,at,over", [
    ("reviewer_refusal", (2, 20), (3, 20)), ("skeptic_refusal", (2, 20), (3, 20)), ("redteam_refusal", (2, 20), (3, 20)),
    ("judge_refusal", (2, 20), (3, 20)), ("unverified_quote", (4, 20), (5, 20)),
])
def test_a_rate_at_its_threshold_passes_and_one_over_it_is_a_breach(rate, at, over):
    base = _all(0, 40)
    assert panel_admission.judge({"glm": {**base, rate: Measurement(*at)}})["glm"][rate] == PASS
    verdicts = panel_admission.judge({"glm": {**base, rate: Measurement(*over)}})["glm"]
    assert verdicts[rate] == BREACH
    assert [r for r, v in verdicts.items() if v != PASS] == [rate], "only the rate over its threshold is a breach"


@pytest.mark.parametrize("rate", RATES)
def test_a_sample_below_the_minimum_is_not_judged_even_when_every_call_refused(rate):
    verdicts = panel_admission.judge({"gemini": {**_all(0, 40), rate: Measurement(19, 19)}})["gemini"]
    assert verdicts[rate] == INSUFFICIENT
    assert panel_admission.judge({"gemini": {**_all(0, 40), rate: Measurement(0, 20)}})["gemini"][rate] == PASS


def test_a_rate_not_measured_is_an_insufficient_sample_not_a_pass():
    """A report written before `reviewer_items` existed has no sample for the unverified-quote rate."""
    old = {rate: Measurement(0, 40) for rate in RATES if rate != "unverified_quote"}
    assert panel_admission.judge({"deepseek": old})["deepseek"]["unverified_quote"] == INSUFFICIENT
    assert panel_admission.judge({"deepseek": {**old, "unverified_quote": Measurement(3, None)}})["deepseek"]["unverified_quote"] == INSUFFICIENT


def test_every_family_given_gets_a_verdict_for_every_rate():
    verdicts = panel_admission.judge({"anthropic": _all(0, 40), "glm": {}})
    assert {f: sorted(v) for f, v in verdicts.items()} == {"anthropic": sorted(RATES), "glm": sorted(RATES)}
    assert set(verdicts["glm"].values()) == {INSUFFICIENT}


def test_a_record_read_back_is_the_measurements_written_and_keeps_only_what_is_a_measurement():
    measured = {"glm": {"judge_refusal": Measurement(3, 22), "unverified_quote": Measurement(14, None)}}
    assert panel_admission.from_record(panel_admission.to_record(measured)) == measured
    record = {"glm": {"judge_refusal": {"count": 3, "sample": "22"}, "skeptic_refusal": {"count": True, "sample": 25},
                      "redteam_refusal": {"count": -1, "sample": 21}, "reviewer_refusal": [1, 30],
                      "unverified_quote": {"count": 2, "sample": 40}},
              "gemini": "not a mapping"}
    assert panel_admission.from_record(record) == {"glm": {"unverified_quote": Measurement(2, 40)}, "gemini": {}}
    assert panel_admission.from_record(["not", "a", "mapping"]) == {}


def _measurement(rng: random.Random) -> Measurement:
    sample = rng.choice([None, *range(0, 60), rng.randrange(60, 5000)])
    return Measurement(rng.randrange(0, (sample or 60) + 1), sample)


def _measurements(rng: random.Random) -> dict[str, dict[str, Measurement]]:
    names = [*RATES, "a_rate_of_no_threshold"]
    return {f"family{i}": {rate: _measurement(rng) for rate in rng.sample(names, rng.randrange(len(names) + 1))}
            for i in range(rng.randrange(4))}


def test_every_family_given_gets_the_verdict_an_exact_reading_of_the_threshold_gives_every_rate():
    """For generated measurements: a verdict for every rate of the threshold and for no other, and the one an exact
    comparison of count/sample with the max rate gives (at the max rate passes, over it is a breach)."""
    rng = random.Random(629)
    threshold = panel_admission.THRESHOLD
    for _ in range(3000):
        measured = _measurements(rng)
        verdicts = panel_admission.judge(measured)
        assert sorted(verdicts) == sorted(measured), measured
        for family, rates in measured.items():
            assert sorted(verdicts[family]) == sorted(RATES), measured
            for rate in RATES:
                m = rates.get(rate)
                if m is None or m.sample is None or m.sample < threshold.min_sample:
                    want = INSUFFICIENT
                else:
                    want = BREACH if Fraction(m.count, m.sample) > Fraction(str(threshold.max_rate[rate])) else PASS
                assert verdicts[family][rate] == want, (family, rate, m)


def _junk(rng: random.Random, depth: int = 0) -> object:
    leaves = [None, True, False, -1, 0, 3, 2.5, "22", "", [1, 30]]
    if depth > 2 or rng.random() < 0.3:
        return rng.choice(leaves)
    keys = ["glm", "count", "sample", "judge_refusal", 7]
    if rng.random() < 0.8:
        return {rng.choice(keys): _junk(rng, depth + 1) for _ in range(rng.randrange(4))}
    return [_junk(rng, depth + 1) for _ in range(rng.randrange(3))]


def test_any_record_reads_back_as_measurements_and_nothing_else():
    """For generated records of any shape: `from_record` raises on none, and gives only measurements whose count is a
    whole number of at least 0 and whose sample is one too or None."""
    rng = random.Random(1214)

    def whole(v: object) -> bool:
        return type(v) is int and v >= 0

    for _ in range(3000):
        record = _junk(rng)
        found = panel_admission.from_record(record)
        assert isinstance(found, dict)
        for rates in found.values():
            for m in rates.values():
                assert isinstance(m, Measurement) and whole(m.count) and (m.sample is None or whole(m.sample)), (record, m)


def test_the_measurements_written_to_a_front_matter_read_back_as_they_were():
    """For generated measurements, through the YAML the calibration report's front matter is."""
    rng = random.Random(2026)
    for _ in range(1000):
        measured = _measurements(rng)
        written = yaml.safe_dump({"admission": panel_admission.to_record(measured)}, sort_keys=False)
        assert panel_admission.from_record(yaml.safe_load(written)["admission"]) == measured


def _config(models: dict[str, str | None], reviewers: list[str], judges: list[str]) -> MaraConfig:
    families = {"a": "anthropic", "d": "deepseek", "g": "glm", "n": "nemotron"}
    specs = [{"name": n, "family": families[n], "provider": "anthropic", "model": "claude-opus-5", "data_residency": "vendor_api_zdr"}
             if url is None else
             {"name": n, "family": families[n], "provider": "openai_compatible", "model": f"{families[n]}-model", "base_url": url,
              "data_residency": "on_prem"} for n, url in models.items()]
    return MaraConfig.model_validate({"models": specs, "roles": {"reviewers": reviewers, "skeptic": "n", "redteam": "d", "judges": judges}})


def test_two_reviewers_on_one_host_are_named_with_the_host():
    cfg = _config({"a": None, "d": "https://gw.internal:8443/deepseek/v1", "g": "https://GW.internal/glm/v1",
                   "n": "https://other.internal/v1"}, reviewers=["a", "d", "g"], judges=["a", "n", "d"])
    assert panel_admission.shared_hosts(cfg) == [panel_admission.SharedHost("reviewer", "gw.internal", ("d", "g"))]


def test_two_judges_on_one_host_are_named_with_the_host():
    cfg = _config({"a": None, "d": "https://gw.internal/deepseek/v1", "g": "https://gw.internal/glm/v1",
                   "n": "https://other.internal/v1"}, reviewers=["a", "d", "n"], judges=["a", "d", "g"])
    assert panel_admission.shared_hosts(cfg) == [panel_admission.SharedHost("judge", "gw.internal", ("d", "g"))]


def test_a_reviewer_and_a_judge_on_one_host_are_not_flagged():
    cfg = _config({"a": None, "d": "https://gw.internal/deepseek/v1", "g": "https://gw.internal/glm/v1",
                   "n": "https://other.internal/v1"}, reviewers=["a", "d", "n"], judges=["a", "g", "n"])
    assert panel_admission.shared_hosts(cfg) == []


def test_models_with_no_base_url_share_no_host():
    """anthropic, bedrock and gemini take no base_url: their vendor endpoints are not the config's to share."""
    cfg = _config({"a": None, "d": "https://d.internal/v1", "g": "https://g.internal/v1", "n": "https://n.internal/v1"},
                  reviewers=["a", "d", "g"], judges=["a", "g", "n"])
    assert panel_admission.shared_hosts(cfg) == []

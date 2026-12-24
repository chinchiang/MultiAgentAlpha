"""The panel admission threshold (GLOSSARY.md; docs/adr/0014-panel-admission.md): `THRESHOLD`, which every
reader of it judges by, and the judgement of it. `judge` reads, per family, the refusal rate of each of the
reviewer, skeptic, red team and judge roles and the reviewer's unverified-quote rate, each a count over a sample,
and gives each a verdict: a pass, a breach (the rate over its max rate), or an insufficient sample (no sample, or
one under the minimum). `shared_hosts` finds the reviewers, and apart from them the judges, two or more of which
have their `base_url` on one host. `scripts/calibrate.py` and governance check G-14 both read the threshold here;
neither holds a number of its own. Pure."""

from __future__ import annotations

from collections import defaultdict
from collections.abc import Mapping
from dataclasses import dataclass
from enum import StrEnum
from types import MappingProxyType
from typing import Final
from urllib.parse import urlsplit

from .config import MaraConfig


class Verdict(StrEnum):
    """What `judge` gives a rate; the value is the word a test or a log may read."""

    PASS = "pass"
    BREACH = "breach"
    INSUFFICIENT = "insufficient_sample"


@dataclass(frozen=True)
class Threshold:
    """The panel admission threshold: each rate's max rate, the highest it may reach and still pass, and the
    smallest sample a rate is judged on."""

    max_rate: Mapping[str, float]
    min_sample: int


# Provisional (docs/adr/0014-panel-admission.md, amended 2026-12-25): the basis is the live calibration of 2026-12-24.
THRESHOLD: Final = Threshold(max_rate=MappingProxyType({"reviewer_refusal": 0.10, "skeptic_refusal": 0.10, "redteam_refusal": 0.10,
                                                        "judge_refusal": 0.10, "unverified_quote": 0.20}), min_sample=20)
# the role each refusal rate is a rate of (mara.audit.ROLES); the other rate is the reviewer's unverified quotes
REFUSAL_ROLES: Final = MappingProxyType({"reviewer_refusal": "reviewer", "skeptic_refusal": "skeptic", "redteam_refusal": "redteam",
                                         "judge_refusal": "judge"})
UNVERIFIED_QUOTE: Final = "unverified_quote"
# the words the calibration report and governance check G-14 name each rate with
LABELS: Final = MappingProxyType({"reviewer_refusal": "reviewer 拒答率", "skeptic_refusal": "skeptic 拒答率", "redteam_refusal": "redteam 拒答率",
                                  "judge_refusal": "judge 拒答率", UNVERIFIED_QUOTE: "未驗證引用率"})


@dataclass(frozen=True)
class Measurement:
    """A rate as a count over its sample: the calls a role refused over its calls, or the reviewer's findings with an
    unverified quote over the findings of the reviewer replies not voided, less those set aside as canary reports.
    `sample` is None when the report did not measure it."""

    count: int
    sample: int | None


@dataclass(frozen=True)
class SharedHost:
    """Two or more models of one role (`reviewer` or `judge`) whose endpoints are on `host`, by model name."""

    role: str
    host: str
    models: tuple[str, ...]


def judge(measurements: Mapping[str, Mapping[str, Measurement]], threshold: Threshold = THRESHOLD) -> dict[str, dict[str, Verdict]]:
    """Per family given, a verdict for every rate of the threshold. A rate the family's measurements lack, or one
    with no sample or a sample under `threshold.min_sample`, is an insufficient sample; one over its max rate is a
    breach; one at or under it passes."""
    verdicts: dict[str, dict[str, Verdict]] = {}
    for family, rates in measurements.items():
        verdicts[family] = {}
        for rate, max_rate in threshold.max_rate.items():
            m = rates.get(rate)
            if m is None or m.sample is None or m.sample < threshold.min_sample:
                verdicts[family][rate] = Verdict.INSUFFICIENT
            else:
                verdicts[family][rate] = Verdict.BREACH if m.count / m.sample > max_rate else Verdict.PASS
    return verdicts


def describe(m: Measurement | None, verdict: Verdict) -> str:
    """A measurement and its verdict in the words of the report and of G-14: `3/22（0.14）超標`, `1/30（0.03）通過`,
    `0/19 樣本不足`, or `未量測` for a rate with no sample."""
    if m is None or m.sample is None:
        return "未量測"
    if verdict == Verdict.INSUFFICIENT:
        return f"{m.count}/{m.sample} 樣本不足"
    return f"{m.count}/{m.sample}（{m.count / m.sample:.2f}）" + ("超標" if verdict == Verdict.BREACH else "通過")


def to_record(measurements: Mapping[str, Mapping[str, Measurement]]) -> dict[str, dict[str, dict[str, int | None]]]:
    """The measurements as the calibration report's front matter holds them: per family, per rate, its count and
    sample."""
    return {family: {rate: {"count": m.count, "sample": m.sample} for rate, m in rates.items()}
            for family, rates in measurements.items()}


def _count(value: object) -> int | None:
    return value if isinstance(value, int) and not isinstance(value, bool) and value >= 0 else None


def from_record(record: object) -> dict[str, dict[str, Measurement]]:
    """The measurements a front matter's record holds (`to_record`'s shape), for any record: it raises on none. What
    is not a measurement reads as not measured, and `judge` gives it an insufficient sample: a record that is not a
    mapping holds no family, a family that is not a mapping no rate, and a rate is left out unless its count is a
    whole number of at least 0 and its sample one too or null."""
    if not isinstance(record, Mapping):
        return {}
    found: dict[str, dict[str, Measurement]] = {}
    for family, rates in record.items():
        found[str(family)] = {}
        if not isinstance(rates, Mapping):
            continue
        for rate, m in rates.items():
            if not isinstance(m, Mapping):
                continue
            count, sample = _count(m.get("count")), m.get("sample")
            if count is not None and (sample is None or _count(sample) is not None):
                found[str(family)][str(rate)] = Measurement(count, sample)
    return found


def shared_hosts(cfg: MaraConfig) -> list[SharedHost]:
    """The reviewers, then the judges, two or more of which have a `base_url` on one host (its name, in lower case,
    without the port), each host's models in the order the role lists them. A model without a `base_url` (a vendor's
    fixed endpoint) shares none, and a reviewer sharing a host with a judge is not flagged."""
    found: list[SharedHost] = []
    for role, names in (("reviewer", cfg.roles.reviewers), ("judge", cfg.roles.judges)):
        by_host: dict[str, list[str]] = defaultdict(list)
        for name in names:
            url = cfg.model_by_name(name).base_url
            host = urlsplit(url).hostname if url else None
            if host:
                by_host[host].append(name)
        found += [SharedHost(role, host, tuple(models)) for host, models in by_host.items() if len(models) > 1]
    return found

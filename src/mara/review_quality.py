"""Partition reviewed content by project and measure gate outcomes on independent labels. Pure except for
read_partitions and the two calibration checks which read local files. Feedback uses the usable decisions of
docs/adr/0002-usable-decisions.md and the claim identity of docs/adr/0011-claim-identity.md. Jury and human
outcomes remain distinct (docs/adr/0003-human-resolution.md). See docs/review-quality.md.
"""

from __future__ import annotations

import math
import random
from collections import Counter
from collections.abc import Iterable
from pathlib import Path
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, TypeAdapter

from . import audit, decisions
from .human_queue import finding_key
from .reviewed_content import ReviewedContent
from .schemas import ReviewReport

Split = Literal["regression", "calibration", "validation", "blind"]


class Case(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True, str_strip_whitespace=True, str_min_length=1)
    sample: str = Field(pattern=r"^[a-zA-Z0-9][a-zA-Z0-9_.-]*$")
    project: str
    split: Split
    target_id: str
    revision: str
    content_hash: str

    def content(self) -> ReviewedContent:
        return ReviewedContent(self.target_id, self.revision, self.content_hash)


class Label(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True, allow_inf_nan=False)
    sample: str
    expected: Literal["pass", "block", "critical"]
    latency_seconds: float | None = Field(default=None, ge=0)
    cost_usd: float | None = Field(default=None, ge=0)
    human_minutes: float | None = Field(default=None, ge=0)


def read_partitions(path: Path) -> dict[str, Case]:
    from .safe_input import loads, read

    return partitions(TypeAdapter(list[Case]).validate_python(loads(read(path, 8 << 20))))


def partitions(entries: list[Case]) -> dict[str, Case]:
    """One project, target or content digest belongs to one split, even when renamed."""
    cases: dict[str, Case] = {}
    seen: dict[tuple[str, str], Split] = {}
    snapshots: set[ReviewedContent] = set()
    for case in entries:
        if case.sample in cases or case.content() in snapshots:
            raise ValueError(f"duplicate sample or snapshot: {case.sample}")
        snapshots.add(case.content())
        for field in ("project", "target_id", "content_hash"):
            key = field, getattr(case, field).casefold()
            if seen.setdefault(key, case.split) != case.split:
                raise ValueError(f"{field} overlaps splits: {case.sample}")
        cases[case.sample] = case
    if not cases:
        raise ValueError("empty partition manifest")
    return cases


def check_calibration(root: Path, samples: list[Path], *, live: bool = False) -> None:
    """With a registered manifest, check the entire selection before the first live sample is sent."""
    from .context.repo_map import build_context

    path = root / "calib/partitions.json"
    if live or path.exists():
        cases = read_partitions(path)
        if live and {s.name for s in samples} != {s for s, c in cases.items() if c.split == "calibration"}:
            raise ValueError("incomplete calibration partition")
        for sample in samples:
            case = cases.get(sample.name)
            if not case or case.split != "calibration" or case.content() != ReviewedContent.of_bundle(build_context(sample)):
                raise ValueError(f"unregistered or non-calibration snapshot: {sample.name}")


def check_reports(root: Path, runs: list[tuple[str, dict, list[dict]]], *, live: bool = False) -> None:
    """Guard standalone calibration too, before it writes any policy evidence or history."""
    path = root / "calib/partitions.json"
    if live or path.exists():
        cases = read_partitions(path)
        if live and {s for s, _, _ in runs} != {s for s, c in cases.items() if c.split == "calibration"}:
            raise ValueError("incomplete calibration partition")
        if live:
            _check_identities([report for _, report, _ in runs])
        for sample, report, _ in runs:
            case = cases.get(sample)
            if not case or case.split != "calibration" or case.content() != ReviewedContent.of_report(report):
                raise ValueError(f"unregistered or non-calibration report: {sample}")


def _check_identities(reports: list[dict]) -> None:
    """Do not pool conflicting family identities or two served versions of the same seat in live calibration."""
    from .bias.diversity import identity_conflicts

    entries = []
    seats: dict[str, set[str]] = {}
    for report in reports:
        manifest = report.get("provider_manifest")
        if not isinstance(manifest, list) or not manifest:
            raise ValueError("missing provider manifest")
        for entry in manifest:
            if not isinstance(entry, dict) or not all(isinstance(entry.get(k), str) and entry[k].strip() for k in ("family", "model", "type")):
                raise ValueError("missing model identity")
            served = entry.get("served_models", [])
            if not isinstance(served, list) or not all(isinstance(name, str) and name.strip() for name in served):
                raise ValueError("invalid served model")
            entries.append(entry)
            seat = entry.get("name", entry["model"])
            if not isinstance(seat, str) or not seat.strip():
                raise ValueError("missing seat")
            seats.setdefault(seat, set()).update(m.casefold() for m in served)
    if identity_conflicts(entries) or any(len(ids) > 1 for ids in seats.values()):
        raise ValueError("conflicting model identities")


def rate(hits: int, total: int) -> dict:
    """Binomial proportion with a two-sided Wilson 95% score interval. No observations means no estimate."""
    if not 0 <= hits <= total:
        raise ValueError("invalid proportion counts")
    result: dict = {"hits": hits, "total": total, "value": None, "wilson95": None}
    if total:
        z = 1.959963984540054
        p = hits / total
        mid = hits + z * z / 2
        half = z * math.sqrt(hits * (1 - p) + z * z / 4)
        result.update(value=p, wilson95=[max(0.0, (mid - half) / (total + z * z)), min(1.0, (mid + half) / (total + z * z))])
    return result


def _feedback(report: ReviewReport, content: ReviewedContent, records: list[decisions.Decision],
              training: decisions.TrainingRequirement) -> Counter[str]:
    selected = decisions.select([d for d in records if d.content == content], content, training)
    counts = Counter(selected.by_reason())
    usable = {d.key: d.decision for d in selected.usable}
    rows = report.consensus_by_id()
    for finding in report.findings:
        outcome = rows[finding.id].jury_outcome
        decision = usable.pop(finding_key(finding, content), None)
        if decision is None:
            counts["unanswered"] += 1
            if outcome == "needs_human":
                counts["required_unanswered"] += 1
        elif outcome == "needs_human":
            counts[f"resolved_{decision}"] += 1
        elif (outcome == "accepted") == (decision == "true_positive"):
            counts["confirmed"] += 1
        else:
            counts["overridden"] += 1
    counts["unmatched"] += len(usable)
    return counts


def _check(report: ReviewReport, case: Case) -> None:
    included = report.coverage.get("included", [])
    if not isinstance(included, list) or any(not isinstance(f, str) or Path(f).name in {"labels.json", "partitions.json"} for f in included):
        raise ValueError("invalid coverage or exposed answer key")
    if report.provider_mode == "live":
        providers = {"anthropic", "bedrock", "gemini", "openai_compatible"}
        if not report.provider_manifest or any(p.get("type") not in providers for p in report.provider_manifest):
            raise ValueError("missing live provider provenance")
    if ReviewedContent.of_report(report.model_dump()) != case.content():
        raise ValueError(f"report snapshot mismatch: {case.sample}")
    ids = {finding.id for finding in report.findings}
    if len(ids) != len(report.findings) or len(ids) != len(report.consensus) or ids != set(report.consensus_by_id()):
        raise ValueError("ambiguous finding or consensus rows")
    for name in audit.INCOMPLETE_COUNTERS + tuple(r.calls for r in audit.ROLES.values()):
        count = report.bias_audit.get(name, 0)
        if type(count) is not int or count < 0:
            raise ValueError("invalid audit count")
    if report.review_status == "complete":
        if "review_incomplete" in report.gate_reasons or report.incomplete_reasons or any(
                audit.read(report.bias_audit, k) for k in audit.INCOMPLETE_COUNTERS):
            raise ValueError("complete review has incomplete signals")
    elif report.gate_passed:
        raise ValueError("incomplete review cannot pass")
    if report.gate_passed == bool(report.gate_reasons):
        raise ValueError("inconsistent gate reasons")
    if any(row.accepted and not finding.quote_verified for finding in report.findings for row in [report.consensus_by_id()[finding.id]]):
        raise ValueError("unverified jury acceptance")


def _gates(counts: Counter[str]) -> dict:
    tp, fp, fn = (counts[key] for key in ("tp", "fp", "fn"))
    denom = 2 * tp + fp + fn
    return {"counts": {k: counts[k] for k in ("tp", "fp", "fn", "tn")}, "precision": rate(tp, tp + fp),
            "recall": rate(tp, tp + fn), "false_block": rate(fp, fp + counts["tn"]),
            "critical_miss": rate(counts["missed"], counts["critical"]), "f1": 2 * tp / denom if denom else None}


def measure(cases: dict[str, Case], split: Split, reports: Iterable[tuple[Label, ReviewReport]],
            records: decisions.Loaded, training: decisions.TrainingRequirement) -> dict:
    """Compare completed gate decisions with separately held review-level labels. Never count incomplete as a correct block."""
    pending = {name for name, case in cases.items() if case.split == split}
    size = len(pending)
    if not size:
        raise ValueError("empty split")
    counts: Counter[str] = Counter()
    feedback: Counter[str] = Counter()
    audit_counts: Counter[str] = Counter()
    reasons: Counter[str] = Counter()
    quotes: Counter[str] = Counter()
    cohorts = set()
    models: dict[str, set[str]] = {}
    by_family: dict[str, Counter[str]] = {}
    samples: dict[str, list[float]] = {"latency_seconds": [], "cost_usd": [], "human_minutes": []}
    for label, report in reports:
        if label.sample not in pending:
            raise ValueError("duplicate or wrong split")
        pending.remove(label.sample)
        case = cases[label.sample]
        _check(report, case)
        version = report.bias_audit.get(audit.Count.EXCHANGE_VERSION)
        if not report.config_hash or type(version) is not int or report.provider_mode not in ("live", "mock"):
            raise ValueError("missing review provenance")
        for provider in report.provider_manifest:
            family = provider.get("family")
            if not isinstance(family, str):
                continue
            by_family.setdefault(family, Counter())
            served = provider.get("served_models", [])
            if not isinstance(served, list) or not all(isinstance(m, str) for m in served):
                raise ValueError("invalid served models")
            models.setdefault(family, set()).update(served)
        for family in {str(p["family"]) for p in report.provider_manifest if isinstance(p.get("family"), str)}:
            for key in ("reviewer_calls", "reviewer_refusals", "judge_calls", "judge_refusals"):
                by_family[family][key] += int(audit.read(report.bias_audit, f"{key}[{family}]"))
        cohorts.add((report.provider_mode, report.config_hash, version, report.review_scope))
        if len(cohorts) != 1:
            raise ValueError("mixed mode, configuration or exchange version")
        if report.execution.get("priced") is True:
            cost = report.execution.get("cost_microusd")
            if type(cost) is not int or cost < 0:
                raise ValueError("invalid exchange cost")
            counts["priced"] += 1
            counts["microusd"] += cost
            counts["priced_complete"] += int(report.review_status == "complete")
            counts["priced_accepted"] += sum(row.accepted for row in report.consensus)
        for name, values in samples.items():
            if (value := getattr(label, name)) is not None:
                values.append(value)
        counts["position_flips"] += int(audit.read(report.bias_audit, audit.Count.POSITION_FLIPS))
        counts["resolved_by_human"] += sum(row.resolved_by_human for row in report.consensus)
        feedback.update(_feedback(report, case.content(), records.decisions, training))
        reasons.update(set(report.incomplete_reasons))
        for role in audit.ROLES.values():
            for name in (role.calls, role.refusals, role.errors, role.truncations, role.invalid):
                audit_counts[name] += int(audit.read(report.bias_audit, name))
        for finding in report.findings:
            for cite in finding.provenance:
                quotes["verified" if cite.verified else cite.verification_issue or "unverified"] += 1
        if report.review_status != "complete":
            counts["incomplete"] += 1
            counts["critical_incomplete"] += int(label.expected == "critical")
            continue
        if label.expected == "critical":
            counts["critical"] += 1
            counts["missed"] += int(report.gate_passed)
        if label.expected == "pass":
            counts["tn" if report.gate_passed else "fp"] += 1
        else:
            counts["fn" if report.gate_passed else "tp"] += 1
    if pending:
        raise ValueError("missing labelled reports")
    mode, config, version, scope = cohorts.pop()
    roles = {name: {"refusals": rate(audit_counts[r.refusals], audit_counts[r.calls]), "errors": audit_counts[r.errors],
                    "truncations": audit_counts[r.truncations], "invalid": audit_counts[r.invalid]} for name, r in audit.ROLES.items()}
    families = {f: {role: rate(c[f"{role}_refusals"], c[f"{role}_calls"]) for role in ("reviewer", "judge")} for f, c in by_family.items()}
    costs = {key: {"observations": len(v), "mean": sum(v) / len(v) if v else None} for key, v in samples.items()}
    latency = sorted(samples["latency_seconds"])
    return {"split": split, "review_scope": scope, "reviews": size, "provider_mode": mode, "config_hash": config,
            "exchange_version": version, "family_refusals": families,
            "multiple_served_models": sorted(f for f, names in models.items() if len(names) > 1),
            "completed_gates": _gates(counts), "critical_incomplete": counts["critical_incomplete"],
            "incomplete": rate(counts["incomplete"], size), "incomplete_reasons": dict(reasons),
            "roles": roles, "citations": dict(quotes), "verified": rate(quotes["verified"], sum(quotes.values())),
            "position_flips": counts["position_flips"], "resolved_by_human": counts["resolved_by_human"],
            "training_problem": bool(training.problem), "feedback": dict(feedback), "invalid_records": len(records.malformed),
            "override": rate(feedback["overridden"], feedback["overridden"] + feedback["confirmed"]),
            "exchange_cost": {"observations": counts["priced"], "microusd": counts["microusd"],
                              "per_complete": counts["microusd"] / counts["priced_complete"] if counts["priced_complete"] else None,
                              "per_accepted": counts["microusd"] / counts["priced_accepted"] if counts["priced_accepted"] else None},
            "measurements": costs, "p95_seconds": latency[math.ceil(0.95 * len(latency)) - 1] if latency else None}


def compare(cases: dict[str, Case], current: list[tuple[Label, ReviewReport]], baseline: list[tuple[Label, ReviewReport]],
            min_projects: int = 10) -> dict:
    """Paired project bootstrap. Each project has one vote. Incomplete reviews never earn a correct gate."""
    from statistics import mean

    if min_projects < 2:
        raise ValueError("at least two projects required")
    old = {label.sample: (label.expected, report) for label, report in baseline}
    if len(old) != len(baseline):
        raise ValueError("duplicate baseline")
    groups: dict[str, list[int]] = {}
    critical_regressions = 0
    cost_deltas = []
    for label, report in current:
        if label.sample not in old:
            raise ValueError("unpaired sample")
        expected, prior = old.pop(label.sample)
        if (report.provider_mode, report.review_scope) != (prior.provider_mode, prior.review_scope):
            raise ValueError("incompatible paired reviews")
        if report.execution.get("priced") is True and prior.execution.get("priced") is True:
            cost_deltas.append(report.execution["cost_microusd"] - prior.execution["cost_microusd"])
        if label.expected != expected:
            raise ValueError("changed label")
        for item in (report, prior):
            _check(item, cases[label.sample])
        correct = report.review_status == "complete" and report.gate_passed == (expected == "pass")
        was_correct = prior.review_status == "complete" and prior.gate_passed == (expected == "pass")
        groups.setdefault(cases[label.sample].project.casefold(), []).append(int(correct) - int(was_correct))
        critical_regressions += int(expected == "critical" and was_correct and not correct)
    if old or not groups:
        raise ValueError("unpaired cohort")
    values = [mean(groups[k]) for k in sorted(groups)]
    n = len(values)
    interval = None
    status = "insufficient_projects"
    if n >= min_projects:
        rng = random.Random(910)
        sample = sorted(sum(rng.choices(values, k=n)) / n for _ in range(2000))
        interval = [sample[49], sample[1949]]
        status = "regression" if interval[1] < 0 else "improvement" if interval[0] > 0 else "inconclusive"
    return {"projects": n, "minimum": min_projects, "correct_completion_delta": mean(values),
            "paired_cost_observations": len(cost_deltas), "mean_cost_delta_microusd": mean(cost_deltas) if cost_deltas else None,
            "bootstrap95": interval, "status": status, "critical_regressions": critical_regressions}

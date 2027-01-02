"""Recompute release gate checks from signed inputs. Reads evidence, local decisions and approved locks."""

from __future__ import annotations

import datetime as dt
import hashlib
import re
from pathlib import Path

import osv_ci
import supply_chain

from mara import decisions, review_quality
from mara.attestation import serving
from mara.safe_input import loads, read
from mara.schemas import ReviewReport
from mara.tools.sarif import scan_complete


def tests(data: dict, expected: int) -> None:
    """Read pytest terminal summaries from non-overlapping jobs named by the approved manifest."""
    jobs = data["jobs"]
    if not isinstance(jobs, dict) or not jobs:
        raise ValueError("missing test logs")
    passed = 0
    for text in jobs.values():
        match = re.fullmatch(r"=*[ ]*(\d+) passed in [\d.]+s(?: \([\d:]+\))?[ =]*", text.strip().splitlines()[-1])
        if not match or not int(match[1]):
            raise ValueError("skipped or failed test job")
        passed += int(match[1])
    if passed != expected:
        raise ValueError("test count mismatch")


def mutations(data: dict, expected: int) -> None:
    import mutate

    cases = data["cases"]
    rows = data["results"]
    if not isinstance(cases, dict) or not isinstance(rows, list) or len(cases) != expected or len(rows) != expected:
        raise ValueError("incomplete mutation inventory")
    pending = dict(cases)
    for row in rows:
        required = pending.pop(row["mutation"], None)
        observed = row.get("by")
        if (row.get("caught") is not True or type(row.get("exit")) is not int or row.get("exit") != 1 or row.get("left") != []
                or not row.get("at") or not required or not observed or not row["error"]
                or mutate.expected_mark(row) or mutate.error_mark(row)
                or not re.fullmatch(re.escape(required) + r"(?:\[.+\])?", observed)):
            raise ValueError("missing or unexpected mutation catch")


def scans(data: dict, ignored: dict) -> None:
    expected = {"runtime": [], **ignored}
    if not isinstance(data, dict) or set(data) != set(expected):
        raise ValueError("missing vulnerability scan")
    for group, allowed in expected.items():
        doc = data[group]
        if not scan_complete(doc) or any(run["tool"]["driver"]["name"].casefold() != "osv-scanner" for run in doc["runs"]):
            raise ValueError("incomplete OSV scan")
        found = {r["id"] for r in osv_ci.summarize(doc)}
        if found != set(allowed):
            raise ValueError("unapproved vulnerability or stale exception")


def wheels(data: dict, root: Path, expected: int) -> None:
    lock = data["lock"]
    if not re.fullmatch(r"dev-requirements(?:-py31[23])?\.txt", lock):
        raise ValueError("unexpected installation lock")
    pins = supply_chain.pins(root / "tools" / lock)
    if set(data["wheels"]) != set(pins) or len(pins) != expected:
        raise ValueError("wheel inventory incomplete")
    for name, row in data["wheels"].items():
        if row["sha256"] not in pins[name][1] or type(row["files"]) is not int or row["files"] <= 0:
            raise ValueError("unapproved wheel")
    inventory = data["files"]
    if not isinstance(inventory, dict) or not inventory or inventory != data["approved_files"] or not all(
            re.fullmatch("[a-f0-9]{64}", value) for value in inventory.values()):
        raise ValueError("installed file drift")


def quality(data: dict, root: Path, cfg, current: dict, seats: dict, human: dict, criteria: dict) -> None:
    cases = review_quality.read_partitions(root / "calib/partitions.json")
    labels = [review_quality.Label.model_validate(entry) for entry in data["labels"]]
    reports = data["reports"]
    if not isinstance(reports, dict) or set(reports) != {label.sample for label in labels}:
        raise ValueError("unpaired blind reports")
    pairs = [(label, ReviewReport.model_validate(reports[label.sample])) for label in labels]
    for _, report in pairs:
        observed = {provider["name"]: provider for provider in report.provider_manifest}
        if len(observed) != len(report.provider_manifest) or set(observed) != set(seats):
            raise ValueError("incomplete provider inventory")
        for name, seat in seats.items():
            provider = observed[name]
            if (provider["model"] != seat["model"] or provider["family"] != seat["family"]
                    or provider["served_models"] != [seat["served"]] or provider.get("error_codes")):
                raise ValueError("unconfirmed provider identity")
        if report.execution.get("identity_conflicts") or report.execution.get("refused"):
            raise ValueError("conflicted or refused review")
        if (report.provider_mode != "live" or report.execution.get("deployments") != current["deployments"]
                or report.execution.get("serving") != seats or report.config_hash != hashlib.sha256(cfg.model_dump_json().encode()).hexdigest()):
            raise ValueError("unbound live evaluation")
    records = decisions.load(root / "calib/decisions")
    training = decisions.TrainingRequirement.from_config(cfg.training, root)
    result = review_quality.measure(cases, "blind", pairs, records, training)
    misses = result["completed_gates"]["critical_miss"]
    if (not misses["total"] or misses["hits"] or result["training_problem"] or result["invalid_records"] or result["incomplete"]["hits"]
            or result["multiple_served_models"] or result["critical_incomplete"]):
        raise ValueError("incomplete quality evidence")
    cost = result["exchange_cost"]
    ceiling = criteria["max_mean_microusd"]
    if (cost["observations"] != result["reviews"] or type(ceiling) is not int or ceiling <= 0
            or cost["microusd"] > ceiling * result["reviews"]):
        raise ValueError("missing usage or blind cost exceeds approval")
    for metric in ("precision", "recall"):
        bound = criteria[metric]
        interval = result["completed_gates"][metric]["wilson95"]
        if type(bound) not in (float, int) or not 0 < bound <= 1 or not interval or interval[0] < bound:
            raise ValueError("blind quality below approved confidence bound")
    if type(criteria["minimum"]) is not int or not 0 < criteria["minimum"] <= result["reviews"]:
        raise ValueError("insufficient blind sample")
    feedback = result["feedback"]
    if human["feedback"] != feedback or any(feedback.get(k) for k in ("required_unanswered", "contradictory", "untrained")):
        raise ValueError("unresolved human review")


def verify_raw(folder: Path, manifest: dict, cfg, current: dict, revision: str, root: Path, now: dt.datetime, ignored: dict) -> None:
    if not re.fullmatch("[0-9a-f]{40}|[0-9a-f]{64}", revision) or manifest["revision"] != revision:
        raise ValueError("candidate revision mismatch")
    if current["config"] != manifest["config"]:
        raise ValueError("candidate configuration mismatch")
    raw, counts = {}, {}
    for name, expected in manifest["evidence"].items():
        payload = read(folder / (name + ".json"), 8 << 20)
        if hashlib.sha256(payload).hexdigest() != expected:
            raise ValueError("changed evidence")
        result = loads(payload)
        observed = dt.datetime.fromisoformat(result["observed"])
        if (not dt.timedelta(0) <= now - observed <= dt.timedelta(days=1) or result["revision"] != revision
                or result["config"] != current["config"]):
            raise ValueError("expired or unrelated evidence")
        data = read(folder / (name + ".raw.json"), 64 << 20)
        if hashlib.sha256(data).hexdigest() != result["raw_sha256"]:
            raise ValueError("raw evidence digest mismatch")
        raw[name] = loads(data)
        counts[name] = result["checked"]
    if set(raw["tests"]["jobs"]) != set(manifest["test_jobs"]) or not manifest["test_jobs"]:
        raise ValueError("unexpected test jobs")
    if raw["mutations"]["cases"] != manifest["mutation_cases"]:
        raise ValueError("unexpected mutation inventory")
    if (counts["quality"] != len(raw["quality"]["labels"]) or counts["serving_identity"] != len(raw["serving_identity"])
            or counts["provenance"] != 1 or counts["vulnerabilities"] != len(ignored) + 2):
        raise ValueError("evidence count mismatch")
    tests(raw["tests"], counts["tests"])
    mutations(raw["mutations"], counts["mutations"])
    audit = raw["vulnerabilities"]
    scans(audit["osv"], ignored)
    scan = audit["trivy"]
    if (audit["trivy_db_sha256"] != manifest["trivy_db_sha256"] or not scan_complete(scan)
            or any(run["tool"]["driver"]["name"].casefold() != "trivy" or run.get("results") != [] for run in scan["runs"])):
        raise ValueError("missing, incomplete or unresolved Trivy scan")
    wheels(raw["sbom"], root, counts["sbom"])
    proof = raw["provenance"]
    if (proof["_type"] != "https://in-toto.io/Statement/v1" or proof["predicateType"] != "https://slsa.dev/provenance/v1"
            or len(proof["subject"]) != 1 or proof["subject"][0]["digest"]["sha256"] != manifest["candidate"]
            or proof["predicate"]["runDetails"]["builder"]["id"] != manifest["builder"] or not manifest["builder"]
            or proof["predicate"]["buildDefinition"]["externalParameters"]["revision"] != revision):
        raise ValueError("invalid build provenance")
    from mara.bias.diversity import identity_conflicts

    seats = serving(cfg, current["deployments"], now)
    panel = [dict(row, type="live", served_models=[row["served"]]) for row in seats.values()]
    if identity_conflicts(panel):
        raise ValueError("conflicting live identities")
    if not seats or raw["serving_identity"] != seats:
        raise ValueError("serving identity mismatch")
    quality(raw["quality"], root, cfg, current, seats, raw["human_review"], manifest["criteria"])

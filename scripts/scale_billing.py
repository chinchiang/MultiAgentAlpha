"""Reconcile a published live scale review with a normalized USD statement offline. Never contacts a model."""
from __future__ import annotations

import argparse
import hashlib
import json
import sys
from decimal import Decimal
from pathlib import Path
from typing import Annotated, Literal

from pydantic import BaseModel, ConfigDict, Field

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "scripts"), str(ROOT / "src")]

import review_gate  # noqa: E402
import scale_review  # noqa: E402

from mara import audit  # noqa: E402
from mara.config import MaraConfig, load_config  # noqa: E402
from mara.report.publication import read_publication  # noqa: E402
from mara.schemas import ReviewReport  # noqa: E402
from mara.workspace import Workspace  # noqa: E402

CORPUS = "513dcb8a925985d28bffe9668039cd7413b08850c5d12a317da767381f0b1cd1"
Amount = Annotated[str, Field(pattern=r"^(0|[1-9][0-9]{0,9})(\.[0-9]{1,9})?$")]


class Strict(BaseModel):
    model_config = ConfigDict(strict=True, extra="forbid")


class Charge(Strict):
    reference: str = Field(pattern=r"^\S{1,180}$")
    model: str
    category: Literal["review", "discarded", "transport_retry"]
    requests: int = Field(gt=0)
    usd: Amount


class Statement(Strict):
    currency: Literal["USD"]
    publication: str = Field(min_length=1)
    report_sha256: str = Field(pattern="^[0-9a-f]{64}$")
    source_sha256: str = Field(pattern="^[0-9a-f]{64}$")
    charges: list[Charge] = Field(min_length=1, max_length=100000)
    total_usd: Amount


def expected(report: ReviewReport, cfg: MaraConfig) -> dict[str, int]:
    if report.provider_mode != "live" or report.review_scope != "full":
        raise ValueError("full live review required")
    review_gate.verify_roster(report, cfg)
    if report.config_hash != hashlib.sha256(cfg.model_dump_json().encode()).hexdigest():
        raise ValueError("configuration mismatch")
    coverage = report.coverage
    if (coverage["complete"] is not True or coverage["omitted"] or coverage["content_hash"] != CORPUS
            or len(coverage["included"]) != 1000 or set(coverage["included"]) != {f"entry{i}.py" for i in range(1000)}):
        raise ValueError("expected complete million-line corpus")
    counts = report.bias_audit
    if counts.get("exchanges_refused_at_limit") or audit.failed_calls(report.model_dump()):
        raise ValueError("unresolved provider failures or exchange limit")
    models = {m.family.value: m for m in cfg.models}
    if len(models) != len(cfg.models):
        raise ValueError("ambiguous family billing")
    batches = counts.get("context_calls", 0)
    if type(batches) is not int or batches < 84 or not cfg.roles.context or not cfg.dimensions:
        raise ValueError("missing scale context calls")
    if counts.get(f"context_calls[{cfg.model_by_name(cfg.roles.context).family.value}]") != batches:
        raise ValueError("unexpected context model")
    result = {}
    for role in audit.ROLES.values():
        for key in (role.calls, role.retries):
            if not key:
                continue
            total = 0
            for family, spec in models.items():
                count = counts.get(f"{key}[{family}]", 0)
                if type(count) is not int or count < 0:
                    raise ValueError("invalid request count")
                if key == "reviewer_calls" and spec.name in cfg.roles.reviewers and count != batches * len(cfg.dimensions):
                    raise ValueError("missing reviewer calls")
                if count:
                    result[spec.name] = result.get(spec.name, 0) + count
                    total += count
            if type(counts.get(key, 0)) is not int or total != counts.get(key, 0):
                raise ValueError("inconsistent request audit")
    return result


def reconcile(bill: Statement, calls: dict[str, int]) -> dict:
    seen = set()
    matched = dict.fromkeys(calls, 0)
    totals = dict.fromkeys(("review", "discarded", "transport_retry"), Decimal(0))
    requests = dict.fromkeys(totals, 0)
    for row in bill.charges:
        if row.reference in seen or row.model not in calls:
            raise ValueError("duplicate reference or unknown model")
        seen.add(row.reference)
        if row.category == "review":
            matched[row.model] += row.requests
        totals[row.category] += Decimal(row.usd)
        requests[row.category] += row.requests
    if matched != calls:
        raise ValueError("statement does not match audited exchanges")
    if sum(totals.values()) != Decimal(bill.total_usd):
        raise ValueError("statement total mismatch")
    return {"publication": bill.publication, "requests": requests, "usd_by_category": {k: str(v) for k, v in totals.items()},
            "actual_usd": bill.total_usd, "source": "operator-supplied statement", "report_sha256": bill.report_sha256}


def check(out: Path, cfg: MaraConfig, bill: Statement, source: Path) -> dict:
    publication = read_publication(out)
    if not publication or publication.id != bill.publication:
        raise ValueError("missing or different publication")
    raw = (out / "report.json").read_bytes()
    if hashlib.sha256(raw).hexdigest() != bill.report_sha256 or read_publication(out) != publication:
        raise ValueError("report mismatch")
    if not source.stat().st_size or review_gate.mlbom.sha256_file(source) != bill.source_sha256:
        raise ValueError("billing source mismatch")
    report = ReviewReport.model_validate_json(raw, strict=True)
    return reconcile(bill, expected(report, cfg))


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="action", required=True)
    commands.add_parser("prepare").add_argument("target", type=Path)
    verify = commands.add_parser("check")
    for option in ("out", "config", "bill", "source"):
        verify.add_argument("--" + option, type=Path, required=True)
    args = parser.parse_args()
    if args.action == "prepare":
        scale_review.corpus(args.target, 1000)
        return
    cfg = load_config(args.config, Workspace.from_env())
    bill = Statement.model_validate_json(args.bill.read_bytes())
    print(json.dumps(check(args.out, cfg, bill, args.source), sort_keys=True))


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, KeyError, TypeError, AttributeError) as exc:
        sys.exit(f"scale billing validation failed ({type(exc).__name__})")

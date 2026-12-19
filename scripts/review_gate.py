"""Check a seeded fixture's expected block or enforce a full production review."""
from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import json
import os
import subprocess
import sys
import uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "src"), str(ROOT / "scripts")]

import approval  # noqa: E402
import governance_check as governance  # noqa: E402
import ignore_expiry  # noqa: E402
import ml_bom  # noqa: E402
import supply_bom  # noqa: E402
import supply_signature  # noqa: E402

from mara import audit, invocation, mlbom, process_group  # noqa: E402
from mara.config import MaraConfig  # noqa: E402
from mara.context.repo_map import check_increment_tree, repo_prefix  # noqa: E402
from mara.govdocs import rollout_status  # noqa: E402
from mara.invocation import EXIT_GATE, EXIT_PSIRT, ProviderMode, ReviewInvocation  # noqa: E402
from mara.report.publication import read_publication  # noqa: E402
from mara.report.sarif_out import to_sarif  # noqa: E402
from mara.review_status import GatePolicy, blocking_reasons  # noqa: E402
from mara.schemas import DIMENSIONS, ReviewReport  # noqa: E402
from mara.scoring.dimension_score import score_dimension  # noqa: E402
from mara.scoring.outcome import OutcomePolicy  # noqa: E402
from mara.tools.evidence import is_alert, required_tools  # noqa: E402
from mara.workspace import Workspace  # noqa: E402


def baseline(cfg: MaraConfig) -> list[str]:
    gate = cfg.gate
    checks = {
        "live providers": all(m.provider != "mock" for m in cfg.models),
        "blocking rollout": cfg.rollout.phase == "blocking",
        "full panel": sorted(cfg.dimensions) == sorted(DIMENSIONS) and cfg.roles.context,
        "blocking tiers": {"A", "B"} <= set(gate.block_on_tiers),
        "blocking severity": {"High", "Critical"} <= set(gate.block_on_severity),
        "score floors": gate.accept_threshold >= .6 and gate.human_threshold_alpha >= .4 and gate.min_dimension_score >= 60,
        "independence": gate.min_independent_judges >= 2 and gate.self_judge_discount <= .5,
        "human decisions": cfg.human_queue.enabled and cfg.training.require_trained_adjudicator and not gate.unsupervised_reject_allowed,
        "source egress": not cfg.allow_source_code_to_non_on_prem,
        "signed inventory": not mlbom.self_hosted_models(cfg) or (cfg.ml_bom.required and cfg.ml_bom.require_signature),
    }
    return [name for name, ok in checks.items() if not ok]


def release_evidence(root: Path, cfg: MaraConfig, now: dt.datetime) -> list[str]:
    """Trust the operator's independent, read-only registry outside the review workspace."""
    import tomllib

    registry = Path(os.environ.get("MARA_APPROVAL_REGISTRY", ""))
    if not registry.is_absolute() or registry.resolve().is_relative_to(root.resolve()) or not registry.is_file():
        return ["external approval registry missing"]
    records = tomllib.loads(registry.read_text(encoding="utf-8"))
    owners = tomllib.loads((root / "tools/exception-owners.toml").read_text(encoding="utf-8"))
    errors = []
    for name in ("semgrep", "cyberseceval", "model-eval"):
        if not ignore_expiry.osv_entries(root / f"tools/osv-{name}.toml"):
            continue
        entry = records.get(name, {})
        expiry = entry.get("expires")
        if (entry.get("active") is not True or type(expiry) is not dt.date or expiry <= now.date()
                or any(not owners[name][k].strip() or entry.get(k) != owners[name][k] for k in ("owner", "approval", "sha256"))):
            errors.append(f"{name}: missing, revoked or expired independent approval")
    path = root / cfg.human_queue.backlog_file
    try:
        data = json.loads(path.read_bytes())
    except (OSError, ValueError):
        data = {}
    repo = records.get("tickets", {}).get("repo", "")
    when = governance.aware_time(data.get("updated_at")) if isinstance(data, dict) else None
    pilot = governance._sync_record(root)
    if (not when or not dt.timedelta() <= now - when <= dt.timedelta(hours=24)
            or not governance.REPO_NAME.fullmatch(repo) or data.get("repo") != repo or data.get("source") != "github_issues"
            or data.get("label") != cfg.human_queue.label or type(data.get("open")) is not int or data["open"] < 0
            or type(data.get("unrecorded")) is not int or data["unrecorded"] != 0
            or (pilot is not None and (not isinstance(pilot, dict) or pilot["repo"] != repo or pilot["exit"] != 0
                                       or not when <= governance.aware_time(pilot["at"]) <= now))):
        errors.append("ticket sync missing, stale, failed or from another source")
    return errors


def preflight(cfg: MaraConfig, workspace: Workspace, config: Path) -> None:
    root = workspace.root
    now = dt.datetime.now(dt.UTC)
    today = now.date()
    errors = baseline(cfg) + list(rollout_status(cfg, root, today).problems)
    for result in governance.run_all(root, config, today, workspace):
        if result.id != "G-14" and result.status != governance.PASS:
            errors.append(result.id + " " + result.status)
    if supply_bom.inventory(root) != json.loads((root / "sbom/tools.cdx.json").read_bytes()):
        errors.append("dependency inventory drift")
    errors.extend(release_evidence(root, cfg, now))
    if os.getenv("MARA_SEMGREP_CONFIG"):
        errors.append("tool installation or rule override")
    errors.extend(ignore_expiry.review(root, today, require_approval=True))
    if errors:
        raise ValueError(", ".join(errors))
    if cfg.ml_bom.require_signature:
        ml_bom.check_verifier(workspace)
        ok, reason = mlbom.verify_signature(cfg, root)
        if not ok:
            raise ValueError(reason)


def published(inv: ReviewInvocation, cfg: MaraConfig) -> ReviewReport:
    record = read_publication(inv.out)
    if not record or record.id != inv.publication_id:
        raise ValueError("missing, changed or stale publication")
    report = ReviewReport.model_validate_json((inv.out / "report.json").read_bytes(), strict=True)
    if (report.provider_mode != inv.provider or report.review_scope != ("incremental" if inv.base else "full")
            or report.target != str(inv.target.resolve()) or report.rollout_phase != cfg.rollout.phase
            or report.config_hash != hashlib.sha256(cfg.model_dump_json().encode()).hexdigest()
            or json.loads((inv.out / "report.sarif").read_bytes()) != to_sarif(report)
            or read_publication(inv.out) != record):
        raise ValueError("report does not match invocation or SARIF")
    return report


def verify_roster(report: ReviewReport, cfg: MaraConfig) -> None:
    expected = sorted((m.name, m.provider, m.family.value, m.model) for m in cfg.models)
    actual = sorted((p["name"], p["type"], p["family"], p["model"]) for p in report.provider_manifest)
    if actual != expected or any(p["type"] == "mock" or p["error_codes"] != {} for p in report.provider_manifest):
        raise ValueError("provider manifest mismatch or failed calls")


def verify_panel(report: ReviewReport, cfg: MaraConfig) -> None:
    verify_roster(report, cfg)
    counts = report.bias_audit
    by_family = audit.by_family(counts)
    n = len(cfg.dimensions)
    if (any(type(counts.get(k)) is not int or counts[k] != 0 for k in audit.INCOMPLETE_COUNTERS) or counts["context_calls"] < 1
            or counts["reviewer_calls"] < n * len(cfg.roles.reviewers)
            or any(by_family[m.family.value]["reviewer_calls"] < n for m in cfg.models if m.name in cfg.roles.reviewers)):
        raise ValueError("incomplete panel")


def verify_release(report: ReviewReport, cfg: MaraConfig, commit: str) -> None:
    coverage = report.coverage
    if (baseline(cfg) or report.provider_mode != "live" or report.review_scope != "full" or report.rollout_phase != "blocking"
            or coverage["commit"] != commit or coverage["complete"] is not True or not coverage["included"] or coverage["omitted"]
            or not report.revision or report.revision != coverage["revision"]):
        raise ValueError("incomplete coverage or incorrect release")
    if (report.review_status != "complete" or not report.gate_passed or report.gate_enforced is not False
            or report.gate_reasons or report.incomplete_reasons or report.human_queue):
        raise ValueError("gate or human review unresolved")
    verify_panel(report, cfg)
    if cfg.ml_bom.require_signature and report.ml_bom_signature != "verified":
        raise ValueError("missing signature verification")
    for model in mlbom.self_hosted_models(cfg):
        entry = report.ml_bom[model.name]
        if entry.model_id != model.model or entry.status != mlbom.STATUS_COMPLETE:
            raise ValueError("incomplete ML-BOM")
    if (not required_tools(cfg.dimensions) <= {t["tool"] for t in report.tool_health}
            or any(t["ran"] is not True or not t["note"].startswith("pinned") for t in report.tool_health)
            or any(is_alert(t["level"]) and not t.get("triage") for t in report.tool_results)):
        raise ValueError("missing tool or unresolved alert")
    rows = report.consensus_by_id()
    if (len(rows) != len(report.consensus) or len(rows) != len(report.findings) or set(rows) != {f.id for f in report.findings}
            or any(c.blocking_reason or c.final_outcome == "needs_human"
                   or (c.final_outcome in ("dropped", "rejected") and not c.resolved_by_human) for c in rows.values())):
        raise ValueError("unresolved findings")
    dims = report.dimensions
    if (sorted(d.dimension for d in dims) != sorted(cfg.dimensions)
            or any(d.score < cfg.gate.min_dimension_score or
                   d != score_dimension(d.dimension, report.findings, rows, bool(required_tools([d.dimension]))) for d in dims)
            or report.overall_score != round(sum(d.score for d in dims) / len(dims), 1)):
        raise ValueError("invalid dimension scores")
    policy = OutcomePolicy.from_config(cfg, alpha_threshold=cfg.gate.human_threshold_alpha, exclude_tier_c=False)
    if blocking_reasons(report.consensus, policy, GatePolicy.from_config(cfg)):
        raise ValueError("blocking consensus")


def decide(report: ReviewReport, code: int, cfg: MaraConfig, commit: str | None) -> int:
    if code == EXIT_PSIRT:
        return code
    if commit is None:
        if (code or report.provider_mode != "mock" or report.gate_passed or report.gate_enforced is not False
                or report.review_status != "incomplete" or report.overall_score is not None
                or report.gate_reasons != ["review_incomplete", "blocking_tier_and_severity"]
                or report.incomplete_reasons != ["reviewer_refusals", "unresolved_human_review", "unresolved_tool_findings"]):
            raise ValueError("unexpected fixture outcome")
        return 0
    if code == EXIT_GATE and report.gate_enforced and not report.gate_passed:
        return code
    if code:
        raise ValueError("review failed")
    verify_release(report, cfg, commit)
    return 0


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    sub = ap.add_subparsers(dest="mode", required=True)
    fixture = sub.add_parser("fixture")
    fixture.add_argument("--base")
    fixture.add_argument("--out", type=Path, required=True)
    for mode in ("production", "preflight"):
        prod = sub.add_parser(mode)
        prod.add_argument("--config", type=Path, required=True)
        prod.add_argument("--target", type=Path, required=True)
        prod.add_argument("--commit", required=True)
        prod.add_argument("--out", type=Path, required=True)
    args = ap.parse_args()
    live = args.mode in ("production", "preflight")
    workspace = Workspace.from_env()
    inv = ReviewInvocation(target=args.target.resolve() if live else ROOT / "fixtures/vuln-sample",
                           config=args.config.resolve() if live else ROOT / "config/mara.mock.yaml",
                           provider=ProviderMode.live if live else ProviderMode.mock, out=args.out.resolve(),
                           sarif_dir=None if live else ROOT / "fixtures/vuln-sample-sarif", base=None if live else args.base,
                           fail_on_gate=live, publication_id=uuid.uuid4().hex)
    try:
        cfg = invocation.load(invocation.check_paths(inv, workspace.root), inv.provider, workspace)
        if live:
            if repo_prefix(inv.target) != "":
                raise ValueError("production requires repository root")
            check_increment_tree(inv.target, head=args.commit)
            approval.current(workspace.root, args.commit, inv.config)
            registry = Path(os.environ["MARA_APPROVAL_REGISTRY"])
            supply_signature.verify(workspace.root, registry)
            preflight(cfg, workspace, args.config)
            if args.mode == "preflight":
                check_increment_tree(inv.target, head=args.commit)
                approval.current(workspace.root, args.commit, inv.config)
                print(json.dumps({"commit": args.commit, "preflight": "passed", "reviewed": False, "promoted": False}))
                return 0
        inv.out.mkdir(parents=True, exist_ok=False)
        cmd = [sys.executable, "-m", "mara", *invocation.review_args(inv)]
        result = process_group.run_child(cmd, env={**os.environ, "PYTHONPATH": str(ROOT / "src")})
        if live:
            check_increment_tree(inv.target, head=args.commit)
            approval.current(workspace.root, args.commit, inv.config)
        code = decide(published(inv, cfg), result.returncode, cfg, args.commit if live else None)
        if live and code == 0:
            receipt = {"commit": args.commit, "approval_sha256": os.environ["MARA_APPROVAL_SHA256"],
                       "run": os.environ["GITHUB_RUN_ID"], "attempt": os.environ["GITHUB_RUN_ATTEMPT"],
                       "report_sha256": mlbom.sha256_file(inv.out / "report.json"), "publication_id": inv.publication_id}
            with (inv.out / "approval-receipt.json").open("x", encoding="utf-8") as handle:
                json.dump(receipt, handle, sort_keys=True)
        return code
    except (OSError, ValueError, KeyError, TypeError, AttributeError, subprocess.SubprocessError) as exc:
        print(f"review gate: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())

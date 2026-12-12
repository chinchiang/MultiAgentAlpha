"""G-12: hand accepted tier-A Critical findings on a shipped product to the PSIRT (EU CRA Article 14).

The pipeline sends an internal hand-off, not a legal notification. Review timestamps anchor
only internal service targets. Legal deadlines require explicit PSIRT-confirmed awareness and
the event-specific remediation/notification timestamp. Payloads are always written to
out/psirt-notifications.json; sending requires --notify-psirt and a bearer token from the
environment. False positives are bounded by policy P6: only tier A/B and Critical/High may notify.
"""

from __future__ import annotations

import datetime as dt
import json
import os
from pathlib import Path

import httpx

from ..config import MaraConfig
from ..psirt_ledger import (
    already_sent,
    closed_at,
    dedupe_key,
    line_dedupe_key,
    load_ledger,
    migrate_key,
    now_utc,
    record_attempt,
    save_ledger,
)
from ..schemas import ReviewReport

SCHEMA = "mara-psirt/2"


def select_psirt_findings(report: ReviewReport, cfg: MaraConfig) -> list[tuple]:
    ps = cfg.psirt
    if not (ps.enabled and ps.shipped):
        return []
    cons = report.consensus_by_id()
    red = report.redteam_by_id()
    out = []
    for f in report.findings:
        c = cons.get(f.id)
        # the final outcome: a human-confirmed finding starts the clock too (docs/adr/0003-human-resolution.md)
        if c and c.final_outcome == "accepted" and c.tier.value in ps.trigger_tiers and c.gate_severity in ps.trigger_severities:
            out.append((f, c, red.get(f.id)))
    return out


def legal_deadlines(event: dict | None) -> dict:
    """Compute only from PSIRT-confirmed events; never infer awareness from a review time.

    ENISA SRP FAQ #7: https://www.enisa.europa.eu/topics/product-security/single-reporting-platform-srp/frequently-asked-questions
    """
    if not event:
        return {}
    if not isinstance(event.get("confirmed_by"), str) or not event["confirmed_by"].strip():
        raise ValueError("a PSIRT confirmer is required")
    kind = event.get("event_type")
    if kind not in {"actively_exploited_vulnerability", "severe_incident"}:
        raise ValueError("a confirmed CRA event type is required")
    def timestamp(key):
        if not event.get(key):
            return None
        value = dt.datetime.fromisoformat(event[key].replace("Z", "+00:00"))
        if value.tzinfo is None:
            raise ValueError("CRA timestamps require an explicit timezone")
        return value
    awareness = timestamp("awareness_at")
    if awareness is None:
        raise ValueError("a PSIRT-confirmed awareness timestamp is required")
    deadlines = {"early_warning_by": (awareness + dt.timedelta(hours=24)).isoformat(),
                 "notification_by": (awareness + dt.timedelta(hours=72)).isoformat()}
    if kind == "actively_exploited_vulnerability":
        anchor = timestamp("remediation_available_at")
        if anchor:
            deadlines["final_report_by"] = (anchor + dt.timedelta(days=14)).isoformat()
    else:
        anchor = timestamp("notification_at")
        if anchor:
            import calendar
            year, month = (anchor.year + 1, 1) if anchor.month == 12 else (anchor.year, anchor.month + 1)
            deadlines["final_report_by"] = anchor.replace(year=year, month=month,
                day=min(anchor.day, calendar.monthrange(year, month)[1])).isoformat()
    return deadlines


def build_notifications(report: ReviewReport, cfg: MaraConfig, now: dt.datetime | None = None, *, event: dict | None = None) -> list[dict]:
    ps = cfg.psirt
    deadlines = legal_deadlines(event)
    detected = now or dt.datetime.fromisoformat(report.generated_at)
    if detected.tzinfo is None:
        detected = detected.replace(tzinfo=dt.UTC)
    internal_sla = {
        "early_warning_by": (detected + dt.timedelta(hours=ps.early_warning_hours)).isoformat(timespec="seconds"),
        "notification_by": (detected + dt.timedelta(hours=ps.notification_hours)).isoformat(timespec="seconds"),
        "final_report_by": (detected + dt.timedelta(days=ps.final_report_days)).isoformat(timespec="seconds"),
    }
    payloads = []
    for f, c, rt in select_psirt_findings(report, cfg):
        p = f.provenance[0]
        payloads.append({
            "schema": SCHEMA,
            "regulation": "EU CRA (Regulation (EU) 2024/2847) Article 14",
            "stage": "internal_handoff",
            "clock_kind": "psirt_confirmed_event" if deadlines else "unconfirmed",
            "incident_event": event or {},
            "internal_sla": internal_sla,
            "product": ps.product,
            "target": report.target,
            "target_id": report.target_id or report.target,
            "detected_at": detected.isoformat(timespec="seconds"),
            "deadlines": deadlines,
            # target_id (repository + path below its top level), not the checkout path: every CI runner and
            # clone of one repository must produce the same key, or the ledger and the receiver re-notify
            "dedupe_key": dedupe_key(ps.product, report.target_id or report.target, p.file, f.cwe, p.quote),
            "finding_id": f.id,
            "title": f.title,
            "dimension": f.dimension,
            "cwe": f.cwe,
            "standard_refs": list(f.standard_refs),
            "location": {"file": p.file, "line": p.line, "quote": p.quote[:200]},
            "cvss4": {"vector": f.cvss4_vector, "score": c.cvss4_score, "severity": c.cvss4_severity},
            "evidence_tier": c.tier.value,
            "ssvc": c.ssvc_decision,
            "reachability": f.reachability,
            "exploitable": rt.exploitable if rt else "unknown",
            "preconditions": rt.preconditions if rt else "",
            "families_agreeing": [x.value for x in c.families_agreeing],
            "tool_corroborated": c.tool_corroborated,
            "consensus": c.weighted_score,
            "note": ("Automated hand-off from the MARA review; whether the vulnerability is actively exploited "
                     "(the Article 14 trigger) is the PSIRT's determination."),
        })
    return payloads


def write_psirt(payloads: list[dict], path: Path) -> None:
    path.write_text(json.dumps(payloads, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")


def send_psirt(payloads: list[dict], cfg: MaraConfig, *, client: httpx.Client | None = None, timeout: float = 30.0,
               ledger_path: Path | str | None = None, resend: bool = False, now: dt.datetime | None = None) -> list[dict]:
    """POST each payload as JSON with a bearer token from the environment. Returns per-payload status.

    With a ledger, a finding whose internal hand-off was delivered, or whose item the PSIRT closed, is
    skipped (result `skipped: True`) unless resend=True, every attempt is recorded, and the request carries `Idempotency-Key: <dedupe_key>`
    so the receiver can dedupe too."""
    ps = cfg.psirt
    token = os.environ.get(ps.token_env, "")
    if not token:
        raise RuntimeError(f"PSIRT token environment variable {ps.token_env} is not set; refusing to send")
    ledger = load_ledger(ledger_path) if ledger_path else None
    if ledger is not None:
        # the key moved twice: v0.4.10 from the checkout path to the target identity, v0.5.3 from file:line to the
        # file and evidence quote. An item the ledger still holds under an old key moves to the new one (history,
        # stages and the delivered hand-off with it), so the finding is neither sent again nor split in two
        for payload in payloads:
            loc = payload.get("location") or {}
            for target in (payload.get("target", ""), payload.get("target_id") or payload.get("target", "")):
                legacy = line_dedupe_key(payload.get("product", ""), target, loc.get("file", ""), loc.get("line", 0), payload.get("cwe", ""))
                migrate_key(ledger, legacy, payload.get("dedupe_key", ""))
    own = client is None
    # Explicit transport disables HTTP_PROXY/HTTPS_PROXY/ALL_PROXY (an in-country PSIRT webhook must not divert
    # through an external proxy, policy P9) while keeping SSL_CERT_FILE/SSL_CERT_DIR for internal CAs.
    client = client or httpx.Client(timeout=timeout, transport=httpx.HTTPTransport())
    results = []
    try:
        for payload in payloads:
            key = payload.get("dedupe_key", "")
            if ledger is not None and not resend and (closed := closed_at(ledger, key)):
                # before the delivery check: an item closed without a delivered hand-off (every attempt
                # failed) is closed all the same, and record_attempt would never reopen it
                results.append({"finding_id": payload["finding_id"], "dedupe_key": key, "skipped": True, "ok": True, "status_code": None,
                                "reason": f"closed by the PSIRT {closed['at']}: {closed['reason']}"})
                continue
            if ledger is not None and not resend and (sent := already_sent(ledger, key)):
                results.append({"finding_id": payload["finding_id"], "dedupe_key": key, "skipped": True, "ok": True, "status_code": None,
                                "reason": f"internal hand-off already delivered {sent}"})
                continue
            headers = {"Authorization": f"Bearer {token}", "Content-Type": "application/json"}
            if key:
                headers["Idempotency-Key"] = key
            try:
                r = client.post(ps.webhook_url, json=payload, headers=headers)
            except httpx.HTTPError:
                # one unreachable send must neither abort the payloads after it nor go unrecorded; the
                # message is not kept (it may echo the URL), only a sanitised code
                results.append({"finding_id": payload["finding_id"], "dedupe_key": key, "skipped": False, "status_code": None,
                                "ok": False, "error": "connection_failed"})
                if ledger is not None:
                    record_attempt(ledger, payload, None, False, now or now_utc(), error="connection_failed")
                continue
            results.append({"finding_id": payload["finding_id"], "dedupe_key": key, "skipped": False, "status_code": r.status_code,
                            "ok": r.is_success})
            if ledger is not None:
                record_attempt(ledger, payload, r.status_code, r.is_success, now or now_utc())
    finally:
        if own:
            client.close()
        if ledger is not None and ledger_path:
            save_ledger(ledger, ledger_path)
    return results

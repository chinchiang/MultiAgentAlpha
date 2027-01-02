"""Family diversity (GLOSSARY.md: co-reporting family, finder corroboration, ballot round): which families are not independent of a
finding, which model a skeptic or red team call goes to so that it is independent of the finding where one is, and the
agreement between judge families (docs/adr/0005-jury-outcome.md, docs/adr/0011-claim-identity.md). Pure."""

from __future__ import annotations

from itertools import combinations

from ..config import MaraConfig, ModelSpec
from ..schemas import Finding, JudgeVote, ModelFamily


def identity_conflicts(manifest: list[dict]) -> set[str]:
    """Live families sharing a configured or served model, or seeing multiple versions on one seat."""
    import unicodedata

    def canonical(name: str) -> str:
        return "".join(c for c in unicodedata.normalize("NFKC", name) if unicodedata.category(c) != "Cf").strip().casefold()

    owners: dict[str, set[str]] = {}
    conflicts: set[str] = set()
    for entry in manifest:
        if entry.get("type") == "mock":
            continue
        family = entry["family"]
        served = {canonical(name) for name in entry.get("served_models", []) if name.strip()}
        configured = canonical(entry["model"])
        for field in ("deployment", "weights"):
            if entry.get(field):
                owners.setdefault(field + ":" + canonical(entry[field]), set()).add(family)
        host = entry.get("host") if not (entry.get("deployment") and entry.get("weights")) else None
        if host:
            owners.setdefault("host:" + host.lower().rstrip("."), set()).add(family)
        if entry.get("identity_missing") or "" in served or len(served) > 1 or not configured:
            conflicts.add(family)
        for name in served | {configured}:
            owners.setdefault(name, set()).add(family)
    for families in owners.values():
        if len(families) > 1:
            conflicts.update(families)
    return conflicts


def not_independent_of(findings: list[Finding]) -> dict[str, set[ModelFamily]]:
    """The families not independent of each finding, by finding id: its `finder_families` and its
    `co_reporter_families`, which the reviewer round fills (mara.reviewer_round; docs/adr/0011-claim-identity.md). Who
    judges a finding reads these; how many families support it reads `finder_families` alone. A finding without finders
    raises ValueError: judged as found by no family, every family would count as independent of it."""
    unfound = [f.id for f in findings if not f.finder_families]
    if unfound:
        raise ValueError(f"finding(s) without finder_families: {', '.join(unfound)} (the reviewer round fills them)")
    return {f.id: set(f.finder_families) | set(f.co_reporter_families) for f in findings}


def pick_independent(cfg: MaraConfig, preferred: str, not_independent: set[ModelFamily]) -> tuple[ModelSpec, bool]:
    """An L3 model (skeptic, red team) from a family outside `not_independent`, the families not independent of the
    finding (`not_independent_of`): anti self-preference.

    Tries the preferred role, then the judges, then the reviewers. When every configured family is among them, returns
    the preferred model and False so the caller can audit it; such a finding has no independent judge either and is
    left to a human by the quorum rule.
    """
    for name in [preferred] + cfg.roles.judges + cfg.roles.reviewers:
        m = cfg.model_by_name(name)
        if m.family not in not_independent:
            return m, True
    return cfg.model_by_name(preferred), False


def pairwise_family_agreement(votes: list[JudgeVote]) -> dict[str, float]:
    """Fraction of findings on which each pair of judge families gave the same verdict.

    High pairwise agreement between two families on *errors* is the signal that
    their votes should be discounted (correlated-error problem); this is the raw
    input for that calibration step.
    """
    by_family: dict[ModelFamily, dict[str, str]] = {}
    for v in votes:
        by_family.setdefault(v.judge_family, {})[(v.finding_id, v.pass_id).__repr__()] = v.verdict
    out: dict[str, float] = {}
    for a, b in combinations(sorted(by_family, key=lambda f: f.value), 2):
        common = set(by_family[a]) & set(by_family[b])
        if not common:
            continue
        same = sum(1 for k in common if by_family[a][k] == by_family[b][k])
        out[f"{a.value}~{b.value}"] = round(same / len(common), 3)
    return out

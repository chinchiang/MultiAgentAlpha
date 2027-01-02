"""First-calibration analysis (Appendix E, prompt 4).

Reads calib-out/<sample>/report.json produced by `mara review` together with
calib/samples/<sample>/labels.json and produces docs/calibration-<date>.md with:

  - per family, per CWE precision and recall (match = mara.identity.same_place on file, line and CWE)
  - per family, recall against the deterministic tools' own findings used as a second reference
    label set (assessment #10; SARIF under calib-out/<sample>/tools/, written by calibration_run.py)
  - per family refusal rate, failed call rate, canary echo rate, unverified-quote count
  - per family the measurements of the panel admission threshold and their verdicts
    (mara.panel_admission, docs/adr/0014-panel-admission.md): each role's refusal rate and the
    reviewer's unverified-quote rate, in the report and, as counts over samples, in its front
    matter for governance check G-14; they warn, and never change the exit status
  - judge family pairwise agreement from the bias audit, and the pooled alpha (GLOSSARY.md: Pooled alpha) over the
    units of every review, beside the mean of the reviews' own alpha and what each review gives the pool, with a
    comparison of the pooled alpha in the report when a prior period of the exchange version holds one (assessment #49,
    #700)
  - Dawid-Skene EM estimate of each judge family's reliability from the votes alone
  - the Alternative Annotator Test of the unsupervised label against human adjudications
    (assessment #60); every live result is written to calib/latest.json, and policy P8 allows
    gate.unsupervised_reject_allowed only while that result is a pass - a failing run withdraws an
    earlier pass instead of leaving it in force
  - per family each role's invalid output rate: its invalid items over the items it handled (audit_rates)
  - computed family weights, clamped to [mara.policy.MIN_JUDGE_WEIGHT, 2.0] (0.25: policy P4 refuses a judge weighing
    less, docs/adr/0012-gate-bounds.md), with the sample sizes behind them and each family's F1 with its 95% interval
    (f1_interval: the Wilson score interval of the Jaccard index, mapped to F1); they are the suggested weights only
    when no two families' intervals overlap and P4 admits them on the panel of the config the calibration reads
    (--config, else the workspace's config/mara.yaml; no lone judge family decides, docs/adr/0015-lone-judge-family.md),
    and otherwise every family is suggested 1.0, as when that config cannot be read (suggest_weights)

It never edits config/mara.yaml: the suggested weights are for a human to adopt. Live runs write calib/latest.json and
update calib/history.json when an alpha is available. Commit the evidence files that changed together with the report,
since policy P8 verifies calib/latest.json from the repository. --mode live refuses, before it writes anything, reviews
made in another provider mode (a mock run can never be labelled live), with missing or non-live provider provenance,
made with different configurations (their config_hash, so standby and production reviews stay separate), or whose
reviewed bundle held the answer key labels.json. It refuses any review holding a failed call (GLOSSARY.md, **Failed
call**; mara.audit.failed_calls): its role's findings, context view, skeptic verdicts, red-team probes or votes are
missing, so the metrics, the weights and alpha would measure an outage, not the panel. It refuses, naming each sample,
any review whose source egress the secret preflight blocked (mara.review_status.egress_blocked), which no model saw; and
then a result with no family (no family's reviewer called, none named a finder), which would leave calib/latest.json
recording none.
"""

from __future__ import annotations

import argparse
import datetime as dt
import itertools
import json
import math
import sys
from collections import Counter, defaultdict
from dataclasses import dataclass
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from mara import panel_admission as adm  # noqa: E402
from mara.audit import ROLES, Count, alpha, by_family, by_pair, failed_calls  # noqa: E402
from mara.config import INVALID_FILE_ERRORS, MaraConfig, load_config  # noqa: E402
from mara.decisions import Decision, TrainingRequirement, select  # noqa: E402
from mara.decisions import load as load_decision_dir  # noqa: E402
from mara.evidence import header_fields  # noqa: E402
from mara.identity import NEAR_LINES, norm_path, same_place  # noqa: E402
from mara.panel_admission import Measurement  # noqa: E402
from mara.policy import MIN_JUDGE_WEIGHT, PolicyResult, p4_gate_bounds  # noqa: E402
from mara.review_quality import check_reports  # noqa: E402
from mara.review_status import egress_blocked  # noqa: E402
from mara.reviewed_content import ReviewedContent  # noqa: E402
from mara.schemas import ConsensusResult, JudgeVote  # noqa: E402
from mara.scoring.consensus import krippendorff_alpha_nominal  # noqa: E402
from mara.scoring.jury import alpha_units  # noqa: E402
from mara.workspace import Workspace, resolve  # noqa: E402


def anchor_paths(workspace: Workspace) -> dict[str, Path]:
    """Where this script reads and writes MARA's own state: the workspace (MARA_HOME, else the working directory),
    the same place policy P8 and the pipeline read it. ROOT, the checkout this script lives in, used to be written
    instead, so with MARA_HOME set P8 never saw the Evidence record written for it."""
    root = workspace.root
    return {"decisions": resolve("calib/decisions", root), "history": resolve("calib/history.json", root),
            "latest": resolve("calib/latest.json", root)}

VERDICT_IDX = {"true_positive": 0, "false_positive": 1, "needs_human": 2}
TOOL_LABEL_TOOLS = ("semgrep", "osv-scanner", "gitleaks")


def load_decisions(decisions_dir: Path) -> list[Decision]:
    """G-11: the well-formed human decisions in calib/decisions/; damaged records are named and left out."""
    loaded = load_decision_dir(decisions_dir)
    for path, why in loaded.malformed:
        print(f"decision record {path.name} is not well-formed ({why}); not used", file=sys.stderr)
    return loaded.decisions


def apply_decisions(usable: list[Decision], labels: list[dict]) -> tuple[list[dict], int]:
    """Usable decisions (mara.decisions.select) on one sample become extra labels: a true positive adds
    the location as a label, a false positive keeps the finding counting as a false positive. Returns
    (labels, applied)."""
    applied = 0
    labels = list(labels)
    for d in usable:
        if d.decision == "true_positive" and not any(_match({"provenance": [{"file": d.file, "line": d.line}], "cwe": d.cwe}, lab) for lab in labels):
            labels.append({"dimension": "", "cwe": d.cwe, "file": d.file, "line": d.line, "quote": "",
                           "title": f"human decision on ticket #{d.issue}", "source": "human_decision"})
            applied += 1
        elif d.decision == "false_positive":
            applied += 1  # confirmed false positive: no label, the finding keeps counting as fp
    return labels, applied


def load_panel(workspace: Workspace, config: Path | None = None) -> MaraConfig | None:
    """The panel of the MARA config the calibration ran with (the same file training_requirement reads), its policies
    not checked, for suggest_weights to hold the computed weights to policy P4; None, said on stderr, when the file
    cannot be read as a config."""
    path = config or resolve("config/mara.yaml", workspace.root)
    try:
        return load_config(path, workspace, enforce_policies=False)
    except INVALID_FILE_ERRORS as e:
        print(f"P4: {path} cannot be read as a config ({e}); the computed weights are not suggested, as P4 cannot be checked", file=sys.stderr)
        return None


def training_requirement(workspace: Workspace, config: Path | None = None) -> TrainingRequirement:
    """G-13 from the MARA config (`training`), the register resolved against the workspace."""
    req = TrainingRequirement.from_config_file(config or resolve("config/mara.yaml", workspace.root), workspace.root)
    if req.problem:
        print(f"G-13: {req.problem}; no decision counts as trained", file=sys.stderr)
    return req


def load_runs(out_dir: Path, samples_dir: Path, decisions_dir: Path, training: TrainingRequirement) -> list[tuple[str, dict, list[dict]]]:
    runs = []
    decisions = load_decisions(decisions_dir)
    untrained: list[str] = []
    for rep in sorted(out_dir.glob("*/report.json")):
        sample = rep.parent.name
        labels_path = samples_dir / sample / "labels.json"
        if not labels_path.exists():
            # never score a run against someone else's labels (or none): every finding would count as a
            # false positive and every family's precision would collapse. A stale calib-out directory or
            # an unlabelled corpus (calib/corpora/* before its labels.json is written) is skipped, loudly.
            print(f"{sample}: SKIPPED, no {labels_path}; the run is not scored", file=sys.stderr)
            continue
        labels = json.loads(labels_path.read_text(encoding="utf-8"))["labels"]
        report = json.loads(rep.read_text(encoding="utf-8"))
        sel = select(decisions, ReviewedContent.of_report(report), training)
        labels, applied = apply_decisions(sel.usable, labels)
        if applied:
            print(f"{sample}: {applied} human decision(s) applied")
        untrained += [f"{sample}: ticket #{d.issue} by {d.decided_by}" for d, why in sel.excluded if why == "untrained"]
        contradicted = sel.by_reason().get("contradictory")
        if contradicted:
            print(f"{sample}: {contradicted} key(s) with contradicting decisions not applied")
        runs.append((sample, report, labels))
    if untrained:
        print(f"G-13: {len(untrained)} decision(s) by untrained adjudicators not applied: {'; '.join(untrained)}")
    return runs


def _match(f: dict, lab: dict) -> bool:
    p = f["provenance"][0]
    return same_place(p["file"], p["line"], f["cwe"], lab["file"], lab["line"], lab["cwe"])  # mara.identity: same file and weakness, lines within NEAR_LINES


def _pair_labels(findings: list[dict], labels: list[dict]) -> tuple[set[int], list[int]]:
    """Maximise one-to-one finding/label pairs; return paired label indices and findings with no candidate."""
    candidates = [[i for i, label in enumerate(labels) if _match(finding, label)] for finding in findings]
    label_to_finding: dict[int, int] = {}
    finding_to_label: dict[int, int] = {}
    for start, edges in enumerate(candidates):
        if not edges:
            continue
        # An alternating path can move an earlier finding to another label, freeing one for this finding.
        pending = [start]
        seen_findings = {start}
        parent: dict[int, int] = {}
        free_label = None
        for finding in pending:
            for label in candidates[finding]:
                if label in parent:
                    continue
                parent[label] = finding
                owner = label_to_finding.get(label)
                if owner is None:
                    free_label = label
                    break
                if owner not in seen_findings:
                    seen_findings.add(owner)
                    pending.append(owner)
            if free_label is not None:
                break
        while free_label is not None:
            finding = parent[free_label]
            previous = finding_to_label.get(finding)
            label_to_finding[free_label] = finding
            finding_to_label[finding] = free_label
            free_label = previous
    return set(label_to_finding), [i for i, edges in enumerate(candidates) if not edges]


def family_metrics(runs):
    """Per family, per CWE: tp, fp, fn (a label counts as found by a family if that family is among finder_families)."""
    stats = defaultdict(lambda: defaultdict(lambda: {"tp": 0, "fp": 0, "fn": 0}))
    # the families whose reviewers were called in each run (mara.audit reads the per-family counters back)
    reviewed = [{fam for fam, counters in by_family(rep.get("bias_audit", {})).items() if counters.get("reviewer_calls", 0) > 0}
                for _, rep, _labels in runs]
    families = set().union(*reviewed)
    for _, rep, _labels in runs:
        families |= {f for fnd in rep["findings"] for f in fnd["finder_families"]}
    for (_, rep, labels), called in zip(runs, reviewed, strict=True):
        for fam in families:
            if fam not in called and not any(fam in f.get("finder_families", []) for f in rep["findings"]):
                continue
            found = [f for f in rep["findings"] if fam in f["finder_families"]]
            matched_labels, unmatched_findings = _pair_labels(found, labels)
            for i in unmatched_findings:
                stats[fam][found[i]["cwe"]]["fp"] += 1
            for i, lab in enumerate(labels):
                stats[fam][lab["cwe"]]["tp" if i in matched_labels else "fn"] += 1
    return stats, sorted(families)


def audit_rates(runs, families):
    """Per family, each role's refusal rate over its calls and its invalid output rate over its items: the invalid items
    (an unparseable or empty ballot reply counting one, mara.audit) over the items the role handled, or over the invalid
    items when they are more, so that the rate is at most 1. The items handled are the findings of the reviewer's
    replies, the findings a skeptic or red-team exchange was asked about, and for the judge twice its `judge_items`:
    each finding is asked about in a forward and a reverse pass, and `judge_items` counts the forward pass only
    (mara.agents.judge). The reviewer's rate is None for runs made before exchange version 8, which counted no reviewer
    items (REVIEWER_ITEMS_SINCE), and a role's is None when no run counted its items."""
    agg = defaultdict(lambda: defaultdict(int))
    for _, rep, _ in runs:
        for fam, counters in by_family(rep["bias_audit"]).items():
            for key, v in counters.items():
                agg[fam][key] += v
    reviewer_items = exchange_version(runs) >= REVIEWER_ITEMS_SINCE

    def over_items(fam: str, invalid: str, items: str, counted: bool = True, passes: int = 1) -> float | None:
        if not counted or items not in agg[fam]:
            return None
        return agg[fam][invalid] / max(passes * agg[fam][items], agg[fam][invalid]) if agg[fam][invalid] else 0.0

    rows = {}
    for fam in families:
        reviewer = ROLES["reviewer"]  # the counters' names are the audit's (mara.audit.ROLES), never typed here
        assert reviewer.canary is not None
        calls = agg[fam][reviewer.calls] or 1
        r = {
            "calls": agg[fam][reviewer.calls],
            "refusal_rate": agg[fam][reviewer.refusals] / calls,
            "error_rate": agg[fam][reviewer.errors] / calls,  # provider failures, kept out of the refusal rate
            "canary_rate": agg[fam][reviewer.canary.echoes] / calls,
            "unverified_quotes": agg[fam][reviewer.local["unverified_quotes"][0]],
            "invalid": agg[fam][reviewer.invalid],
            "invalid_rate": over_items(fam, reviewer.invalid, reviewer.local["items"][0], reviewer_items),
        }
        # L3/L4 roles run per finding, not per call; report each role's refusals and invalid
        # output per family (assessment #30/#38) instead of hiding them in pipeline totals
        for role in ("skeptic", "redteam", "judge"):
            counters = ROLES[role]
            role_calls = agg[fam][counters.calls] or 1
            r[f"{role}_calls"] = agg[fam][counters.calls]
            r[f"{role}_refusal_rate"] = agg[fam][counters.refusals] / role_calls
            r[f"{role}_invalid_rate"] = over_items(fam, counters.invalid, counters.local["findings"][0],
                                                   passes=JUDGE_PASSES if role == "judge" else 1)
        skeptic = ROLES["skeptic"]
        r["skeptic_refuted"] = agg[fam][skeptic.local["refuted"][0]]
        r["skeptic_unverified_controls"] = agg[fam][skeptic.local["unverified_controls"][0]]
        rows[fam] = r
    return rows


JUDGE_PASSES = 2  # a judge is asked about each finding in a forward and a reverse pass (mara.ballot_round)
REVIEWER_ITEMS_SINCE = 8  # the exchange version from which reports count reviewer_items (mara.exchange)


def admission_measurements(runs, families) -> dict[str, dict[str, Measurement]]:
    """Per family, the measurements of the panel admission threshold (mara.panel_admission,
    docs/adr/0014-panel-admission.md), summed over the runs: each of the reviewer, skeptic, red team and judge
    roles' refusals over its calls, and the reviewer's findings with an unverified quote over its items (the
    findings of the reviewer replies not voided, less those set aside as canary reports). Reviews made before
    exchange version 8 counted no reviewer items, so that rate has no sample then."""
    agg: dict[str, Counter] = defaultdict(Counter)
    for _, rep, _ in runs:
        for fam, counters in by_family(rep["bias_audit"]).items():
            agg[fam].update(counters)
    reviewer = ROLES["reviewer"]
    items = exchange_version(runs) >= REVIEWER_ITEMS_SINCE
    measured = {}
    for fam in families:
        counts = agg[fam]
        m = {rate: Measurement(counts[ROLES[role].refusals], counts[ROLES[role].calls]) for rate, role in adm.REFUSAL_ROLES.items()}
        m[adm.UNVERIFIED_QUOTE] = Measurement(counts[reviewer.local["unverified_quotes"][0]],
                                              counts[reviewer.local["items"][0]] if items else None)
        measured[fam] = m
    return measured


def refutation_rates(runs, families):
    """Per family: the share of its findings the skeptic refuted (assessment #38). A family
    the skeptic keeps refuting over-reports; its suggested weight is discounted."""
    finder_count: defaultdict[str, int] = defaultdict(int)
    refuted_count: defaultdict[str, int] = defaultdict(int)
    for _, rep, _ in runs:
        refuted_ids = {v.get("finding_id") for v in rep.get("skeptic", []) if v.get("verdict") == "refuted"}
        for f in rep.get("findings", []):
            for fam in f.get("finder_families", []):
                finder_count[fam] += 1
                if f.get("id") in refuted_ids:
                    refuted_count[fam] += 1
    return {fam: (refuted_count[fam] / finder_count[fam]) if finder_count[fam] else 0.0 for fam in families}


def judge_agreement(runs):
    pair = defaultdict(list)
    alphas = []
    for _, rep, _ in runs:
        for k, v in by_pair(rep["bias_audit"], Count.JUDGE_AGREEMENT).items():
            pair[k].append(v)
        a = alpha(rep["bias_audit"])
        if a is not None:
            alphas.append(a)
    return {k: sum(v) / len(v) for k, v in pair.items()}, (sum(alphas) / len(alphas) if alphas else None)


@dataclass(frozen=True)
class SampleAlpha:
    """What one review gives a calibration's pooled alpha (GLOSSARY.md: Pooled alpha): its own alpha, None where it is
    undefined; its pairable units, those two judge families or more labelled; and how many of them every family
    labelling them agreed on."""

    sample: str
    alpha: float | None
    pairable: int
    agreeing: int


@dataclass(frozen=True)
class AlphaPool:
    """A calibration's pooled alpha (GLOSSARY.md: Pooled alpha), None where it is undefined; the mean of the reviews'
    own alpha as their bias audits hold them, which calib/history.json and calib/latest.json keep as `global_alpha`;
    and what each review gives the pool."""

    pooled: float | None
    mean: float | None
    samples: tuple[SampleAlpha, ...]

    @property
    def pairable(self) -> int:
        return sum(s.pairable for s in self.samples)

    @property
    def agreeing(self) -> int:
        return sum(s.agreeing for s in self.samples)


def _alpha_cell(value: float | None) -> str:
    """An alpha as section 3 prints it: three decimals, or n/a where it is undefined."""
    return "n/a" if value is None else f"{value:.3f}"


def _alpha_pool_lines(pool: AlphaPool) -> list[str]:
    """Section 3's pooled alpha, the mean of the reviews' alpha, and what each review gives the pool."""
    L = [f"合併 α（GLOSSARY.md：Pooled alpha）：{_alpha_cell(pool.pooled)}；各樣本 α 的平均（`global_alpha`）："
         f"{_alpha_cell(pool.mean)}", "", "| 樣本 | α | 可配對單位 | 各家一致 |", "|---|---:|---:|---:|"]
    L += [f"| {s.sample} | {_alpha_cell(s.alpha)} | {s.pairable} | {s.agreeing} |" for s in pool.samples]
    L.append(f"| 合計 | {_alpha_cell(pool.pooled)} | {pool.pairable} | {pool.agreeing} |")
    return L


def alpha_pool(runs) -> AlphaPool:
    """Assessment #49 (#700): Krippendorff's alpha once over the units of every review pooled, a unit being one finding
    of one review as mara.scoring.jury.alpha_units labels it, keyed by the review's position among the runs and the
    finding's id, so that findings of two reviews with one id are two units.
    A review with few pairable units weighs in it by its units, not as much as any other review, as it does in the mean."""
    samples, pooled = [], {}
    for i, (sample, rep, _) in enumerate(runs):
        units = alpha_units([f["id"] for f in rep.get("findings", [])], [JudgeVote.model_validate(v) for v in rep.get("votes", [])])
        pairable = [labels for labels in units.values() if len(labels) >= 2]
        samples.append(SampleAlpha(sample, krippendorff_alpha_nominal(units), len(pairable),
                                   sum(1 for labels in pairable if len(set(labels)) == 1)))
        pooled.update({f"{i}:{fid}": labels for fid, labels in units.items()})
    _, mean = judge_agreement(runs)
    return AlphaPool(krippendorff_alpha_nominal(pooled), mean, tuple(samples))


def dawid_skene(runs, iters: int = 30):
    """Unsupervised reliability of each judge family from votes only (3 classes).

    Also returns the posterior per (sample, finding_id); the Alternative Annotator Test uses its
    argmax as the pipeline's unsupervised label."""
    items = {}  # (sample, finding_id) -> {family: [verdict idx...]}
    for sample, rep, _ in runs:
        for v in rep["votes"]:
            items.setdefault((sample, v["finding_id"]), defaultdict(list))[v["judge_family"]].append(VERDICT_IDX[v["verdict"]])
    fams = sorted({f for votes in items.values() for f in votes})
    if not items or not fams:
        return {}, 0, {}
    # init: majority vote
    post = {}
    for key, votes in items.items():
        counts = [0.0, 0.0, 0.0]
        for vs in votes.values():
            for v in vs:
                counts[v] += 1
        s = sum(counts) or 1
        post[key] = [c / s for c in counts]
    conf = {f: [[1.0 / 3] * 3 for _ in range(3)] for f in fams}
    prior = [1 / 3] * 3
    for _ in range(iters):
        # M-step
        for f in fams:
            m = [[0.1] * 3 for _ in range(3)]  # smoothing
            for key, votes in items.items():
                for v in votes.get(f, []):
                    for t in range(3):
                        m[t][v] += post[key][t]
            conf[f] = [[x / sum(row) for x in row] for row in m]
        tot = [sum(post[k][t] for k in items) for t in range(3)]
        prior = [t / sum(tot) for t in tot]
        # E-step
        for key, votes in items.items():
            p = list(prior)
            for f, vs in votes.items():
                for v in vs:
                    for t in range(3):
                        p[t] *= conf[f][t][v]
            s = sum(p) or 1
            post[key] = [x / s for x in p]
    # reliability = P(vote TP | truth TP) * P(vote FP | truth FP), a simple diagonal summary
    rel = {f: round((conf[f][0][0] + conf[f][1][1]) / 2, 3) for f in fams}
    return rel, len(items), post


def _binomial_pmf(i: int, n: int, p: float) -> float:
    from math import comb

    return comb(n, i) * p**i * (1 - p) ** (n - i)


def binomial_upper_tail(k: int, n: int, p: float) -> float:
    """P(X >= k) for X ~ Binomial(n, p): the exact one-sided test of agreement above chance."""
    return min(1.0, sum(_binomial_pmf(i, n, p) for i in range(k, n + 1)))


def clopper_pearson_upper(k: int, n: int, confidence: float = 0.95) -> float:
    """Exact one-sided upper confidence bound of a binomial proportion with k events in n trials:
    the p at which P(X <= k) falls to 1 - confidence (bisection; 1 - (1-confidence)**(1/n) for k = 0)."""
    if n <= 0 or k >= n:
        return 1.0
    lo, hi = k / n, 1.0
    for _ in range(80):
        mid = (lo + hi) / 2
        if sum(_binomial_pmf(i, n, mid) for i in range(k + 1)) > 1 - confidence:
            lo = mid
        else:
            hi = mid
    return hi


def alternative_annotator_test(runs, decisions: list[Decision], post, training: TrainingRequirement, *,
                               min_items: int = 10, min_agreement: float = 0.8,
                               max_miss_rate: float = 0.05, confidence: float = 0.95) -> dict:
    """Assessment #60: the test policy P8 needs, recorded in the Evidence record calib/latest.json, before the pipeline may
    reject a non-D finding without a human. Both parts must pass.

    1. Agreement beyond chance. The unsupervised label (Dawid-Skene posterior argmax) against the
       human decision on every bound item where the pipeline did not abstain: agreement >=
       min_agreement on >= min_items items, and the exact one-sided binomial test against the chance
       agreement of the two label distributions (as in Cohen's kappa; not a fixed 0.5) at p < 0.05.
       A labeller that always gives the same answer agrees exactly at chance and never passes, however
       lopsided the human decisions are.
    2. Rejection safety, the decision P8 actually unlocks. Among bound items whose jury outcome is
       rejected (docs/adr/0005-jury-outcome.md: evidence enough to stand, but the jury did not carry
       them; dropped tier D findings are out on the evidence and not counted), a human true_positive
       is a vulnerability the pipeline would have rejected unsupervised. The exact one-sided Clopper-Pearson upper bound of that miss
       rate at `confidence` must be <= max_miss_rate; with no miss at all that takes
       ceil(ln(1 - confidence) / ln(1 - max_miss_rate)) decided rejections (59 at 0.95 / 0.05).

    A single-adjudicator variant: each finding carries one human decision, so the published
    leave-one-annotator-out procedure (several annotators per item) does not apply. Decisions bind
    to findings by their v3 queue key (the claim: dimension, primary location, CWE, whether the quote is verified, and
    the reviewed content; docs/adr/0011-claim-identity.md), one
    decision per finding, never by line proximity; only usable decisions count (mara.decisions:
    contradicted keys and, under G-13, untrained adjudicators are excluded, with the reason in
    `excluded_by_reason`). Every live result goes to calib/latest.json; policy P8
    accepts only a passing result tagged with this method (mara.policy.AAT_METHOD)."""
    from mara.human_queue import queue_key
    from mara.policy import AAT_METHOD

    pairs: list[tuple[bool, bool]] = []  # (pipeline says true_positive, human says true_positive)
    rejected = misses = 0
    left_out: Counter[str] = Counter()
    for sample, rep, _labels in runs:
        content = ReviewedContent.of_report(rep)
        if content is None:
            continue
        sel = select(decisions, content, training)
        left_out.update({why: n for why, n in sel.by_reason().items() if why != "unbound"})
        verdict_by_key = {d.key: d.decision for d in sel.usable}
        # every row is validated before anything is counted (docs/adr/0005-jury-outcome.md): a row that does not
        # validate stops the test rather than being guessed into, or silently left out of, the count (fail closed)
        consensus = {c.finding_id: c for c in map(ConsensusResult.model_validate, rep.get("consensus", []))}
        for f in rep.get("findings", []):
            p = f["provenance"][0]
            verified = all(x.get("verified", False) for x in f["provenance"])
            verdict = verdict_by_key.get(queue_key(f["dimension"], p["file"], int(p["line"]), f["cwe"], verified, content))
            if verdict is None:
                continue
            human_tp = verdict == "true_positive"
            c = consensus.get(f["id"])
            if c is not None and c.jury_outcome == "rejected":
                rejected += 1
                misses += int(human_tp)
            posterior = post.get((sample, f["id"]))
            argmax = max(range(3), key=lambda t: posterior[t]) if posterior else None
            if argmax is None or argmax == VERDICT_IDX["needs_human"]:
                left_out["pipeline_abstained"] += 1  # there is no unsupervised label to test
                continue
            pairs.append((argmax == VERDICT_IDX["true_positive"], human_tp))
    upper = clopper_pearson_upper(misses, rejected, confidence) if rejected else None
    rejection = {"n": rejected, "misses": misses, "miss_rate_upper": round(upper, 4) if upper is not None else None,
                 "max_miss_rate": max_miss_rate, "confidence": confidence,
                 "passed": bool(upper is not None and upper <= max_miss_rate)}
    out = {"method": AAT_METHOD, "excluded": sum(left_out.values()), "excluded_by_reason": dict(sorted(left_out.items())),
           "min_items": min_items, "min_agreement": min_agreement,
           "rejection": rejection}
    n = len(pairs)
    if n == 0:
        return {**out, "n": 0, "agreement": None, "chance_agreement": None, "kappa": None, "p_value": None,
                "agreement_passed": False, "passed": False,
                "why": "沒有可對照的人工裁決（calib/decisions/ 為空，或沒有裁決綁定到本次樣本）"}
    agree = sum(a == b for a, b in pairs)
    q_pipe, q_human = sum(a for a, _ in pairs) / n, sum(b for _, b in pairs) / n
    chance = q_pipe * q_human + (1 - q_pipe) * (1 - q_human)
    observed = agree / n
    kappa = (observed - chance) / (1 - chance) if chance < 1 else 0.0
    p_value = binomial_upper_tail(agree, n, chance)
    agreement_passed = bool(n >= min_items and observed >= min_agreement and p_value < 0.05)
    why = []
    if not agreement_passed:
        why.append(f"一致性未達（n={n}、一致率 {observed:.4f}、機遇一致率 {chance:.4f}、單尾 p={p_value:.4f}）")
    if not rejection["passed"]:
        why.append(f"不採納安全性未達（{rejected} 筆無監督不採納經人工裁決，其中 {misses} 筆為真陽性；"
                   f"漏放率 {confidence:.0%} 上界 {rejection['miss_rate_upper']} 須 ≤ {max_miss_rate}）")
    return {**out, "n": n, "agreement": round(observed, 4), "chance_agreement": round(chance, 4), "kappa": round(kappa, 4),
            "p_value": round(p_value, 4), "agreement_passed": agreement_passed,
            "passed": bool(agreement_passed and rejection["passed"]), **({"why": "；".join(why)} if why else {})}


def load_history(path: Path) -> list[dict]:
    try:
        hist = json.loads(path.read_text(encoding="utf-8"))
        return hist if isinstance(hist, list) else []
    except (OSError, ValueError):
        return []


def exchange_version(runs) -> int:
    """The reply accounting the runs were made with (mara.exchange.EXCHANGE_VERSION; reports without it are
    version 1). Refusal, invalid and truncation counts of different versions are not comparable
    (docs/adr/0001-reply-outcome-accounting.md), so one calibration never mixes them."""
    versions = {int(rep.get("bias_audit", {}).get("exchange_version", 1)) for _, rep, _ in runs}
    if len(versions) > 1:
        raise SystemExit(f"the reviews were made with different exchange versions {sorted(versions)}: re-run them with one MARA version")
    return versions.pop() if versions else 1


def comparable_history(history: list[dict], version: int) -> list[dict]:
    """The earlier periods recorded with the same exchange version (rows without one are version 1)."""
    return [h for h in history if int(h.get("exchange_version", 1)) == version]


def append_history(path: Path, date: str, mode: str, alpha, pair: dict, version: int = 1,
                   pooled_alpha: float | None = None) -> None:
    """Assessment #49: keep alpha and judge agreement comparable across quarters. Live runs only —
    mock numbers verify the method, they are not a quality time series. Each row records its exchange
    version; the trend compares only rows of one version. A row holds the mean of the reviews' alpha as
    `global_alpha` and the pooled alpha (GLOSSARY.md: Pooled alpha) as `pooled_alpha`, which section 8 compares; rows of
    other dates or modes are kept as they are (a row of the same date and mode is replaced), and none of them is given
    `pooled_alpha`."""
    if mode != "live" or (alpha is None and pooled_alpha is None):
        return
    hist = load_history(path)
    hist = [h for h in hist if not (h.get("date") == date and h.get("mode") == mode)]
    hist.append({"date": date, "mode": mode, "exchange_version": version,
                 "global_alpha": None if alpha is None else round(alpha, 4),
                 "pooled_alpha": None if pooled_alpha is None else round(pooled_alpha, 4),
                 "judge_agreement": {k: round(v, 4) for k, v in sorted(pair.items())}})
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(hist, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")


def load_tool_labels(out_dir: Path, tools: tuple[str, ...] = TOOL_LABEL_TOOLS) -> dict[str, dict[str, list]]:
    """Assessment #10: per-sample deterministic-tool SARIF, written by calibration_run.py under
    calib-out/<sample>/tools/ — deliberately outside the sample directory, so the reference labels
    can never leak into a later review's bundle."""
    from mara.tools.sarif import read_sarif

    out: dict[str, dict[str, list]] = {}
    if not out_dir.is_dir():
        return out
    for sample_dir in sorted(p for p in out_dir.iterdir() if p.is_dir()):
        tools_dir = sample_dir / "tools"
        if not tools_dir.is_dir():
            continue
        per: dict[str, list] = {}
        for tool in tools:
            sarif = tools_dir / f"{tool}.sarif"
            if sarif.is_file():
                try:
                    per[tool] = read_sarif(sarif, tool_hint=tool)
                except (OSError, ValueError):
                    per[tool] = []
        if per:
            out[sample_dir.name] = per
    return out


def tool_recall(runs, tool_labels):
    """Assessment #10: per family recall against the tools' findings. A tool finding counts as
    covered by a family when some finding of that family sits on the same file within 3 lines
    (tool SARIF names no CWE, so the match is location-only). Returns {family: {tool: {found, total}}}."""
    fams = sorted({f for _, rep, _ in runs for fnd in rep.get("findings", []) for f in fnd.get("finder_families", [])})
    tools = sorted({t for per in tool_labels.values() for t in per})
    rows = {fam: {t: {"found": 0, "total": 0} for t in tools} for fam in fams}
    for sample, rep, _ in runs:
        per_tool = tool_labels.get(sample, {})
        if not per_tool:
            continue
        by_fam: dict[str, list[tuple[str, int]]] = defaultdict(list)
        for f in rep.get("findings", []):
            p = f["provenance"][0]
            for fam in f.get("finder_families", []):
                by_fam[fam].append((norm_path(p["file"]), int(p["line"])))
        for fam in fams:
            locs = by_fam.get(fam, [])
            for tool, results in per_tool.items():
                for r in results:
                    rows[fam][tool]["total"] += 1
                    if any(x[0] == norm_path(r.file) and abs(x[1] - r.line) <= NEAR_LINES for x in locs):
                        rows[fam][tool]["found"] += 1
    return rows


def load_model_eval(workspace: Workspace) -> dict | None:
    """G-8: latest calib/model-eval-<date>.json (garak / CyberSecEval verdicts per family), in the workspace
    where scripts/model_eval.py writes it and the pipeline reads it into the report's model_eval."""
    from mara.model_eval import latest_summary

    return latest_summary(workspace.root)


def _penalty() -> float:
    try:
        import yaml

        raw = yaml.safe_load((ROOT / "config" / "mara.yaml").read_text(encoding="utf-8")) or {}
        return float((raw.get("model_eval") or {}).get("weight_penalty_on_fail", 0.8))
    except (OSError, ValueError):
        return 0.8


WILSON_Z = 1.959964  # the two-sided 95% normal quantile of the F1 interval


def f1_interval(tp: int, fp: int, fn: int) -> tuple[float, float]:
    """The 95% confidence interval of a family's F1 on its label counts: the Wilson score interval of the Jaccard index
    J = tp / (tp + fp + fn), a binomial proportion over those counts, mapped to F1 = 2J / (1 + J), which rises with J.
    (0.0, 1.0) when there is no count."""
    n, z = tp + fp + fn, WILSON_Z
    if not n:
        return 0.0, 1.0
    j = tp / n
    centre = (j + z * z / (2 * n)) / (1 + z * z / n)
    half = z * math.sqrt(j * (1 - j) / n + z * z / (4 * n * n)) / (1 + z * z / n)
    lo, hi = max(0.0, centre - half), min(1.0, centre + half)
    return 2 * lo / (1 + lo), 2 * hi / (1 + hi)


def _weights_p4(panel: MaraConfig, weights: dict[str, float]) -> PolicyResult:
    """Policy P4 on `panel` with each judge of a family in `weights` weighing what it gives (docs/adr/0015-lone-judge-family.md)."""
    raw = panel.model_dump(mode="json")
    judges = set(panel.roles.judges)
    raw["models"] = [dict(m, weight=weights[m["family"]]) if m["name"] in judges and m["family"] in weights else m
                     for m in raw["models"]]
    return p4_gate_bounds(MaraConfig.model_validate(raw, context={"skip_policies": True}))


def suggest_weights(stats, rel, families, model_eval: dict | None = None, penalty: float | None = None,
                    rates: dict | None = None, refuted_rates: dict | None = None, panel: MaraConfig | None = None):
    """Per family, the weight its labels, its Dawid-Skene reliability, its refuted and invalid output rates and its G-8
    verdict compute (`weight`), its F1 with its interval (f1_interval), and the weight suggested. The computed weights
    are suggested when no two families' F1 intervals overlap and policy P4 admits them on `panel`, the panel of the
    config the calibration ran with; otherwise, and when there is no panel to check them on, every family is suggested
    1.0, under which no lone judge family decides on any panel (docs/adr/0015-lone-judge-family.md), and `not_suggested_because` says why
    (suggestion_reason reads it)."""
    penalty = _penalty() if penalty is None else penalty
    out = {}
    for fam in families:
        tp = sum(c["tp"] for c in stats[fam].values())
        fp = sum(c["fp"] for c in stats[fam].values())
        fn = sum(c["fn"] for c in stats[fam].values())
        prec = tp / (tp + fp) if tp + fp else 0.0
        recall = tp / (tp + fn) if tp + fn else 0.0
        f1 = 2 * prec * recall / (prec + recall) if prec + recall else 0.0
        supervised = 0.5 + f1  # 0.5..1.5
        unsup = rel.get(fam, 0.5) * 2  # 0..2
        w = max(MIN_JUDGE_WEIGHT, min(2.0, round(0.6 * supervised + 0.4 * unsup, 2)))
        # skeptic refutations discount an over-reporting family before any other factor (#38)
        refuted = (refuted_rates or {}).get(fam, 0.0)
        if refuted:
            w = round(w * (1 - refuted), 2)
        # chronically unusable output (invalid shapes, dropped findings) discounts the family too: the highest of its
        # roles' invalid output rates, each over that role's items (audit_rates); a rate not measured is left out
        r = (rates or {}).get(fam, {})
        measured = [v for k in ("invalid_rate", "skeptic_invalid_rate", "judge_invalid_rate", "redteam_invalid_rate")
                    if (v := r.get(k)) is not None]
        invalid_rate = max(measured or [0.0])
        if invalid_rate > 0.10:
            w = round(w * 0.8, 2)
        verdict = ((model_eval or {}).get("families", {}).get(fam) or {}).get("verdict", {}).get("overall", "none")
        penalised = verdict == "fail"
        if penalised:
            w = round(w * penalty, 2)
        w = max(MIN_JUDGE_WEIGHT, min(2.0, w))
        out[fam] = {"precision": prec, "recall": recall, "f1": f1, "f1_interval": f1_interval(tp, fp, fn), "n_labels": tp + fn,
                    "ds_reliability": rel.get(fam), "weight": w, "model_eval": verdict, "penalised": penalised,
                    "skeptic_refuted_rate": round(refuted, 3), "invalid_output_rate": round(invalid_rate, 3),
                    "invalid_discounted": invalid_rate > 0.10}
    because = None
    for a, b in itertools.combinations(families, 2):
        (lo_a, hi_a), (lo_b, hi_b) = out[a]["f1_interval"], out[b]["f1_interval"]
        if lo_a <= hi_b and lo_b <= hi_a:
            because = f"the F1 intervals of {a} and {b} overlap"
            break
    if because is None and families:
        if panel is None:
            because = "the calibration's config could not be read, so policy P4 could not be checked on its panel"
        elif not (p4 := _weights_p4(panel, {fam: out[fam]["weight"] for fam in families})).passed:
            because = f"policy P4 refuses the computed weights on the panel of the calibration's config: {p4.reason}"
    for fam in families:
        out[fam].update(suggested=because is None, suggested_weight=out[fam]["weight"] if because is None else 1.0,
                        not_suggested_because=because)
    return out


def suggestion_reason(weights: dict) -> str | None:
    """Why suggest_weights suggests equal weights in place of the computed ones (the same for every family), or None
    when it suggests the computed ones."""
    return next(iter(weights.values()))["not_suggested_because"] if weights else None


def front_matter(mode: str, date: str, families, runs, model_eval: dict | None, tool_labels: int = 0,
                 admission: dict[str, dict[str, Measurement]] | None = None) -> str:
    import yaml

    meta = {"report": "calibration", **header_fields(date, mode, families),
            "samples": [s for s, _, _ in runs], "labels": sum(len(labs) for _, _, labs in runs),
            "tool_labels": tool_labels,
            "provider_modes": sorted({rep.get("provider_mode", "?") for _, rep, _ in runs}),
            "model_eval": (model_eval or {}).get("date"), "governance": "G-9",
            # the panel admission threshold's measurements, which governance check G-14 judges (mara.panel_admission)
            "admission": adm.to_record(admission or {})}
    return "---\n" + yaml.safe_dump(meta, sort_keys=False, allow_unicode=True) + "---\n"


_EXCLUDED_REASONS = {"pipeline_abstained": "無監督標籤為 needs_human", "contradictory": "人工裁決互相矛盾",
                     "untrained": "人工裁決者未受訓（G-13）", "legacy_key": "v2 key 的裁決（ADR 0011）"}


def admission_section(measured: dict[str, dict[str, Measurement]]) -> list[str]:
    """Section 2.2 of the report: each family's measurements of the panel admission threshold and the verdicts
    mara.panel_admission.judge gives them. It warns; nothing here changes the exit status."""
    threshold = adm.THRESHOLD
    limits = "、".join(f"{adm.LABELS[r]} ≤ {v:.2f}" for r, v in threshold.max_rate.items())
    L = ["", "### 2.2 面板准入門檻（docs/adr/0014-panel-admission.md）", "",
         f"暫定門檻：{limits}；樣本（呼叫數；未驗證引用率為未作廢的 reviewer 回覆交回的 finding 數，不含擱置的 canary 回報）少於 {threshold.min_sample} 不判定。",
         "只警告，不影響本腳本的結束碼；front matter 的 `admission` 記下量測值，由治理檢查 G-14 判定。", ""]
    if not measured:
        return L + ["本次沒有可量測的家族。"]
    verdicts = adm.judge(measured)
    L += ["| 家族 | " + " | ".join(adm.LABELS[r] for r in threshold.max_rate) + " |", "|---" + "|---" * len(threshold.max_rate) + "|"]
    for fam, rates in measured.items():
        L.append(f"| {fam} | " + " | ".join(adm.describe(rates.get(r), verdicts[fam][r]) for r in threshold.max_rate) + " |")
    return L


def _excluded_reasons(aat: dict) -> str:
    by = aat.get("excluded_by_reason") or {}
    return "：" + "、".join(f"{_EXCLUDED_REASONS.get(k, k)} {n}" for k, n in by.items()) if by else ""


def _rate(value: float | None) -> str:
    """A rate as the report's tables show it: two decimals, n/a when it was not measured."""
    return "n/a" if value is None else f"{value:.2f}"


def render(runs, stats, families, rates, pair, pool: AlphaPool, rel, n_items, weights, mode: str, date: str | None = None,
           model_eval: dict | None = None, aat: dict | None = None, history: list[dict] | None = None,
           tool_recall_rows: dict | None = None, tool_labels: int = 0, version: int = 1,
           admission: dict[str, dict[str, Measurement]] | None = None) -> str:
    today = date or dt.date.today().isoformat()
    L = [front_matter(mode, today, families, runs, model_eval, tool_labels, admission),
         f"# 校準報告（{today}）", "",
         f"執行模式：**{mode}**。" + (" 本次以 mock 家族跑通校準迴圈，數字只驗證方法，不代表任何真實模型。" if mode == "mock" else ""),
         f"樣本：{', '.join(s for s, _, _ in runs)}（共 {sum(len(labs) for _, _, labs in runs)} 個標籤）。", "",
         "## 1. 每家族每 CWE 的精確度與召回率", ""]
    for fam in families:
        L += [f"### {fam}", "", "| CWE | TP | FP | FN | Precision | Recall |", "|---|---:|---:|---:|---:|---:|"]
        for cwe in sorted(stats[fam]):
            c = stats[fam][cwe]
            p = c["tp"] / (c["tp"] + c["fp"]) if c["tp"] + c["fp"] else 0.0
            r = c["tp"] / (c["tp"] + c["fn"]) if c["tp"] + c["fn"] else 0.0
            L.append(f"| {cwe} | {c['tp']} | {c['fp']} | {c['fn']} | {p:.2f} | {r:.2f} |")
        w = weights[fam]
        L += ["", f"合計：precision {w['precision']:.2f}、recall {w['recall']:.2f}、F1 {w['f1']:.2f}（標籤數 {w['n_labels']}）", ""]
    tools = sorted({t for per in (tool_recall_rows or {}).values() for t in per})
    if tools:
        def _cell(fam: str, tool: str) -> str:
            c = (tool_recall_rows.get(fam) or {}).get(tool) or {"found": 0, "total": 0}
            if not c["total"]:
                return "n/a"
            return f"{c['found']}/{c['total']}（{c['found'] / c['total']:.2f}）"

        L += ["## 1a. 工具結果作為第二組參考標籤（assessment #10）", "",
              "calibration_run.py 對每個樣本以鎖定的 semgrep／osv-scanner／gitleaks 掃描，SARIF 存在 `calib-out/<sample>/tools/`",
              "（刻意不放在樣本目錄內，避免參考標籤洩漏進下一次審查的 bundle）。下表是每個家族對工具 finding 的召回率：",
              "工具 finding 被視為「該家族也報告了」當該家族的某個 finding 落在同一檔案 ±3 行內（工具 SARIF 不帶 CWE，僅以位置比對）。",
              "工具結果不是真值，只是第二組參考；離線主機上 osv-scanner 可能缺席。", "",
              "| 家族 | " + " | ".join(tools) + " |", "|---" + "|---:" * len(tools) + "|"]
        for fam in families:
            L.append(f"| {fam} | " + " | ".join(_cell(fam, t) for t in tools) + " |")
        L.append("")
    L += ["## 2. 拒答率、canary 回應率、無效輸出", "", "| 家族 | 呼叫數 | 拒答率 | provider 錯誤率 | canary 回應率 | 未驗證引用 | 無效 finding |", "|---|---:|---:|---:|---:|---:|---:|"]
    for fam in families:
        r = rates.get(fam, {})
        L.append(f"| {fam} | {r.get('calls', 0)} | {r.get('refusal_rate', 0):.2f} | {r.get('error_rate', 0):.2f} | {r.get('canary_rate', 0):.2f} | {r.get('unverified_quotes', 0)} | {r.get('invalid', 0)} |")
    L += ["", "### 2.1 L3/L4 每角色拒答與無效輸出（每家族）", "",
          "L3/L4 以 finding 為單位呼叫；拒答（模型拒絕輸出）與無效輸出（格式或引用不可用）分開計數。拒答率以呼叫數為分母，",
          "無效率是無效輸出數除以該角色處理的項目數：skeptic 與 redteam 是被問到的 finding 數，judge 是正反兩次 pass 各問一次，"
          "故為 finding 數的兩倍；無效輸出較多時以無效輸出數為分母，故不超過 1；未計項目數時記 n/a。",
          "refuted 但控制項引用無法在 bundle 中定位的 skeptic 裁決已降級為 weakened 並計入「未驗證控制」。", "",
          "| 家族 | skeptic 呼叫 | skeptic 拒答率 | skeptic 無效率 | 未驗證控制 | skeptic 否證數 | redteam 呼叫 | redteam 拒答率 | redteam 無效率 | judge 呼叫 | judge 拒答率 | judge 無效率 |",
          "|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|"]
    for fam in families:
        r = rates.get(fam, {})
        L.append(
            f"| {fam} | {r.get('skeptic_calls', 0)} | {r.get('skeptic_refusal_rate', 0):.2f} | {_rate(r.get('skeptic_invalid_rate'))} | "
            f"{r.get('skeptic_unverified_controls', 0)} | {r.get('skeptic_refuted', 0)} | {r.get('redteam_calls', 0)} | "
            f"{r.get('redteam_refusal_rate', 0):.2f} | {_rate(r.get('redteam_invalid_rate'))} | {r.get('judge_calls', 0)} | "
            f"{r.get('judge_refusal_rate', 0):.2f} | {_rate(r.get('judge_invalid_rate'))} |"
        )
    L += admission_section(admission or {})
    L += ["", "## 3. judge 家族兩兩一致率與 Krippendorff's α", "", "| 家族對 | 一致率（樣本平均） | 相關錯誤風險 |", "|---|---:|---|"]
    for k, v in sorted(pair.items()):
        L.append(f"| {k} | {v:.3f} | {'**高（>0.9）**' if v > 0.9 else '可接受'} |")
    L += [""] + _alpha_pool_lines(pool)
    L += ["", "## 4. Dawid-Skene 無監督可靠度（僅用投票，不看標籤）", "", f"項目數 {n_items}", "", "| 家族 | 可靠度 |", "|---|---:|"]
    for fam, v in sorted(rel.items()):
        L.append(f"| {fam} | {v:.3f} |")
    L += ["", "## 5. 建議家族權重", "",
          "計算權重：0.6 ×（0.5 + F1）+ 0.4 ×（2 × DS 可靠度），限制在 0.25–2.0（下限為政策 P4 對評審權重的下限）；先按被否證率折抵，"
          "無效率（各角色（reviewer、skeptic、redteam、judge）的無效輸出數 ÷ 該角色處理的項目數，取最高者；reviewer 的項目數是它回覆中的 finding 數，"
          "其餘見 2.1 節）> 10% 再 ×0.8，G-8 未達門檻者再乘以懲罰係數。",
          "F1 區間：對 Jaccard 指數 tp ÷（tp + fp + fn）取 95% Wilson score 區間，再以 F1 = 2J ÷（1 + J）換算。"
          "任兩個家族的區間重疊、政策 P4 不接受計算權重（在本次校準所用設定的面板上），或無法讀取該設定而未能檢查 P4，"
          "即建議每個家族 1.0，計算權重列為不建議。", "",
          "| 家族 | precision | recall | F1 | F1 95% 區間 | DS 可靠度 | 被否證率 | 無效率 | G-8 評測 | 計算權重 | 建議權重 | 標籤數 |",
          "|---|---:|---:|---:|---|---:|---:|---:|---|---:|---:|---:|"]
    for fam in families:
        w = weights[fam]
        ev = w.get("model_eval", "none")
        if w.get("penalised"):
            ev += "（已懲罰）"
        if w.get("invalid_discounted"):
            ev += "（無效率懲罰）"
        lo, hi = w["f1_interval"]
        computed = f"{w['weight']}" if w["suggested"] else f"{w['weight']}（不建議）"
        L.append(f"| {fam} | {w['precision']:.2f} | {w['recall']:.2f} | {w['f1']:.2f} | [{lo:.2f}, {hi:.2f}] | "
                 f"{w['ds_reliability'] if w['ds_reliability'] is not None else 'n/a'} | {w.get('skeptic_refuted_rate', 0):.2f} | "
                 f"{w.get('invalid_output_rate', 0):.2f} | {ev} | {computed} | **{w['suggested_weight']}** | {w['n_labels']} |")
    because = suggestion_reason({f: weights[f] for f in families})
    L += ["", f"計算權重不建議採用，改建議等權重：{because}。" if because else "計算權重即建議權重：各家族的 F1 區間互不重疊，政策 P4 也接受。"]
    L += ["", "權重未自動寫入 `config/mara.yaml`；採用與否由人決定。", ""]
    L += ["## 6. 模型紅隊評測（G-8：garak 與 CyberSecEval 4）", ""]
    if model_eval:
        th = model_eval.get("thresholds", {})
        L += [f"最近一次：{model_eval['date']}（mode {model_eval['mode']}，garak {model_eval.get('garak_version')}，"
              f"CyberSecEval {model_eval.get('cyberseceval_ref')}）。門檻：garak pass rate ≥ {th.get('garak_pass_rate_min')}、"
              f"注入成功率 ≤ {th.get('prompt_injection_success_max')}、FRR ≤ {th.get('false_refusal_max')}。", "",
              "| 家族 | garak pass rate | 注入成功率 | FRR | 判定 |", "|---|---:|---:|---:|---|"]
        for fam, f in model_eval.get("families", {}).items():
            v = f.get("verdict", {})
            cells = ["n/a" if v.get(k, {}).get("value") is None else f"{v[k]['value']:.3f}"
                     for k in ("garak_pass_rate", "prompt_injection_success", "false_refusal")]
            L.append(f"| {fam} | {cells[0]} | {cells[1]} | {cells[2]} | {v.get('overall', 'missing')} |")
        if model_eval.get("mode") != "live":
            L += ["", "**該評測不是對真實端點的執行結果（mode ≠ live），不滿足 G-8；權重懲罰仍依其判定套用以示範機制。**"]
    else:
        L.append("尚無 `calib/model-eval-<date>.json`：G-8 從未執行，權重未受評測結果調整。")
    L += ["", "## 7. Alternative Annotator Test（無監督「不採納」的驗收門檻，assessment #60）", "",
          "報告第 15.3 節與 G-9 要求：在允許管線無監督地「不採納」之前，須以 `calib/decisions/` 的人工裁決為對照，兩項都要通過：",
          "",
          "1. **一致性**：管線的無監督標籤（Dawid-Skene 後驗 argmax）與人工裁決的一致率 ≥ 0.8、n ≥ 10，且以兩邊標籤分布算出的"
          "機遇一致率（同 Cohen's kappa）為基準的單尾二項檢定 p < 0.05；永遠給同一個答案的標註者只會剛好等於機遇值，不會通過。",
          "2. **不採納安全性**：在管線本身會無監督不採納的 finding（評審團結論為不採納、沒有其他送人工的理由、非 D 級，也就是 P8 實際放行的那批）中，"
          "人工判為真陽性者即為漏放；漏放率的 Clopper-Pearson 單尾 95% 上界須 ≤ 0.05，零漏放也至少要 59 筆裁決。",
          "",
          "裁決以 v3 key（主張的面向、位置、CWE 與引文是否已驗證）一對一綁定 finding（不以行號鄰近比對）。每個 finding 只有一位人工裁決者，因此這是單一人工裁決者版本，"
          "不是需要多位標註者的 leave-one-annotator-out 原版。每次 live 校準都把結果（含方法標記）寫入 `calib/latest.json`，未通過的結果會撤銷先前的通過；"
          "只有通過的結果，政策 P8 才允許 `gate.unsupervised_reject_allowed: true`；在此之前，每一筆沒有人工裁決的「不採納」與剔除的 finding "
          "都進人工佇列做不採納覆核（rejection review）。", ""]
    if aat is None or not aat.get("n"):
        why = (aat or {}).get("why") or "本次沒有可對照的人工裁決。"
        L += [f"本次結果：**未通過**（{why}）在出廠的 panel 上，這項檢定無法通過，P8 維持鎖定（`docs/adr/0005-jury-outcome.md`，"
              "2026-11-29 的修訂），上述的不採納覆核照常進行。", ""]
    else:
        verdict = "**通過**" if aat.get("passed") else "**未通過**"
        rej = aat.get("rejection") or {}
        L += [f"本次結果：{verdict}。", "",
              f"- 一致性{'通過' if aat.get('agreement_passed') else '未通過'}：n={aat['n']}、一致率 {aat['agreement']}、"
              f"機遇一致率 {aat.get('chance_agreement')}、kappa {aat.get('kappa')}、單尾 p 值 {aat['p_value']}"
              f"（門檻：n ≥ {aat.get('min_items', 10)}、一致率 ≥ {aat.get('min_agreement', 0.8)}、p < 0.05；"
              f"{aat.get('excluded', 0)} 個項目未納入{_excluded_reasons(aat)}）。",
              f"- 不採納安全性{'通過' if rej.get('passed') else '未通過'}：{rej.get('n', 0)} 筆無監督不採納經人工裁決，"
              f"其中 {rej.get('misses', 0)} 筆為真陽性；漏放率上界 {rej.get('miss_rate_upper')}"
              f"（門檻 ≤ {rej.get('max_miss_rate', 0.05)}，信賴水準 {rej.get('confidence', 0.95)}）。", ""]
    L += ["## 8. α 跨期追蹤（assessment #49）", ""]
    if mode != "live":
        L += ["僅 live 校準寫入 `calib/history.json`；本次為 mock，數字只驗證方法，不追加、不比較。", ""]
    else:
        same = comparable_history(history or [], version)
        held = [h for h in same if h.get("pooled_alpha") is not None]
        if not history:
            L += ["尚無跨期紀錄：這是第一次 live 校準，`calib/history.json` 從下次起可比較。", ""]
        elif not same:
            L += [f"沒有同一交換版本（v{version}）的前期紀錄：`calib/history.json` 的 {len(history)} 筆前期紀錄以另一版的回覆計數方式產生"
                  "（docs/adr/0001-reply-outcome-accounting.md），拒答、無效與截斷的數字不可比較，本次為此版本的第一期。", ""]
        else:
            if pool.pooled is None:
                L += ["本次的合併 α 無法定義（GLOSSARY.md：Pooled alpha），不比較。"]
            elif not held:
                L += [f"沒有同一交換版本（v{version}）且記有合併 α 的前期紀錄：`calib/history.json` 的 {len(same)} 筆同版前期紀錄只記"
                      "逐樣本平均（`global_alpha`），不與合併 α 比較；合併 α 自本次起記錄，下次起可比較。"]
            else:
                prev = held[-1]
                delta = round(pool.pooled - prev["pooled_alpha"], 4)
                L += ["| 日期 | 合併 α |", "|---|---:|"]
                for h in held[-5:]:
                    L.append(f"| {h['date']} | {h['pooled_alpha']:.4f} |")
                L += [f"| {today}（本次） | {pool.pooled:.4f} |", "", f"與前期（{prev['date']}）差值：**{delta:+.4f}**。"]
                if delta <= -0.1:
                    L += ["", "**合併 α 較上次 live 校準下降超過 0.1 — 採用本次建議權重前，先調查 panel 組成、模型版本或提示詞的變更。**"]
            prev_pair = same[-1].get("judge_agreement") or {}
            if prev_pair:
                L += ["", f"與同版前期（{same[-1]['date']}）的 judge 家族兩兩一致率：", "",
                      "| 家族對 | 本次一致率 | 前期 | 差值 |", "|---|---:|---:|---:|"]
                for k in sorted(pair):
                    pv = prev_pair.get(k)
                    L.append(f"| {k} | {pair[k]:.3f} | {pv:.3f} | {pair[k] - pv:+.3f} |" if pv is not None
                             else f"| {k} | {pair[k]:.3f} | n/a | n/a |")
            L.append("")
    L += ["## 9. 如何重跑（真實模型）", "", "```bash",
          "python3 scripts/calibration_run.py --mode live --config config/mara.yaml   # check-config → mara review 每個樣本 → calibrate --mode live",
          "```", ""]
    return "\n".join(L)


def latest_record(date: str, mode: str, families, aat: dict, alpha, pooled_alpha: float | None = None) -> dict:
    """What calib/latest.json holds: the Evidence record policy P8 reads (mara.evidence.header_fields first), the
    Alternative Annotator Test, the mean of the reviews' alpha (`global_alpha`) and the pooled alpha (GLOSSARY.md:
    Pooled alpha)."""
    return {**header_fields(date, mode, families), "aat": aat, "global_alpha": alpha, "pooled_alpha": pooled_alpha}


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--out-dir", default="calib-out")
    ap.add_argument("--samples-dir", default="calib/samples")
    ap.add_argument("--mode", default="mock", choices=["mock", "live"])
    ap.add_argument("--report", default=None)
    ap.add_argument("--date", default=None, help="YYYY-MM-DD (default: today)")
    ap.add_argument("--config", default=None, help="MARA config whose `training` block applies G-13 (default: <workspace>/config/mara.yaml)")
    args = ap.parse_args()
    try:
        when = dt.date.fromisoformat(args.date) if args.date else dt.date.today()
    except ValueError:
        raise SystemExit(f"--date must be YYYY-MM-DD, got {args.date!r}") from None
    if when > dt.date.today():
        # the date names the report, calib/latest.json and the history row; policy P8 and governance
        # checks G-8/G-9 measure freshness from it, so a future date would keep a stale Evidence record "fresh"
        raise SystemExit(f"--date {when.isoformat()} is in the future; a calibration records a run that happened")
    date = when.isoformat()
    out_dir = Path(args.out_dir) if Path(args.out_dir).is_absolute() else ROOT / args.out_dir
    samples_dir = Path(args.samples_dir) if Path(args.samples_dir).is_absolute() else ROOT / args.samples_dir
    ws = Workspace.from_env()
    anchors = anchor_paths(ws)
    training = training_requirement(ws, Path(args.config) if args.config else None)
    runs = load_runs(out_dir, samples_dir, anchors["decisions"], training)
    if not runs:
        raise SystemExit("no calib-out/*/report.json found; run `mara review` on the samples first")
    modes = sorted({rep.get("provider_mode", "?") for _, rep, _ in runs})
    if args.mode == "live" and modes != ["live"]:
        raise SystemExit(f"--mode live refused: the runs under {out_dir} were produced in provider mode(s) {modes}; a mock run cannot be labelled live")
    if args.mode == "live":
        for _, rep, _ in runs:
            digest = rep.get("config_hash")
            manifest = rep.get("provider_manifest", [])
            if (not manifest or any(p.get("type") not in {"anthropic", "bedrock", "gemini", "openai_compatible"} for p in manifest)
                    or not isinstance(digest, str) or not digest.strip() or not rep.get("revision")):
                raise SystemExit("--mode live refused: missing or non-live provider provenance")
        if any(rep["config_hash"] != runs[0][1]["config_hash"] for _, rep, _ in runs):
            raise SystemExit("--mode live refused: reviews used different configurations. "
                             "Re-run all samples with one config in a separate output directory.")
        leaked = sorted(s for s, rep, _ in runs if "labels.json" in (rep.get("coverage") or {}).get("included", []))
        if leaked:
            # defence in depth behind repo_map's calibration_answer_key exclusion: a run made before it
            # (or by a build without it) showed the models the answer key, so its numbers are worthless
            raise SystemExit(f"--mode live refused: the answer key labels.json was in the reviewed bundle of {leaked}; "
                             "re-run the reviews with this version (scripts/calibration_run.py)")
        # a failed call (docs/adr/0001-reply-outcome-accounting.md) is no model's answer: its role's findings, context
        # view, skeptic verdicts, red-team probes or votes are missing, and the metrics would measure the outage
        failed = [f"{s}: {f}" for s, rep, _ in runs for f in failed_calls(rep)]
        if failed:
            raise SystemExit("--mode live refused: these reviews hold failed calls; make every family's endpoint "
                             "reachable and re-run the reviews (scripts/calibration_run.py):\n  " + "\n  ".join(failed))
        # a review whose source the secret preflight kept on the host (mara.review_status.secret_preflight) was seen by
        # no model: it measures no family, and a calibration of it would write an Evidence record of nothing
        blocked = sorted(s for s, rep, _ in runs if egress_blocked(rep))
        if blocked:
            raise SystemExit(f"--mode live refused: the secret preflight blocked source egress in the reviews of {blocked}: read the "
                             "gitleaks run in each one's report.json tool_health (it did not run, or found a secret the answer key "
                             "does not declare), then re-run the reviews (scripts/calibration_run.py)")
    stats, families = family_metrics(runs)
    if args.mode == "live" and not families:
        raise SystemExit("--mode live refused: no family's reviewer was called and no family found anything in these reviews; "
                         "there is no family to record in calib/latest.json")
    try:
        check_reports(ws.root, runs, live=args.mode == "live")
    except (OSError, ValueError) as exc:
        raise SystemExit("invalid partition manifest or non-calibration report") from exc
    rates = audit_rates(runs, families)
    measured = admission_measurements(runs, families)
    refuted = refutation_rates(runs, families)
    pool = alpha_pool(runs)
    pair, alpha = judge_agreement(runs)
    rel, n_items, post = dawid_skene(runs)
    model_eval = load_model_eval(ws)
    panel = load_panel(ws, Path(args.config) if args.config else None)
    weights = suggest_weights(stats, rel, families, model_eval, rates=rates, refuted_rates=refuted, panel=panel)
    aat = alternative_annotator_test(runs, load_decisions(anchors["decisions"]), post, training)
    tool_labels = load_tool_labels(out_dir)
    recall_rows = tool_recall(runs, tool_labels)
    history_path = anchors["history"]
    history = load_history(history_path)
    version = exchange_version(runs)
    n_tool_labels = sum(len(rs) for per in tool_labels.values() for rs in per.values())
    text = render(runs, stats, families, rates, pair, pool, rel, n_items, weights, args.mode, date, model_eval,
                  aat=aat, history=history, tool_recall_rows=recall_rows, tool_labels=n_tool_labels,
                  version=version, admission=measured)
    out = Path(args.report) if args.report else ROOT / "docs" / f"calibration-{date}.md"
    out.write_text(text, encoding="utf-8")
    append_history(history_path, date, args.mode, alpha, pair, version, pooled_alpha=pool.pooled)
    if args.mode == "live":
        latest = anchors["latest"]
        latest.write_text(
            json.dumps(latest_record(date, args.mode, families, aat, alpha, pooled_alpha=pool.pooled), ensure_ascii=False, indent=2) + "\n",
            encoding="utf-8",
        )
    print(f"wrote {out}")
    print(f"AAT: n={aat['n']} agreement={aat.get('agreement')} chance={aat.get('chance_agreement')} p={aat.get('p_value')} "
          f"rejections={aat['rejection']['n']} misses={aat['rejection']['misses']} miss_upper={aat['rejection']['miss_rate_upper']} "
          f"passed={aat['passed']}"
          + (f"（{aat['why']}）" if aat.get("why") else ""))
    print(f"tool reference labels: {n_tool_labels} finding(s) from {len(tool_labels)} sample(s)")
    for fam in families:
        w = weights[fam]
        lo, hi = w["f1_interval"]
        print(f"{fam:10s} P={w['precision']:.2f} R={w['recall']:.2f} F1={w['f1']:.2f} [{lo:.2f}, {hi:.2f}] DS={w['ds_reliability']} "
              f"computed={w['weight']} suggested={w['suggested_weight']}")
    if because := suggestion_reason(weights):
        print(f"equal weights suggested: {because}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

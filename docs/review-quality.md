# Review quality

Register samples in `$MARA_HOME/calib/partitions.json` before a trial. The workspace defaults to the working directory.
Use a stable project name across forks. Copy target_id, revision and coverage.content_hash from a review of the exact
input, or derive them locally with `ReviewedContent.of_bundle(build_context(sample_path))`. Keep this register, gate
labels and human decisions outside the reviewed tree. Example values below stand for real identifiers.

```json
[
  {"sample":"a","project":"orders","split":"calibration","target_id":"id-a","revision":"rev-a","content_hash":"hash-a"},
  {"sample":"b","project":"ledger","split":"blind","target_id":"id-b","revision":"rev-b","content_hash":"hash-b"}
]
```

Use regression for known cases, calibration for tuning, validation for selecting a frozen configuration and blind for
the held-out result. One project, target or digest cannot cross partitions. Duplicate samples and duplicate reviewed
content are refused. Related projects with different names and digests still require human grouping. Freeze the register
and configuration before inspecting blind results. Use a fresh blind partition after tuning on a previous result.

Live calibration requires the register and the full calibration partition. The runner checks bundles before review.
Standalone calibration checks reports and rejects conflicting model identities before writing policy evidence.
Mock calibration accepts an absent register.
The quality command always requires the register. Protect it from changes by the reviewed project.

Prepare an independent list of gate labels for one whole partition. Use pass for an expected pass, block for a required
block and critical for a required block whose miss needs separate tracking. Optional measurements must be non-negative.

```json
[{"sample":"b","expected":"critical","latency_seconds":38,"cost_usd":0.12,"human_minutes":4}]
```

With one report per sample at `runs/<sample>/report.json`, run

```sh
.venv/bin/python scripts/review_quality.py --runs runs --split blind --labels held-out/labels.json
```

The command prints JSON and never writes policy evidence or weights. It requires all labels once, matching reviewed
content and one mode, scope, config hash and exchange version. Use trusted report files. These consistency checks
cannot authenticate a report, establish semantic correctness of a quote or prove that two model families are unrelated.

## Reading the result

- A positive gate prediction is a block. Precision is correct blocks over blocks, recall is correct blocks over expected
  blocks, F1 is their harmonic mean. False blocks use expected passes as denominator. Critical misses use expected
  critical blocks. Only completed reviews contribute. Check incomplete rates, reasons and critical_incomplete alongside
  those numbers. Refusals use calls per role. Retries can add calls. Position flips count affected findings.
- Each proportion includes hits, total, value and a two-sided Wilson 95% interval. Empty denominators give null.
  F1 and timing summaries are point estimates. Latency p95 uses the nearest rank. Correlated calls, citations or
  repeated revisions of one project can make intervals too narrow. These summaries set no release threshold.
- Each citation has a verification flag. Failure reasons distinguish missing files, invalid lines, mismatches and text
  outside the delivered view. A context item only supplies its own location and whitespace-normalised quote.
  The existing three-line tolerance for matching source still applies. One failed citation sends the claim to a human.
- Report JSON preserves raw ballots and jury counts. The Markdown jury section explains missing and invalid families,
  thresholds and the jury and final outcomes. See ADRs 0003, 0005 and 0008.
- Apply the workspace training rules with the same config used for the trial (`--config` overrides the default).
  Review decisions in `calib/decisions` through the existing adjudication workflow. Only usable decisions on the same
  reviewed content and claim count. The override rate compares reversals with all settled jury outcomes that received
  usable feedback. Resolved abstentions, contradictory keys, unanswered claims and malformed records stay separate.
  The gate is the reported final gate. Check resolved_by_human and use reports made before adjudication for a model-only
  baseline. Keep the independent gate labels separate from the feedback being evaluated.

## Regression matrix

| Boundary | Cases | Tests under tests/ |
| --- | --- | --- |
| Input | Fences, canaries, malformed citations, cross-batch context | test_prompt_fences.py, test_panel_integrity.py |
| Reply | Empty, refusal, truncation, invalid items and incomplete gates | test_reply_exchange.py, test_review_status.py |
| Jury | Missing, mixed, duplicate, flipped and valid ballots, co-reporters | test_panel_integrity.py, test_jury_quorum.py |
| Decision | Accept, reject, drop, abstain, corroborate, gate severity | test_jury_outcome.py, test_finder_corroboration.py, test_gate_severity.py |
| Measurement | All four gate outcomes, incomplete critical, overlap, feedback and intervals | test_review_quality.py, test_decisions.py |

## Register and compare

Prepare a JSON list of objects containing sample, project and split. Each sample names a directory under the same
parent. Keep the plan and the register outside the inputs.

```sh
.venv/bin/python scripts/register_reviews.py --samples corpus --plan plan.json
.venv/bin/python scripts/review_quality.py --runs current --baseline-runs previous --split blind --labels answers.json
```

The first command reads all local samples, refuses incomplete bundles and creates the register exclusively. It checks
cross-partition pairs for at least 90% Jaccard similarity of distinct whitespace-normalised nonempty lines. This heuristic
can flag shared boilerplate and miss rewrites. A manually supplied register cannot establish that this check ran.
Give the calibration runner only the calibration directories, at their registered paths. Keep other partitions separate.

The second compares the same labels and reviewed content across two configurations within one mode, scope and exchange
version. One correct completed gate earns one point. An error or incomplete review earns zero. Average changes within
projects, then weight each project equally. The interval takes percentiles of 2,000 paired resamples of projects using
a fixed seed. The default ten-project minimum is a reporting convention, configurable with --min-projects, not a power
calculation. Below it there is no interval. A wholly negative interval signals regression. Inspect critical regressions
even when the interval crosses zero. Family refusal counts and multiple served model identifiers aid interpretation.

## Evidence and independence

Reports separate citation verification from the assessment of recorded evidence. A direct reachability contradiction
with the red team or an empty argument requires human judgement. Skeptic refutation keeps the existing tier D and
rejection review rules. Partial support is descriptive. These checks cannot prove that arbitrary prose follows from code.

P3 checks configured live model names across families. During scoring a name shared across families, an empty model
name or multiple served names on a seat invalidates affected votes and sends the panel's results to human review.
Identifiers are case-insensitive. Providers that omit served names leave only configured names to compare.
Different identifiers cannot establish independent deployments or unrelated training data.

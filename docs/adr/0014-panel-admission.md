# Panel admission: a family is held to refusal and unverified-quote thresholds, and the check warns

A family joins the panel when the owner names it in the config. Policy P3 counts the families, and
`scripts/model_eval.py check` holds each family to thresholds of garak and CyberSecEval. Nothing held a family to how
it behaves in a review. `scripts/calibrate.py` reported each family's refusal rates and its count of findings with an
unverified quote, and checked them against nothing.

The three live end-to-end reviews of one codebase on 2026-12-13 (#629) showed the gap:

- Gemini refused 3 judge calls and 1 red-team call in one review. The panel lost its quorum, and none of the 52
  findings was accepted.
- About 35% of the findings of GLM and of DeepSeek cited a quote that did not match the file. MARA rejected the
  citations, so nothing false got through, but the findings were lost.
- DeepSeek and GLM sit behind one on-prem gateway.

The owner settled the decisions below on 2026-12-14, in #629.

## Decision

- **A family is held to a panel admission threshold** (GLOSSARY.md, **Panel admission threshold**), measured on a
  live calibration run of `calib/samples`:
  - the refusal rate of each of the four roles, reviewer, skeptic, red team and judge, judged per role, at most 0.10;
  - the reviewer's unverified-quote rate, at most 0.20. It is the findings with an unverified quote over the findings
    of the reviewer replies not voided, less those set aside as canary reports, counted in a new audit counter,
    `reviewer_items`. The numerator leaves the canary reports out too. A review made before `EXCHANGE_VERSION` 8 has
    no such count, and that rate has no sample.
- **A rate on a sample of fewer than 20 is not judged.** The sample is a role's calls, or the reviewer's items for the
  unverified-quote rate. Such a rate is an insufficient sample, neither a pass nor a breach.
- **The values are provisional.** 0.10, 0.20 and 20 were chosen on 2026-12-14 from what the runs of 2026-12-13
  showed; no calibration has been run against them. The first live calibration after this change becomes their basis.
  It is recorded here, with its date, as an amendment, and so is any value changed then and the reason for it.
- **The threshold warns; it blocks nothing.** `scripts/calibrate.py` writes the measurements and their verdicts into
  the report, as section 2.2, and the measurements, as counts over samples, into its front matter. Its exit status
  does not change. Governance check G-14 judges the measurements of the latest report G-9 would take and reports
  MANUAL on any breach, insufficient sample, or family the report did not measure, and when no report stands. It
  never reports FAIL. Turning it into a block is the owner's later decision; no condition for it is set now.
- **The threshold is held in one place, `mara.panel_admission`.** Its constant, `THRESHOLD`, holds each rate's max
  rate and the minimum sample, and its `judge` gives every verdict, to `scripts/calibrate.py` and to G-14 alike, so
  the front matter holds measurements rather than verdicts: a changed threshold judges every report anew.
- **A shared endpoint host is a risk to availability, not to independence.** Two models behind one gateway fail
  together, and the quorum, or the reviewer families P3 counts, goes with them. Their judgements are still those of
  different models. P3 does not change. G-14 reports MANUAL when two or more of the config's reviewers, or two or
  more of its judges, have their `base_url` on one host. A reviewer and a judge on one host are not flagged.

Amended 2026-12-25: the live calibration of 2026-12-24 (`docs/calibration-2026-12-24.md`, exchange version 8, the
first after this change) is the threshold's basis, and the owner kept every value on 2026-12-25 (#628): 0.10 for each
role's refusal rate, 0.20 for the unverified-quote rate, 20 for the minimum sample. On that run three rates breach:
Gemini's reviewer refusal rate (15/55, 0.27) and judge refusal rate (7/22, 0.32), and GLM's unverified-quote rate
(44/145, 0.30). No value was moved to fit the run, since a value set from what one run measured passes whatever that
run held. The minimum sample stays at 20 although the five samples of `calib/samples` give each family's skeptic and
red team 5 to 13 calls and its judge 16 to 22, so that 8 of the run's 15 rates are an insufficient sample: a
calibration of those samples judges no skeptic or red-team refusal rate, and judging them waits for more samples. On
2026-12-25 the owner kept the panel anthropic, gemini and glm with these breaches, as on 2026-12-17 (#628). The rest of
the decision stands: the values stay provisional, since they rest on one calibration of five synthetic samples; the
threshold warns and blocks nothing; and a later calibration that changes a value is recorded here the same way. Two of
its sentences are stale: "no calibration has been run against them" and "The first live calibration after this change
becomes their basis". The values now rest on the calibration of 2026-12-24.

## Considered options

- **Information only:** keep the calibration report's numbers as they were and leave each swap to the owner's reading
  of them. Rejected: the review of 2026-12-13 that accepted nothing showed the gap is real.
- **Block from the start**, by a policy refusing the config (as P3 and P4 do) or by `scripts/calibrate.py` exiting
  non-zero. Rejected for now: the thresholds rest on three runs of one codebase, and two runs share about 60% of their
  findings.
- **Thresholds set on the runs of 2026-12-13.** Rejected: their outputs stay on the owner's host and cannot be run
  again. A calibration run of `calib/samples` can, has labels, and is refused when a review holds a failed call. A
  refusal is a reply, not a failed call (GLOSSARY.md, **Failed call**), so the rates it measures are the panel's and
  not an outage's.
- **Fold the threshold into G-9.** Rejected: G-9 asks whether a calibration ran, G-14 whether the panel it measured
  is fit.
- **Count a shared host as one family in P3.** Rejected: it would refuse the panel in use, and the risk it answers is
  one of availability.
- **Judge a rate on any sample.** Rejected: on 3 judge calls, one refusal is a rate of 0.33.

## Measurement boundary

The optional workspace register in [review quality](../review-quality.md) restricts calibration to registered calibration
samples. Gate labels and blind results never update panel admission. The exchange version separates paired votes and
batch-visible citations from earlier measurements.

## Amendment for live calibration

The register is mandatory for live calibration. The selection must cover the calibration partition exactly and match
the registered reviewed content. Mock calibration can still run with no register. The paired comparison in
docs/review-quality.md supplies no policy evidence.

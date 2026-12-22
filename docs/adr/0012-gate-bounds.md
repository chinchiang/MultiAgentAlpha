# Gate bounds: policy P4 bounds every setting that can loosen the jury, not only two of them

Policy P4 (`mara.policy.p4_gate_bounds`) bounded two settings: the self-family discount (at most 0.5) and the
agreement below which a finding goes to a human (at least 0.3). Three other settings decide how the judges' votes on a
finding become its jury outcome, and the config held each only to its type's range. Each of them can loosen the jury:
the judges' true-positive votes can end in a rejection, which lets the gate pass, or a split can end in an acceptance
with no human. The review stays complete either way, because both are jury outcomes like any other
(docs/adr/0005-jury-outcome.md).

- **A judge's `weight`** could be 0 (`ModelSpec.weight`, 0 to 2). A zero-weight family still counts toward the
  quorum, but its vote moves the weighted score by nothing. Two such families voting true positive score 0, and the
  finding is rejected.
- **`gate.accept_threshold`** could be anything from 0 to 1. At 1.0, two true positives and one needs-human (0.83) are
  rejected. At 0.5 or below, one true positive against one false positive is accepted on the score alone.
- **`gate.min_independent_judges`** could be 1. One family independent of the finders then decides the finding, and
  with one family there is no agreement to check.

## Decision

The owner chose each bound on 2026-12-13. P4 now also fails a config that leaves any of them:

- **Every judge's `weight` is at least 0.25** (`MIN_JUDGE_WEIGHT`). Only a judge's weight is read: the jury takes
  each judge family's weight from its judge (`mara.scoring.jury.Jury.from_config`). A model that only reviews is not
  bounded. `scripts/calibrate.py`'s `suggest_weights` clamped its suggestion to 0.2 to 2.0 after every discount, so
  it could suggest a weight P4 refuses; it now clamps to `MIN_JUDGE_WEIGHT` to 2.0. A family calibration suggests at
  that floor is one to replace or take off the judges, not one to keep as a vote that counts toward the quorum and
  weighs almost nothing.
- **`gate.accept_threshold` is above 0.5 and at most 0.6667** (`MIN_ACCEPT_THRESHOLD`, exclusive, and
  `MAX_ACCEPT_THRESHOLD`). Two true positives against one false positive, the three judges weighing the same, score
  0.6667 (`weighted_consensus` rounds to four places, and a finding is accepted at a score at least the threshold), so
  at the upper bound they are still accepted; at 0.67 they would not be. Above 0.5, one true positive against one false
  positive (0.5) is not accepted on the score alone. The configs MARA ships use 0.6. The owner first chose 0.67, on the
  premise that it accepts two against one, and moved the bound to 0.6667 once the rounding showed it does not.
- **`gate.min_independent_judges` is at least 2** (`MIN_INDEPENDENT_JUDGES`). No upper bound is set. A quorum the
  panel cannot meet sends every finding to a human, which errs towards refusing the gate, and `mara check-config`
  already warns of it.

As with every policy, a config that fails P4 does not load (`MaraConfig`'s validation), so `mara review` refuses it.
`mara check-config` lists the reason.

Amended by ADR 0015 (docs/adr/0015-lone-judge-family.md): P4 also refuses judge weights under which a lone judge
family decides a jury outcome, since the bound on each judge's weight above relates no weight to another's. The bounds
above stand as they were decided. The sentence that `suggest_weights` "now clamps to `MIN_JUDGE_WEIGHT` to 2.0", so
that it no longer suggests a weight P4 refuses, no longer holds: a set of weights within those clamps can be one P4
refuses under ADR 0015, until #655 holds the suggestion to it.

## Considered options

- **Leave the bounds to the schema** (`ge=`/`le=` on the fields): rejected. The schema says what a value can mean;
  a policy says what the organisation allows. P4 is where the gate's limits are listed, checked and reported (README,
  "Policies enforced by the config"; `mara check-config`), and splitting them between two places would hide some of
  them.
- **Exclude a zero-weight family from the quorum instead of bounding the weight:** rejected. It would keep a judge
  whose votes do not count in the panel. A low weight is a calibration result that calls for replacing the judge, not
  for silently judging without it.
- **Bound `min_independent_judges` above by the number of judge families:** not taken, by the owner's choice. A
  quorum that cannot be met refuses nothing on its own and sends findings to a human.
- **A wider accept range (0.5 to 0.75), 0.67, or a fixed 0.6:** not taken, by the owner's choice. 0.75 and 0.67
  both reject a 2-to-1 majority of three independent judges. A fixed value would make every calibrated adjustment a
  policy change.

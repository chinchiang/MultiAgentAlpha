# Lone judge family: policy P4 refuses judge weights under which one family decides a jury outcome

Amends ADR 0012 (docs/adr/0012-gate-bounds.md): P4 bounded each judge's weight from below and nothing related one
judge's weight to another's. A judge's `weight` may be anything from `MIN_JUDGE_WEIGHT` (0.25) to 2.0, so one weight
could be eight times another, and the weighted score lets a heavy family outvote every other judge of a finding (#652).

On a panel where a finding has three independent judges (four judge families, one of which does not review), weights
2.0, 0.25 and 0.25 let the heavy family decide alone. Voting true positive against two false positives, it scores 0.8,
the agreement proxy is 0.5, and the finding is accepted at evidence tier B with no human. Voting false positive against
two true positives, it scores 0.2 and the jury rejects the finding. A bound on the panel's weights as a whole does not
close this: a finding's votes come only from the judge families independent of it, the judges less its finders and
co-reporting families, and of those only the ones whose replies were not voided. "No judge outweighs the sum of the others" admits weights 1.0, 1.25, 0.5 and 0.25, yet on a
finding the first family found, the second outvotes the last two (1.25 / 2.0 = 0.625, accepted at the 0.6 threshold).

Where a finding has only two independent judges, a split already goes to a human: its agreement proxy is 0.25, below
the 0.3 P4 holds `gate.human_threshold_alpha` to (docs/adr/0012-gate-bounds.md; docs/adr/0005-jury-outcome.md gives the
0.25). So on a panel of three judge families that all review, with no other family reviewing, as `config/mara.yaml`'s,
the weights decide nothing alone whatever they are.

## Decision

The owner chose, in triage on 2026-12-22, that P4 checks the outcome itself: it fails a config under which a lone
judge family (GLOSSARY.md) decides a jury outcome.

- The sets of judges read are those that can vote on a finding. Its votes come from the judge families independent of
  it, the judges less its finders and co-reporting families, which are reviewer families and at least one; any of
  those judges may give no valid vote (its replies voided), and the quorum then counts the rest. So every set of judge
  families that leaves out at least one reviewer family is read, with at least two families and
  `gate.min_independent_judges` in it.
- In each set, each family is taken as the lone one, voting true positive against false positives and then false
  positive against true positives.
- It decides when the weighted score accepts the finding on its true positive, or leaves the score under
  `gate.accept_threshold` on its false positive, with the agreement proxy at or above `gate.human_threshold_alpha`.

`mara.scoring.jury.lone_family_decisions` measures the score and the agreement as the jury does, and P4 reads it. The
reason names the first decision (the smallest set first, then by the families' names), the families it decides against
and their weights. The human queue's tightening raises the agreement threshold, and may lift the tier C human reason
(`human_queue.tighten_exclude_tier_c`); P4 reads the untightened, lower threshold, and no human reason but the
agreement's, since the others only take a decision from the jury.

Equal weights pass on every panel P4 admits: two independent judges against one score 0.6667, which ADR 0012 made the
accept threshold's upper bound for that reason. `MIN_JUDGE_WEIGHT`, the 2.0 upper limit, the accept threshold's bounds
and the quorum are unchanged. `scripts/calibrate.py`'s suggested weights are held to the new rule in #655.

## Considered options

- **A fixed bound on the ratio of two judges' weights:** not taken, by the owner's choice. The ratio that is safe
  depends on how many independent judges a finding has and on the accept threshold, so one value either refuses weights
  that decide nothing or admits weights that do.
- **A jury rule instead of a bound:** send to a human every finding whose weighted outcome differs from the majority of
  the families that voted, whatever the weights. Not taken, by the owner's choice: it adds a human reason and changes
  how reviews end, where P4 refuses the config before any review, as ADR 0012 has every bound of the jury do.
- **"No judge outweighs the sum of the others":** rejected. It reads the panel as a whole, and a finding's independent
  judges are fewer (above).

## Amendment for missing independent judges

ADR 0005 now requires a human decision when any independent judge is absent. P4 therefore considers only sets
containing every judge family outside the reviewer pool. Only reviewer families can be excluded as finders or
co-reporters. A voting subset alone no longer identifies the outcome in the exhaustive test. The same subset can
represent a full independent panel on one finding and an incomplete panel on another.

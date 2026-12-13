# Claim identity: a decision binds to one claim, and every family that made it is a finder for independence

Two findings could share one queue key. The reviewer round keeps a finding whose quote is verified apart from one
whose quote is not (`mara.reviewer_round.dedupe`): merged, the unverified one, possibly fabricated, would inherit the
other's acceptance. It also keeps findings of different dimensions apart. But the v2 queue key held only the reviewed
content, the file, the line and the weakness, so both findings of such a pair had the same key. `mara.human_queue.settle`
records a decision on every consensus row whose finding has the decision's key, and the final outcome follows the
decision (docs/adr/0003-human-resolution.md).

- **What went wrong.** Family A reports a Critical CWE-89 at `app.py:42` with a verified quote; the jury accepts it and
  the gate blocks. Family B reports the same weakness at the same line with a quote that is not in the file; that
  finding needs a human. The adjudicator reads B's claim, rightly finds it false (the quote is invented) and labels the
  ticket a false positive. On the next review of the same content, the decision settles both rows: A's finding becomes
  rejected and the gate passes, on a ruling about a claim the adjudicator never saw.
- **The same pair broke judge independence.** B's finding was not merged into A's, so B was not among A's finders. The
  ballot round therefore let B judge A's finding as an independent family, at full weight and counted toward the
  quorum, although B had already reported it.

## Decision

- **The queue key is the identity of one claim** (GLOSSARY.md, **Queue key**). A v3 key holds the reviewed content,
  the finding's dimension, the file and line of its first provenance, its weakness, and whether its quote is
  verified (every provenance verified, as dedupe reads it). These are the fields dedupe keeps findings apart by. The
  two fields the key adds are decided by MARA, not written by a model: the dimension is the reviewer call's, and the
  verification is MARA's check of the quote against the file. So the key moves no more between re-reviews of the same
  content than the v2 key did, and a decision settles the claim again as ADR 0003 asks. When a re-review verifies a
  quote it did not verify before (or the other way round), the key changes and the finding goes back to a human. That
  costs a person's time; it never settles a claim the person did not rule on.
- **Dedupe reads findings in place order, whatever order it is given them in.** A merged finding's line moves when a
  stronger member replaces it. Read in place order, a merged finding takes no member after the first member of a later
  merged finding of its dimension, weakness and verification, so the two never lie at one line and never share a v3 key.
  The reviewer round already sorted findings into that order before dedupe, so no review merged differently; dedupe now
  sorts them itself, with the same order (`mara.reviewer_round.place_order`), so the property holds of dedupe alone.
  `tests/test_claim_identity.py` checks it on generated reviews in no particular order. When a part of the reviewed
  content is unknown, a finding's key is the legacy key of its place, which names no claim. No decision binds to such a
  review: `mara.decisions.select` excludes every decision as `unbound`.
- **A v2 decision stays well-formed and is never usable.** A record whose key is the v2 key of its own fields still
  answers its ticket, so the key is not filed again (docs/adr/0002-usable-decisions.md). It is not usable, for the
  reason `legacy_key`: it names a place, not a claim. A decision's selection is read by more than the settling of
  findings: calibration adds a true positive as a label by its location, and the shadow-phase false-positive rate
  counts every usable decision. So a v2 record is excluded where decisions are selected, not only left unmatched by
  key. Its claim is asked again under its v3 key. When the change was made, `calib/decisions/` held no decision and
  no ticket had been filed.
- **Every family that made the claim is kept out of judging it as an independent family** (GLOSSARY.md,
  **Co-reporting family**). Dedupe gives each finding the families of the findings it kept apart at the same place,
  of the same dimension and weakness (a member of each at one place), as `co_reporter_families`. For who judges they count as finders: a co-reporting
  family is not independent of the finding. Its vote carries the self-family discount, it does not count toward the
  quorum, and the skeptic and red team are picked outside it. They are not finders for anything that reads how many
  families support the claim. Finder corroboration counts the finders alone, so a fabricated quote does not stand in
  for a second family's support. The agreeing families behind evidence tier B are counted the same way, and so is
  the "Found by" line of the human queue.

## Considered options

- **Settle only the rows the human queue listed:** rejected. Which rows the queue lists depends on the jury, and the
  jury can conclude differently on a re-review, so the same decision would settle different findings from one review
  to the next. An identity that names the claim settles the same finding every time.
- **Put the quote (or its digest) in the key:** rejected. A model quotes a different span of the same code from one
  run to the next, so almost no decision would bind on a re-review, and every finding would go back to a human.
- **Treat a v2 record as not well-formed:** rejected. Its ticket would be filed again on every review although a
  person answered it, which is the duplication ADR 0002 avoided.
- **Add the co-reporting families to `finder_families`:** rejected. Finder corroboration lets a finding that two
  families found reach its quorum on one independent judge. Counting a family whose quote was not in the file as the
  second would loosen the quorum, where this change is meant to tighten independence.

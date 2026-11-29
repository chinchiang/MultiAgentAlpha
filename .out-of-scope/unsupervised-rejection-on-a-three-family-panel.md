# Unsupervised rejection on a three-family panel

MARA changes nothing to let policy P8 allow unsupervised rejection on a panel of three judge families that also review,
the panel `config/mara.yaml` ships. On that panel `gate.unsupervised_reject_allowed` stays false and the rejection
review (`GLOSSARY.md`) goes on, so a human keeps looking at what the pipeline puts out by itself.

## Why this is out of scope

P8 allows unsupervised rejection only on a passing Alternative Annotator Test, whose rejection safety is computed on
decided rejections (`scripts/calibrate.py`, `alternative_annotator_test`), and on a three-family panel the jury rejects
no finding. Why it rejects none is in `docs/adr/0005-jury-outcome.md`, the open question as sharpened on 2026-10-15
and the amendment of 2026-11-22 on finder corroboration; the owner's call, the run behind it, and which of the ways
that keep the panel could not fill the test's sample and which were only not taken, are in its amendment of
2026-11-29. That amendment is the decision; this file is here so that the same request is met with it.

What would let the jury reject is a different panel, a fourth judge family or a judge family that does not review.
That is a request of its own, which needs a model endpoint and its credentials, not this one.

## Prior requests

- #481: "Jury rejections are structurally rare, so P8's 59-rejection AAT sample may never fill (ADR 0005's open
  question)"

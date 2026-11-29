# Unsupervised rejection on a three-family panel

MARA changes nothing to let policy P8 allow unsupervised rejection on a panel of three judge families that also review,
the panel `config/mara.yaml` ships. On that panel `gate.unsupervised_reject_allowed` stays false and the rejection
review (`GLOSSARY.md`) goes on, so a human keeps looking at what the pipeline puts out by itself.

## Why this is out of scope

P8 stays locked on a panel of three judge families that also review, for on such a panel the jury rejects no finding
for the Alternative Annotator Test to decide: `docs/adr/0005-jury-outcome.md`, whose amendment of 2026-11-29 is the
decision and states the reasons.

## Prior requests

- #481: "Jury rejections are structurally rare, so P8's 59-rejection AAT sample may never fill (ADR 0005's open
  question)"

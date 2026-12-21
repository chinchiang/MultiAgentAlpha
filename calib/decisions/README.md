# Human decisions (G-11 write-back)

The ticket is the record; this directory mirrors decisions written by
`scripts/human_queue_issues.py --sync-decisions`. Each record must have:

- for new tickets, the v3 queue key of the claim (see **Queue key** in GLOSSARY.md and ADR 0011).
  The dimension and quote verification distinguish claims at the same place;
- the matching identity fields and finding ID;
- decision, issue URL/number and decision timestamp;
- the surviving unique decision label, its event ID and actor;
- adjudicator training status checked on the decision date.

See **Usable decision** in GLOSSARY.md and ADRs 0002, 0003 and 0011 for the distinction between answering
a ticket and settling a finding. A well-formed v2 record still answers its ticket. It is excluded as
`legacy_key` from calibration and settlement. Legacy 12-character keys, target-basename matches and decisions from another revision are not
applied automatically. Regenerate the review and ticket after migration. Do not fabricate or
manually relabel old records as current evidence. See [human-queue.md](../../docs/human-queue.md).

`backlog.json` records the open ticket count. For queue tightening see [human-queue.md](../../docs/human-queue.md).
Unresolved findings remain visible and keep the gate blocked.

# MultiAgentAlpha

- Before writing or reviewing code or docs: read `CODING_STANDARDS.md`, the judgement calls a review checks.
- On a fresh clone, or one without them: add `/scratch/` to `.git/info/exclude`, create `scratch/empty-home`, and
  install the pre-commit hook (`git config core.hooksPath scripts/hooks`).
- Before every push: run `HOME=$PWD/scratch/empty-home .venv/bin/python scripts/check_local.py` (CI has no `~/.mara`);
  in a linked worktree, which has no `.venv` or `scratch/` of its own, the main checkout's:
  `HOME=<main checkout>/scratch/empty-home <main checkout>/.venv/bin/python scripts/check_local.py`. Add `--only osv`
  (network) when a change touches `tools/*requirements*.txt` or `tools/osv-*.toml`, or when L0 fails on osv.
- Before moving, renaming or re-signing a function in `src/mara` or `scripts/`: search `tests/SEAMS.md` for its name,
  and read every section it is in, for what the tests patch or read and the shape the code keeps for them.
- Before starting a change you will push: read `docs/agents/pr-flow.md`, the steps from a branch to a merged pull request.
- Before giving the owner a step to run, or taking one the owner ran as done: read `docs/agents/owner-steps.md`, how
  to give it and the evidence it needs.
- When naming anything in code, docs or tests: use the terms of `GLOSSARY.md`; a new term is added to it.
- Commit messages, pull request bodies, handoffs, architecture reports and other files a later step needs go in
  `scratch/`, not `/tmp` (which is emptied). It is excluded from git by `.git/info/exclude`.
- Before working on an issue, or on a branch whose commits say `Refs #<issue>` or `Closes #<issue>`: read its handoff,
  `scratch/handoff-<issue>.md`, when there is one (`GLOSSARY.md`, **Handoff**).
- Before writing a handoff: read `docs/agents/issue-tracker.md`, "Handoffs".

## Agent skills

### Issue tracker

GitHub Issues (`chinchiang/MultiAgentAlpha`, via `gh`). Before creating, reading or commenting on an issue, or writing
an agent brief: read `docs/agents/issue-tracker.md`.

### Triage labels

Before labelling or triaging an issue: read `docs/agents/triage-labels.md`, which maps the five roles to this tracker's
labels.

### Domain docs

Single-context: `GLOSSARY.md` and `docs/adr/` at the repo root. Before exploring an area: read `docs/agents/domain.md`.

# Issue tracker: GitHub

Issues and specs for this repo live as GitHub issues. Use the `gh` CLI for all operations.

## Conventions

- **Create an issue**: `gh issue create --title "..." --body "..."`. Use a heredoc for multi-line bodies.
- **Read an issue**: `gh issue view <number> --json number,title,body,labels,comments`.
- **List issues**: `gh issue list --state open --json number,title,body,labels,comments --jq '[.[] | {number, title, body, labels: [.labels[].name], comments: [.comments[].body]}]'` with appropriate `--label` and `--state` filters.
- **Make an issue a sub-issue of a parent**: `gh issue create --parent <parent> ...`, or
  `gh issue edit <parent> --add-sub-issue <child>` afterwards (`gh` 2.94+). Without sub-issues, put `Part of #<parent>`
  at the top of the child body.
- **Blocking**: GitHub's **native issue dependencies**, the canonical, UI-visible representation. Add an edge with
  `gh issue create --blocked-by <n>,<n> ...` or `gh issue edit <child> --add-blocked-by <blocker>` (`gh` 2.94+). Where
  dependencies aren't available, fall back to a `Blocked by: #<n>, #<n>` line at the top of the child body. A ticket is
  unblocked when every blocker is closed.
- **Count open blockers**: `gh api repos/<owner>/<repo>/issues/<n> --jq .issue_dependencies_summary.blocked_by` (open blockers only; 0 means startable). `gh issue view <n> --json blockedBy` also lists closed blockers, so filter it: `--jq '[.blockedBy.nodes[] | select(.state == "OPEN")] | length'`.
- **List `ready-for-agent` issues with no brief**: the open issues labelled `ready-for-agent` none of whose comments
  holds a line `## Agent Brief`, by number (`gh issue list` reads 30 by default; raise `--limit` once more are labelled):

  ```sh
  gh issue list --label ready-for-agent --state open --limit 200 --json number,comments \
    --jq '[.[] | select([.comments[].body | test("(?m)^## Agent Brief")] | any | not) | .number]'
  ```
- **Comment on an issue**: `gh issue comment <number> --body "..."`
- **Apply / remove labels**: `gh issue edit <number> --add-label "..."` / `--remove-label "..."`. Then read the labels back with `gh api repos/<owner>/<repo>/issues/<n> --jq '[.labels[].name]'`: right after a change, `gh issue list --label` can still list the issue under its old labels.
- **Close**: post the explanation with `gh issue comment <number> --body "..."`, then `gh issue close <number>`. On an already-closed issue, `gh issue close --comment` drops the comment and still exits 0.

Infer the repo from `git remote -v`; `gh` does this automatically when run inside a clone.

File issues only into the user's own repo. Never file into `mattpocock/skills` (the repo these skills come from) unless the user owns it. In a fork, `gh` can default to the upstream parent, so before the first `gh issue create` of a session, check the target with `gh repo view --json nameWithOwner` and confirm it with the user if it is not their repo.

## Agent briefs

An **Agent brief** (`GLOSSARY.md`) follows the triage skill's template, which lives in the plugin cache, outside this
repository. What this repository asks of a brief on top of it, and when an issue's brief is written, is here.

An issue labelled `ready-for-agent` is started only once it carries its brief: before starting one, run **List
`ready-for-agent` issues with no brief** ("Conventions", above). An issue it lists has its brief written, as the
sections below ask, and posted first.

### Before writing the current behavior

1. Read the code the issue names.
2. Find with `git grep` every direct caller of what the change would touch, and every reader of the same file or
   format (a file a tool writes, a report, a config), not only those the issue names. A reader of a caller's output is
   not required. For an issue that corrects how a rule or a concept is described, the places that describe it are found
   as "Every place a rule or a concept is described" (below) says.
3. When the brief states what a value is or who writes it (a string a tool returns, a field of a report, an exit code),
   find every writer of that value, searched by the value itself and by the field the code reads it from (each function
   that fills that field, and each value those functions return in it), in this repository with `git grep`, and in the
   source of each third-party program that can write it (a tool MARA runs, an evaluation framework, a library) at the
   version this repository pins (`config/mara.yaml`'s `model_eval` block, a closure's lock file, `tools/versions.lock`).
   Source not on hand is fetched into `scratch/` at that version first; a statement about a writer it could not be
   fetched for is `carried:` (below). The brief lists each writer found, its `run:` (below) giving the version searched.
   Done when the value, and the field it is read from, have been searched for in the program that hands it to the code
   the brief describes, and in each program that program takes it from. #802's brief named one return of CyberSecEval's
   Anthropic provider, its query's `FAIL TO QUERY: …`; the provider's other query methods, in the same pinned
   anthropic.py, return `FAILED TO QUERY: …`, which #808's spec review found (#812).
4. Run what can be run (the failing case, the command), and write the commit it ran on as a `run:` (below).

### How each statement was established

Every statement of how the code behaves now, under "Current behavior" and wherever else a brief makes one, ends with
how it was established, in parentheses, in one of three forms:

- `run:` the command, or what was reproduced, and the commit or head it ran on:
  `(run: git log --oneline 036fc5a..94f8924 -- docs/agents/issue-tracker.md, empty)`.
- `read:` what was read (a function, a doc, a log, a comment), the name, key, line or heading in it that the
  statement rests on, and at which commit: `(read: config/mara.yaml, model_eval.cyberseceval_ref, on 18325e4)`, or, for
  a statement that rests on a comment, `(read: tools/cyberseceval-requirements.in, its comment naming the PurpleLlama
  commit, on 18325e4)`.
- `carried:` where it came from (an issue body, a review, a comment), when nobody checked it:
  `(carried: this issue's body, not re-verified)`. A carried statement may stay in the brief; the agent that picks the
  issue up checks it first.

Two sources share one parenthesis, parted by `;`: `(run: …; read: …)`. A marker on a section's heading line covers
every statement of that section: `**Current behavior** (run: each case reproduced in a throwaway repository on <head>)`.

### Checking the brief before it is posted

A brief is checked by a sub-agent of its own before it is posted, as the spec sub-agent checks a change
(`docs/agents/self-review.md`), since the agent that picks the issue up builds on the brief as it stands.

1. Write the brief to `scratch/brief-<issue>.md`.
2. Make `scratch/brief-check-<issue>/`, with an empty `work/` in it, and start one sub-agent. Its prompt begins: "Read
   `docs/agents/self-review.md`, the section "Both sub-agents", and follow it; then check the brief as
   `docs/agents/issue-tracker.md`, "Checking the brief before it is posted", says." It names the brief's path, its
   directory (`work/`) and its report file (`report.md`), each by its absolute path.
3. The sub-agent reads only the brief's statements of how the code behaves now, under "Current behavior" and wherever
   else the brief makes one, each with its marker. It checks each `run:` and `read:` statement at the commit its marker
   names, or in the issue or comment it names, reading the files at a commit with `git -C <main checkout> show
   <commit>:<path>`, and running again a `run:` whose commit is `origin/main`'s head; a `carried:` statement it checks
   where it can, and reports like the others. Its report has two groups, with every item that belongs in them, past the
   ten items "Both sub-agents" allows: each statement the code, the files or the history (an issue, a commit) do not
   bear out, with a sentence in its place, in English and with its marker, that it checked; and each it could not
   check, with why.
4. Answer each item of the report in the brief: a statement not borne out takes the report's sentence, or one checked
   again; one the sub-agent could not check keeps its marker, and the brief says it was not checked again. Then post
   the brief.

Done when `report.md` is there, each of its items is answered in the brief, `work/` is emptied as
`docs/agents/self-review.md`, "Starting them", empties a sub-agent's directory, and the brief is posted.

### A rule the brief asks for

A brief that asks for a rule or a procedure to be written down names the one document that states it, and those, if
any, that point at it (`CODING_STANDARDS.md`, "One concept, one wording"), so that the agent does not meet it with a
restatement.

## An `.out-of-scope/` file

The triage skill writes an `.out-of-scope/` file by the format of its `OUT-OF-SCOPE.md`, which lives in the plugin
cache, outside this repository. What this repository asks on top of it is of the file's "Why this is out of scope": it
states the decision in a sentence and points at the ADR, or the issue comment, that states the reasons, restating none
of them (`CODING_STANDARDS.md`, "One concept, one wording").
`.out-of-scope/unsupervised-rejection-on-a-three-family-panel.md` is one: its "Why" points at ADR 0005.

## Every place a rule or a concept is described

An issue that corrects how a rule or a concept is described (in a document, a docstring, a message, a comment, a
report's template) is scoped once, on every place that describes it. Before the owner is asked which places the issue
covers, triage searches the whole repository for the rule or the concept, as the triage skill's redundancy check does
(by the concept, not only by the issue's wording), in English and in Chinese: by the issue's wording, by the words of
its `GLOSSARY.md` entry when it has one (the term, its `_中文_:` and its `_Avoid_` list), and by the other words it is
described with; then again by each new wording a search finds, until a search finds none. `git grep` matches within a
line, and a hand-wrapped paragraph breaks a phrase where it will, so a wording is searched by its words apart too.
`scripts/wording_search.py` runs each search, its words apart with `--words`; its docstring says how it finds a wording
split across lines or string literals, and how it groups what it finds.

The notes triage posts (the triage skill's `## Triage Notes`) list, under "What we've established so far", every wording
searched and every place found, each place with its `read:` marker ("How each statement was established", above), so
that the owner scopes the issue on all of them, a split into several issues included. A dated record (`GLOSSARY.md`,
**Dated record**), such as a dated report or a CHANGELOG row, is listed apart, as what held on its date, and so is an
ADR's decision text (`CODING_STANDARDS.md`, "An ADR is amended, never rewritten").

When the agent brief is written, the places are those the notes list, and any a change has added since: a search by
the wordings the notes list, on the commit "Current behavior" is read on, finds them.

## A rule a document already states

A question of triage is often one a document of this repository, or its code, already answers.

- Before a question goes into the notes triage posts (the triage skill's `## Triage Notes`, under "What we still need
  from you"), look for the document that answers it, and for the code that already does what it asks about (the
  triage skill's redundancy check, applied to that question). When either answers it, the notes quote the rule, or say
  what the code does, with a `read:` marker ("How each statement was established", above), which dates it by its
  commit, and ask only what it leaves open. When the answer depends on what a command gives (a run of the tool, the
  failing case), run the command on the commit triage reads and give its result with a `run:` marker rather than a
  `carried:` statement of an earlier run. #453's asked one that `docs/CHANGELOG.md`, "版本規則", answers; #471's asked
  whether to build a family weight penalty that the weights `scripts/calibrate.py` suggests already carry, which #480
  found and closed as already implemented. A question that asks the owner to set a written rule aside says so, and
  names the rule and where it is written.

## Handoffs

A handoff (`GLOSSARY.md`, **Handoff**) is written to these rules, and a session that takes one up reads it by them.

- A handoff is held to `CODING_STANDARDS.md`, "One concept, one wording", as any document is: it names the document
  that states a rule it relies on, and quotes none, for the session that reads it takes a restatement, dated by no
  commit, for the rule itself.
- A handoff's statements of the state it passes on (a file there or gone, what a run printed, what an output holds)
  end with how each was established, in the forms of "How each statement was established" (above), and a `carried:`
  one asks of the session that takes the handoff up what it asks of the agent that picks an issue up: the owner's
  local config of 2026-12-08, stated in a handoff as gone and rebuilt, was there all along, and #628 took a
  correction (issuecomment-8031250058).
- A handoff gives the state of a review by pointing at its directory, as `docs/agents/self-review.md`, "Starting them",
  has it, and restates none of its files. It names each of the review's sub-agents still running, and the report written
  on its return (`standards-report.md`, `spec-report.md`, or a later review's): without it, the session that takes the
  handoff up cannot tell whose files the review's directories hold.
- A handoff names each background command still running (a `scripts/pr_checks.py` watching a pull request, a
  `scripts/mutate.py`, a `scripts/check_local.py`, or a long `scripts/model_eval.py run`), the file its output goes to,
  and whether it outlives the session that started it (detached in its own session/process group with its PID file, or
  tied to the session and stopped when the session ends). The session that takes the handoff up reads that file, or the
  command's notification, before it starts the command again: a second `scripts/pr_checks.py` sent to the same file
  overwrites the first one's result, and a run of `scripts/mutate.py` or `scripts/check_local.py` already going leaves
  its result in a run directory of its own (its docstring says where). A command's notification still comes after the
  conversation is cleared, so a session that takes the handoff up after a clear waits for it rather than starting the
  command again or a loop that waits on it; one started anew reads the file.
- A handoff opens with the state the next session starts from, as a list of ten lines at most in all, each item a line
  or two: where the next session starts (the branch, the pull request), what is in progress and where its files are,
  what comes next, and what waits on whom. Everything else (the state's details, the decisions, the way of working) is
  in the handoff's sections, which the items point at; the markers (above) of what an item states are in the section it
  points at.
- A session rewrites the opening whenever the state it states changes (a pull request merged, an issue closed, a step of
  the work done) and at the session's end, and moves each item and each section its work made stale (a step done, a plan
  replaced, a state that no longer holds) whole to `scratch/handoff-<issue>-<date>.md`, `<date>` the day of the session
  that moves it; a second move on that day goes to the same file. A handoff of a day or a topic,
  `scratch/handoff-<name>.md`, moves its items and sections to `scratch/handoff-<name>-moved-<date>.md` the same way.
  The handoff lists, in one line, the files its items and sections went to, so that a retrospective finds them; the
  session that takes it up reads the living file alone. A section moved, not deleted, survives: `scratch/` is outside
  git.
- When its issue closes (`docs/agents/pr-flow.md`, step 8), the handoff's title and opening say that the issue is
  closed, and by which pull request. It stays at `scratch/handoff-<issue>.md`, its body kept for a later retrospective.

## Pull requests as a triage surface

**PRs as a request surface: no.** _(Set to `yes` if this repo treats external PRs as feature requests; `/triage` reads this flag.)_

When set to `yes`, PRs run through the same labels and states as issues, using the `gh pr` equivalents:

- **Read a PR**: `gh pr view <number>`, then `gh pr view <number> --comments` (off a TTY, `--comments` prints only the comments, not the body), and `gh pr diff <number>` for the diff.
- **List external PRs for triage**: `gh api --paginate 'repos/{owner}/{repo}/pulls?state=open' --jq '.[] | select(.author_association | IN("OWNER","MEMBER","COLLABORATOR") | not) | {number, title, author: .user.login, author_association, labels: [.labels[].name]}'`.
- **Comment / label / close**: `gh pr comment`, `gh pr edit --add-label`/`--remove-label`, `gh pr close`.

GitHub shares one number space across issues and PRs, so a bare `#42` may be either: resolve with `gh pr view 42` and fall back to `gh issue view 42`.

## When a skill says "publish to the issue tracker"

Create a GitHub issue.

## When a skill says "fetch the relevant ticket"

Read it as in **Read an issue** above.

## Wayfinding operations

Used by `/wayfinder`. The **map** is a single issue with **child** issues as tickets.

When the tracker has no `wayfinder:map` label, create it and the four `wayfinder:<type>` labels below
(`gh label create <name>`) before the first map, so that the commands of this section run.

- **Map**: a single issue labelled `wayfinder:map`, holding the Notes / Decisions-so-far / Fog body. `gh issue create --label wayfinder:map`.
- **Child ticket**: an issue linked to the map as a GitHub sub-issue (see **Make an issue a sub-issue of a parent**). Where sub-issues aren't enabled, add the child to a task list in the map body and put `Part of #<map>` at the top of the child body. Labels: `wayfinder:<type>` (`research`/`prototype`/`grilling`/`task`). Once claimed, the ticket is assigned to the driving dev.
- **Blocking**: see **Blocking** under Conventions.
- **Frontier query**: list the map's open children (`gh issue list --state open`, scoped to the map's sub-issues / task list), drop any with an open blocker (see **Count open blockers**, or an open issue in the `Blocked by` line) or an assignee; first in map order wins.
- **Claim**: `gh issue edit <n> --add-assignee @me`, the session's first write.
- **Resolve**: `gh issue comment <n> --body "<answer>"`, then `gh issue close <n>`, then append a context pointer (gist + link) to the map's Decisions-so-far.

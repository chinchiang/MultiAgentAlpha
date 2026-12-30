# Self-review of a change

Step 3 of `docs/agents/pr-flow.md` has a change reviewed in the working tree before its first commit. Two sub-agents
read it in parallel, one for each axis, and this document is what they follow, so the prompt that starts them stays
short. They are not MARA's reviewers (`GLOSSARY.md`, "Reviewer round"): they review this repository's own change, not a
target.

## Starting them

The review of a change has a directory of its own, `scratch/self-review-<issue>/`, where `<issue>` is the issue's number
(with no issue, the branch's name with `/` turned into `-`):

```text
scratch/self-review-<issue>/
├── spec.md               # the main session writes it before starting the sub-agents; both only read it
├── reviewed.patch        # git -C <main checkout> diff origin/main --binary, saved before the sub-agents start
├── standards-report.md   # each sub-agent writes its own (below, "Both sub-agents")
├── spec-report.md
├── standards-report-2.md # this and spec-report-2.md, after a second review (below)
├── spec-report-2.md      # also used for a spec-only look at a post-review fix (below)
├── standards/            # the standards sub-agent's throwaway repositories and worktrees, and nothing else
└── spec/                 # the spec sub-agent's, and nothing else
```

Before starting them, make the directory, its empty `standards/` and `spec/`, and `spec.md`, and save the diff they will
read (with every new file registered via `git add -N`) as `reviewed.patch` (`git -C <main checkout> diff origin/main
--binary > scratch/self-review-<issue>/reviewed.patch`). `spec.md` holds the spec (the issue, or the decisions the owner
agreed) and what to verify: the spec sub-agent reads the spec nowhere else. Each prompt begins: "Read
`docs/agents/self-review.md`, the section "Both sub-agents" and the one for your axis, and follow them." Then it names
the sub-agent's own directory and its report file by their absolute paths, and what belongs to this change: for the
standards sub-agent, which sources below apply and what to look at first; for the spec sub-agent, the absolute path of
`spec.md`, the output of `scripts/red_on_base.py` on the new tests (`docs/agents/pr-flow.md` step 2), or that it adds
none, and the output of step 3's run of each mutation list it runs, or that the change adds or edits none; for both,
when the change is mostly a rewrap, that `git -C <main checkout> diff origin/main --word-diff` shows the words it
alters. Start both together. Until every report of the review is back, change nothing in the working tree they read,
switch no branch and run no `scripts/mutate.py`, which edits the working tree.

As each returns, check that its report file is there and holds the report it handed back; when it is missing or differs,
write the handed-back report to it and say so in the pull request's body, and report the two results apart. Once both
are back, empty `standards/` and `spec/` of what a sub-agent could not remove: a worktree with `git -C <main checkout>
worktree remove --force <worktree>` (removing its directory alone leaves git's record of it), then the rest. The two
directories stay, empty, and so do the reports and `spec.md` after the merge: the handoff or a retrospective points at
them, and a later session reads them to know where step 3 stands.

When a sub-agent ends on an error and gives no report, and so writes no report file (the API of the model it runs on
refuses an expired login, say), check and empty its directory as for one that reports, before it starts again. Once the
cause is gone (the owner logs in again), start it again with the same prompt: the report it writes to
`standards-report.md` or `spec-report.md` is the new start's, and the pull request's body says the first start failed
and why.

A sub-agent may still be at work while its axis has no report of the review under way: one a session started keeps
running after that session's conversation is cleared, and the session after it lists it among its running sub-agents (a
handoff names them: `docs/agents/issue-tracker.md`, "Handoffs"). While any of the review's sub-agents runs, leave
`standards/` and `spec/` as they are, files and all; empty them only after.

When the way the change does its work is replaced after a review (not a fix of a finding, another approach), review it
again. Add the decisions to `spec.md` and say there what the second review verifies; keep the first review's reports,
and name `standards-report-2.md` and `spec-report-2.md` as the new prompts' report files. Each prompt names its axis's
first report, and each sub-agent says which of its items still hold.

A fix made after the review that adds or rewrites a sentence about what code does (a docstring, a comment, a document's
sentence about code, a message, a CHANGELOG row) is read before the first commit by the spec sub-agent alone — not a
full second review, which replaces the approach and runs both axes. Give the spec sub-agent `reviewed.patch` and the
first `spec-report.md`, and tell it to read what the working tree changes beyond `reviewed.patch` and check each such
sentence as "The spec sub-agent" asks. Its prompt names its report file, `spec-report-2.md`, or the next free number
when a second review already took `-2`. Two kinds of fix are not read again: one that adds or rewrites no such sentence
(a wording, a rewrap, a name), and one whose every such sentence a spec report of this review gave in place of a false
one, word for word, the code it describes unchanged since. Every sentence of every other fix is read, a sentence a
standards report suggests, one put back from `origin/main` and one reworded from a report's among them. The pull request
body says which fixes were not read again, and why.

## Both sub-agents

- Work in your own directory, the one your prompt names: build any throwaway repository or worktree there, and change
  nothing outside it except your report file: not the other sub-agent's directory, not `spec.md`, not the main
  checkout's working tree. In the main checkout, make no commit and no branch, and neither reset nor switch it. Two
  commands write under its `.git` and are allowed: `git add -N` (it registers a new file, so the diff shows it) and `git
  worktree add` of a detached `origin/main` (below), never with `-b`.
- Name the repository of every git command: `git -C <absolute path> …`, the main checkout's included. Read the change
  with `git -C <main checkout> diff origin/main` (two dots, so the working tree counts). No command relies on a `cd`
  before it: when a `cd` fails, the commands after it run wherever the shell was.
- Never run the whole suite or `scripts/mutate.py`: a run of the checks may be going on in the main checkout. Run single
  test files only, with absolute paths, the main checkout's interpreter and its `scratch/empty-home`, and no bytecode
  written into the main checkout: `PYTHONDONTWRITEBYTECODE=1 HOME=<main checkout>/scratch/empty-home
  <main checkout>/.venv/bin/python -m pytest -p no:cacheprovider <file> -q`.
- To try the old version of a file, `git -C <main checkout> worktree add <your directory>/<name> origin/main`. A
  worktree has no `.venv` and no `scratch/`, so run its tests with the main checkout's interpreter and
  `PYTHONPATH=<worktree>/src`, or the main checkout's own `src/` is imported.
- When you are done, remove what you built in your directory, its throwaway repositories and worktrees
  (`git -C <main checkout> worktree remove <worktree>`), and leave the directory itself in place, empty. Say in your
  report what you could not remove.
- As your last step, write your report to the file your prompt names (one write, the whole report), then hand back the
  same text. Report in Traditional Chinese with Taiwan usage (the owner reads it): at most 10 items in all, following
  the groups of your section, the hard findings first and then the judgement calls; each item in at most three lines
  (where, what, why), a quotation of the spec or of the hunk being one line; what does not fit goes in one sentence.
  Code, paths and quoted output go in backticks.

## The standards sub-agent

Does the change follow what the repository writes down about how code and documents are written? Sources:
`CODING_STANDARDS.md`, `GLOSSARY.md` and `AGENTS.md`, always; `tests/SEAMS.md` (its opening says how to find a name's
sections) when the change touches a function that tests patch or read; `docs/CHANGELOG.md` "版本規則" when it adds a row;
`docs/agents/` when it edits them.

Report, per file or hunk: (a) each place the change violates a documented standard, citing the file and the rule, as a
hard violation or a judgement call; (b) each smell of the list below that you find, quoting the hunk. A smell is always
a judgement call, and a documented standard overrides the list. Leave out what tooling enforces (ruff, line width, mypy,
control characters).

The smells, a copy of the list in version 1.3.1 of the `code-review` skill (each says what it is, then how to fix it):

- **Mysterious Name**: a function, variable, or type whose name doesn't reveal what it does or holds. → rename it; if no honest name comes, the design's murky.
- **Duplicated Code**: the same logic shape appears in more than one hunk or file in the change. → extract the shared shape, call it from both.
- **Feature Envy**: a method that reaches into another object's data more than its own. → move the method onto the data it envies.
- **Data Clumps**: the same few fields or params keep travelling together (a type wanting to be born). → bundle them into one type, pass that.
- **Primitive Obsession**: a primitive or string standing in for a domain concept that deserves its own type. → give the concept its own small type.
- **Repeated Switches**: the same `switch`/`if`-cascade on the same type recurs across the change. → replace with polymorphism, or one map both sites share.
- **Shotgun Surgery**: one logical change forces scattered edits across many files in the diff. → gather what changes together into one module.
- **Divergent Change**: one file or module is edited for several unrelated reasons. → split so each module changes for one reason.
- **Speculative Generality**: abstraction, parameters, or hooks added for needs the spec doesn't have. → delete it; inline back until a real need shows.
- **Message Chains**: long `a.b().c().d()` navigation the caller shouldn't depend on. → hide the walk behind one method on the first object.
- **Middle Man**: a class or function that mostly just delegates onward. → cut it, call the real target direct.
- **Refused Bequest**: a subclass or implementer that ignores or overrides most of what it inherits. → drop the inheritance, use composition.

## The spec sub-agent

Does the change do what was asked, and no more? The spec is in `spec.md`, at the path the prompt names: the issue,
or the decisions the owner agreed. When `spec.md` holds no spec, say "no spec available" for (a), (b) and (c) below,
and do the checks after them.

Report: (a) what the spec asked for that is missing or partial; (b) what the change does that was not asked for; (c) what
looks done but is wrong. Quote the line of the spec for each.

Besides what the prompt names, always check:

- the change touches only the files it should (`git -C <main checkout> diff origin/main --stat`);
- the change reaches every reader of what it changes (a format, a file, the result of a function), not only those
  the spec names: find the call sites with `git -C <main checkout> grep`, read each, and report one left as it was;
- a new test fails against the old code: read the output of `scripts/red_on_base.py` the prompt names, each new test
  `RED`, or what keeps it from being red as `pr-flow.md` step 2 gives the cases. When the change edits the credential
  guard of `tests/conftest.py` (`tests/SEAMS.md`, "The credential guard"), its mutations show its tests sensitive
  instead;
- every sentence the change writes about what other code does (a docstring, a standard, a CHANGELOG row, a message) is
  true: read that code, not only its docstring, and report a claim that says more than the code does, with a sentence
  in its place that you checked true against that code;
- when the change adds or edits a mutation list (`git -C <main checkout> diff origin/main -- tests/mutations/`), each
  mutation it adds or edits has an `old` that occurs once in its file and a `new` that makes the fault its name says:
  read the code, and do not run `scripts/mutate.py`. Where the test that caught it failed is in the run step 3 of
  `pr-flow.md` makes before the review: read it there when the prompt names its output, and report a catch by a test
  other than its `caught_by`, or one that does not fail at the assertion its name gives. Step 4 reads it again, from
  a run of the final code.

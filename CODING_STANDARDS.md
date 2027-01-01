# Coding standards

The judgement calls a review checks. What a tool checks is not here: lint (`ruff check`), the width of the lines a
change adds (`scripts/line_width.py`), the control characters it adds to a text file or a commit message
(`scripts/control_chars.py`), types (mypy) and the tests run in CI and, before a push, in `scripts/check_local.py`.

## Module docstrings name their terms, their decisions and their purity

A module's docstring names the GLOSSARY.md terms it implements and the ADRs it follows, each ADR by its full path
(`docs/adr/0008-reply-accounting.md`), and says whether the module is pure. A module that is pure apart from one thing
says what that thing is: "Pure, except that settle() records decisions on the consensus rows it is given".

## A docstring says what the code does

Every claim in a docstring or comment holds for the code beside it: what a function returns, counted as the code
counts it ("the consensus rows a decision was recorded on", where the code counts rows, not decisions); which inputs it
skips; in which order it decides. A docstring moved with its code moves verbatim, and one rewritten with its code is
rewritten whole. History belongs in the commit message and the pull request; a known gap that a test pins is named by
pointing at the follow-up.

## A property for every input is tested on generated inputs

A docstring that states a property for every input (that a function ends, keeps its input's parts, or returns what a
second run leaves unchanged) has a test of it on inputs generated from a fixed seed, beside the tests of examples: the
examples hold the cases someone thought of, and a property for every input fails on the ones nobody did
(`tests/test_reflow.py`'s test of generated paragraphs caught, of `scripts/reflow.py`, two mutations every example
missed). The inputs are drawn over every kind of input the property is stated for, a few thousand of them, the test
taking at most about a second; it checks the property by means of its own, not by the code's own patterns, and its
failure names the input. That a function ends is shown by the test ending. A docstring already written is held to it
when its code next changes, as the review reads that change.

## An input's shape is checked when catching cannot tell its failures apart

Code that reads an input it does not write (a file a tool writes, a provider's reply, a record read back) finds out in
one of two ways that the input is not of the shape it expects. Catching what the reading raises is enough when the
`try` holds the reading alone, so little that nothing else in it raises those exceptions, and the caller treats every
failure the same: `mara.agents.reviewer` counts an item of a reply that it cannot build a finding from as an
**Invalid item**. The parts read, and their types, are checked explicitly instead when the caller must say which part
is wrong, must tell a wrong input from a bug of its own, or reads a part that a wrong type lets through without raising
(an object iterated where an array goes, a string taken for a list of its characters). Such a check covers the parts
the code reads, not a schema: `mara.tools.sarif.shape_problem` is one, and its docstring says which parts and for which
readers. The places that already catch are left as they are; the call is made on the changes a review reads.

## One concept, one wording

A concept the glossary names is written with the glossary's word everywhere: code, docstrings, comments, tests, docs
and the other glossary entries. A Chinese text a change writes or rewrites names it by the entry's `_中文_:`, and a
concept whose entry has none is given one in `GLOSSARY.md` first. A change that adds or renames a term rewords the old
phrasing in the files it touches, and the `_Avoid_` lists name the words to look for. Persisted and public identifiers
(audit counter names, incomplete reason codes, report and workbench keys) keep their names; the pull request says
which ones now differ from the glossary. A document that mentions a rule another document states points at that
document, and does not restate the rule: two statements of one rule drift apart when it changes (`GLOSSARY.md`'s
**Marked catch** is the one statement of what marks a catch). A review reports a restatement it finds.

## A value that later work changes is written in one place

A value that later work changes, such as the next live calibration, self-assessment or step in closing a gap (the latest
one, how many there have been, progress as of a date), is written in the one place that records it as it changes. The
rest of the report body (`docs/parts/`, and the single-file report built from it) and every other living doc,
`README.md` among them, point at that place, by section or by file, and write the value nowhere else. Such places are,
for the live calibrations, the report body's section 24.2 for the report body and `docs/model-eval-runbook.md` section 4
for the living docs; `README.md`'s "Gap assessment" for the self-assessments; and an Appendix B item's dated progress
notes. Appendix D points at that section of `README.md` for the scores of the self-assessments, and names none of them:
the next assessment changes nothing in it. A dated record (`GLOSSARY.md`, **Dated record**) states what held on its
date, and is not held to this. A review reports such a value written anywhere else.

## An ADR is amended, never rewritten

An ADR's decision text stays as it was decided. A later change adds a dated paragraph, "Amended YYYY-MM-DD: …", in the
Consequences when the ADR has them, else after the decision and before the considered options; a later ADR that amends
one says so in a line of its own ("Amended by ADR 0007 (docs/adr/0007-review-status-and-gate.md): …"). The amendment
says what changed, what of the original decision still stands, and which of its sentences the change made stale and
what holds instead; those sentences are left as they were decided.

## A CHANGELOG row records one version

A row of `docs/CHANGELOG.md` is written in Traditional Chinese with Taiwan usage. Its summary opens with the kind of
change and the ADR it follows (left out when the change follows none), numbers its parts (1), (2), …, says which tests
were added or changed, whether the workbench demo was recaptured, and ends with whether the report body changed
("報告正文未變", or "報告正文變更：" and what changed). The date, the version and 查證狀態 are `scripts/version_commit.py`'s to write,
and its docstring says from what; `tests/test_version.py` checks that the newest row's version is `mara.__version__`,
that the versions decrease down the rows, that every row is one line of printable text, and that the newest row has its
sentences on the demo and the report body; and the version rules, which changes add no row among them, are in "## 版本規則".

## A doc names no version Dependabot bumps

A GitHub Action that `.github/dependabot.yml` keeps up to date is pinned by commit SHA with a `# vX.Y.Z` comment, and
Dependabot rewrites both in each bump; it cannot edit docs. So a living doc that names such an action names no version:
it says the action is pinned by SHA and points at the workflows' `# vX.Y.Z` comments (`docs/tools-provenance.md`'s Code
Scanning table). A dated record (`GLOSSARY.md`, **Dated record**), such as `docs/actions-inventory-<date>.md`, names the
version of its date. The tools in `tools/versions.lock` are relocked by hand, not by Dependabot, and their docs keep
naming their versions.

## A behaviour change commits its mutation list

The mutations a behaviour change's tests were checked against (`scripts/mutate.py`) are committed with the change, as
`tests/mutations/<name>.yaml`, each naming the test meant to catch it (`caught_by`); what else a list must be is
checked by `tests/test_mutation_lists.py`, whose docstring names the checks. A change that makes a committed list stale
re-aligns each `old` to the code in the same commit (`scripts/mutate.py <list> --realign` re-aligns some: **Stale
mutation** in `GLOSSARY.md`), or drops a mutation that no longer means anything. A re-aligned mutation still makes the
fault its name says: a review compares each re-aligned `old`/`new` with the list's previous version, and a mutation that
now makes another fault is renamed or re-aligned again.

A mutation made to show that a test notices something that must not happen (a read of the environment, a refusal that
is skipped) makes it happen only where that test looks, so the rest of the test still passes and it fails at the
assertion the mutation is for. A mutant that breaks more, such as one that takes the other path every time, fails an
earlier assertion of the same test and proves nothing about the line it targets:
`tests/mutations/tool-workspace-honoured.yaml` falls back to the environment's directory only when the workspace's
does not exist, not always.

A review reads where the test that caught a new mutation fails and, for a marked catch (`GLOSSARY.md`), its mark;
`scripts/mutate.py`'s docstring says where a run prints them and which log holds the failure in full. Where an assertion
compares a whole output as two sequences, every mutation it catches fails at the same line, and where it fails is the
first item that differs (`first_diff`): the item the mutation's name gives, not an earlier one. A mutation names an
`error:` only once a run has shown that exception raised at the place its name gives, which the catch's `raised:` says:
a file the mutant no longer writes, read by the test as a `FileNotFoundError`; a refusal it drops, met at the test's
`pytest.raises` as pytest's `Failed` (DID NOT RAISE). One raised elsewhere, such as a `TypeError` in code the mutation
did not change, would hide a mutant breaking more than its name says, and is not written: the mutation is narrowed
instead, or dropped. A callee's own refusal of what the mutant hands it is not such an exception: it is the fault of the
name, met where the callee refuses (`config.py`'s `ValueError` for a config that violates a policy, once the mutant has
`load_config` enforce the policies), and the mutation names that file too (`raised_in:`); `scripts/mutate.py`'s
docstring and **Marked catch** (`GLOSSARY.md`) say what a run marks without one.

## Lines are wrapped by hand

`ruff format` is not part of the checks. Code is wrapped by hand within 150 columns, the way the code around it is; a
change keeps the wrapping style of the file it edits, and a new file may follow either. The Markdown files that
`scripts/line_width.py` lists keep the lines a change adds within the same 150, their table rows aside, even where the
file's older paragraphs are one line each. Markdown prose wrapped by hand is wrapped at 120, `scripts/reflow.py`'s
default width: 150 is the limit `scripts/line_width.py` checks, not the width to wrap at; a file whose paragraphs are
one line each, as `GLOSSARY.md`'s definitions are, keeps them so. The width is checked: ruff checks src/, and
`scripts/line_width.py` the lines a change adds to any Python file and to those Markdown files, so the wider lines
already in tests/, scripts/ and those files stay until a change rewrites them.

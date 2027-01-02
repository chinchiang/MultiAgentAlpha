# From a branch to a merged pull request

A change that becomes a pull request goes through these steps in order. Each ends on a condition you can check. The
sections after them, "Reading a catch" and "Rebuilding a branch", are what the steps point at.

1. **Branch from the latest main.** `git fetch`, then `git switch -c <name> origin/main`. Done when
   `git log origin/main..HEAD` is empty and, for a change started from an issue, the issue carries its `## Agent Brief`
   comment (`docs/agents/issue-tracker.md`, "Agent briefs", for the rule and its lookup). When the issue has a handoff
   (`GLOSSARY.md`), the change is one of the pull requests its open work names, with the scope it gives that pull
   request.
2. **Red first.** Write the failing test at a seam the owner has confirmed (`mattpocock-skills:tdd`). Done when it fails
   for the reason you meant: read the failure message, not only the exit code. A change of documents or tests only has
   no red stage: say so in the body, and say which assertions you proved sensitive some other way (a test that fails
   on a made-up bad input, a hand-made bad copy of the file).
   A test written after the fix, or green the moment it is written, is shown red on the base's code:
   `.venv/bin/python scripts/red_on_base.py <test file>... [-k <expr>]` runs the working tree's tests in a worktree of
   the merge base with `origin/main` and prints each test's status (its docstring says how it gets there). A test it
   reports `SKIPPED` has not been shown red. A test that fails without reaching the part it is about is not red for the
   reason you meant: a `DID NOT RAISE` because an `or` with a value on its left never reads the right (`hint or name`),
   say. Change the test until it reaches that part. A test that passes the base's function a keyword it lacks, or
   reads a name the base's module lacks (`import mod`, then `mod.name`), fails at its own line on a `TypeError`
   (`unexpected keyword argument`) or an `AttributeError` (`module '<m>' has no attribute '<n>'`), which shows nothing
   of what it checks; the script reports it `UNREACHED` (its docstring says when). To see its red, make a worktree of
   the base in `scratch/` (`git worktree add --detach scratch/<name> $(git merge-base origin/main HEAD)`), give the
   function there that
   keyword, unused, or the module that name (a value or a function that does no more than let the test reach its
   assertion), copy the test file in, run it with `PYTHONPATH=scratch/<name>/src` and this checkout's interpreter, and
   remove the worktree (`git worktree remove --force scratch/<name>`). A test of a module or a script the base does not have fails there
   on its import or on the missing file (`ModuleNotFoundError`, `No such file or directory`), which shows nothing of
   what it checks, whatever status the script gives it. Such a test is shown sensitive by its mutations, each caught by
   it at the assertion its name gives (step 3), and the body says so.
3. **Make it green, review it, then commit it.** Green in the working tree, nothing committed yet: the code, its
   `tests/mutations/<name>.yaml` and `tests/SEAMS.md`; the version, its CHANGELOG row and the demo page wait for the
   version commit below, which makes all three. Rewrap a paragraph of Markdown or a Python docstring an edit left ragged
   with `scripts/reflow.py` (its docstring says how); an insertion in a long paragraph takes `--from <its line>`, which
   rewraps until a new line ends where an old line ended. Run `scripts/check_local.py --only worktree` beside the tests
   (about two minutes, more when it builds `.venv-py311` (the first time, and after tools/dev-requirements.txt
   changes)); its docstring lists the checks of the group and what each reads. A finding costs an edit now, and a
   rebuild of the commits at step 4. A change that adds or edits a file under `fixtures/` or `config/mara.mock.yaml`
   also runs the whole suite (`scripts/check_local.py --only pytest`, with the `HOME` `AGENTS.md` gives it) after
   `--only worktree` and before the review, as many tests read those files through the seeded review; a failure is fixed
   before the review. For every other change, the whole suite waits for step 4; mypy, and gitleaks over the commits,
   always wait for step 4. Then run each mutation list the change adds or edits, and each one it touches through one of
   its focused test files (`scripts/mutate.py --lists-for origin/main --through-tests` names those; "Reading a catch"
   (below) says why), once, `scripts/mutate.py <list> --focused-only`, one after the other and after `--only worktree`
   has ended (a mutation edits the files the checks read), and read each `CAUGHT` line as "Reading a catch" (below)
   says: where it failed, and its mark. The run ends on the line of totals `scripts/mutate.py`'s docstring gives, its
   marks counted there. A `caught_by` that misses its mutant, or a name that is not the fault its `new` makes, is fixed
   now, before the review, and not by a rebuild after step 4; "Reading a catch" (below) says what the end of an
   `(expected …)` mark asks. The other lists the change touches wait for step 4. A list refused for the Python it needs
   (`needs Python <specifier>`, exit 2) runs with an interpreter it takes (step 4 builds the 3.13 one). Review that tree
   before the first commit, so a finding costs an edit and not a rebuild: `mattpocock-skills:code-review` with
   `origin/main` as the fixed point, where the sub-agents read `git -C <main checkout> diff origin/main` (two dots: the
   skill's three-dot form reads commits only; run `git add -N <new file>` first, or the diff leaves new files out), the
   two axes reported apart. What the prompts say every time is in `docs/agents/self-review.md`. A review you did not run
   is said so in the body. Then commit, each commit passing the pre-commit hook (`scripts/hooks/pre-commit`, whose
   comment says what it runs), the version commit's and a rebuild's commits included. `scripts/renumber.py`'s
   `git rebase --continue` runs no hook; its `git commit --amend` of the subject runs both, and when a check fails it
   stops with a traceback, the rebase done and the commit under its old subject: fix it, then `git commit --amend`.
   `git commit --no-verify` skips both hooks (this one and the commit-msg hook below), only for a commit that changes no
   file the checks read, and the body says so. Product code in its own commit; its mutation list and `tests/SEAMS.md`
   beside it. The version, its CHANGELOG row and the demo page go in **the version commit** (`GLOSSARY.md`, which says
   what else a minor's holds), the branch's last commit, which may hold nothing else and which
   `scripts/version_commit.py` makes (its docstring gives its arguments and what it refuses): `scripts/renumber.py`
   refuses (exit 2) a rebase that stops on a version commit with commits still to apply, so a version commit in the
   middle is first moved to the end of the branch, by rebuilding it as "Rebuilding a branch" (below) says. Every count
   of tests or mutations written down in the row and the body is what `scripts/change_counts.py --base origin/main`
   prints once the change is done (`--worktree` before the commits), its `changed` split by hand into what the change
   did (its docstring says why). A commit that touches a test file or a mutation list gives that script's two totals for
   the commit alone, the numbers `--base HEAD --worktree` prints before the commit, each on a line of its own and its
   first letter capitalised (`Tests: <n> added, <n> changed, <n> removed` and `Mutations: …`, in either order), the
   split by hand in the sentences after them; a commit that touches neither gives no such line. The commit-msg hook
   (`scripts/hooks/commit-msg`, whose comment says what it counts) refuses a commit whose lines are not so
   (`git rebase`'s squash and fixup run no commit-msg hook); step 4's check `counts` (`scripts/commit_counts.py`) holds
   each commit of the branch to that. Done when `scratch/self-review-<issue>/` holds `standards-report.md` and
   `spec-report.md`, and `standards-report-2.md` and `spec-report-2.md` after a second review, or `spec-report-2.md` (or
   the next free number) after a post-review fix that triggers a spec-only look (`docs/agents/self-review.md`), or the
   body says the review was not run; each mutation of the lists the change adds or edits was caught by its `caught_by`
   at the assertion its name gives in the run above, and each list's run exited 0; every finding of the review is fixed
   or answered in the body; and the work is committed, each commit through the hooks.
4. **Run the checks, one after the other.** `scripts/check_local.py` as `AGENTS.md` gives it, in a main checkout or a
   linked worktree; then `scripts/mutate.py --base origin/main`, whose tests hold no credential whatever environment it
   is run in (`tests/SEAMS.md`, "The credential guard"). Run it in the background, its output to
   `scratch/mutate-<name>.log`: a change of a file many lists touch runs them all, past a foreground command's limit.
   Its docstring says what it refuses, where it runs and which lists it runs, and what its `summary` holds; the line of
   totals the summary ends on gives the run's numbers the body states as this step's, beside the counts of the change's
   tests and mutations `scripts/change_counts.py` gives (step 3). Re-run one list alone with
   `scripts/mutate.py <list> --focused-only`. A `SKIP` line of the summary is a list that needs another Python, and
   `--python` runs it (`scripts/mutate.py`'s docstring says how). The 3.13 one is a venv built once at `scratch/venv313`
   as CI's `tests-py313` job (`.github/workflows/mara-review.yml`) installs it:

   ```sh
   python3.13 -m venv scratch/venv313
   scratch/venv313/bin/python -m pip install --require-hashes --only-binary=:all: -r tools/dev-requirements-py313.txt
   scratch/venv313/bin/python -m pip install --require-hashes --only-binary=:all: -r tools/build-requirements.txt
   scratch/venv313/bin/python -m pip install --no-deps --no-build-isolation -e .
   ```

   Then give the `--base` run `--python scratch/venv313/bin/python`. A mutation edits the files its list names (not only
   `src/`), so never run two of these at once. Done when every check `check_local.py` runs is `ok`, its osv scans
   included when `AGENTS.md` asks for them, and `scripts/mutate.py --base` exits 0, every mutation of those lists caught
   for the reason its name says. Read the catches as "Reading a catch" (below) says. A fix made after this step goes
   into the commit it belongs to, rebuilt as "Rebuilding a branch" (below) says, so the version commit stays last, and
   this step runs again on the branch head; the numbers in the body are those of that run, and a fix the sub-agents did
   not see is said so in the body.
5. **Write the body** to `scratch/pr-body-<name>.md` (`mattpocock-skills:pr`), in English, ending with the attribution
   line; check it for control characters (`.venv/bin/python scripts/control_chars.py --file
   scratch/pr-body-<name>.md`, exit 0). Show what the change does before and after, and what you did not run.
   What it says the change does, and so do the commit messages and the CHANGELOG row, is against `origin/main`, not
   against a version of your own that a review saw: a fault only that version had is not one the change fixes. A fact
   you verified names the commit it was verified on, and facts verified on different commits are written apart (a fault
   reproduced on the commit the issue was triaged on, and the new tests red on the base the branch was cut from). What
   you did not run includes the code no job of CI runs: the `win32` branches of the tests' stand-in tools, since CI runs
   no Windows job.
6. **Push, open the pull request, watch it.** Versions are fixed at merge time, not when the branch is cut; whether a
   change takes a version, and which, is in `docs/CHANGELOG.md`, "版本規則". `git fetch` first: if `origin/main` moved,
   rebase; if the version was taken, run `scripts/renumber.py`. `main` is `strict`: a branch that lacks the latest
   `origin/main` cannot merge, and `--admin` does not get round that. Give the owner the push and `gh pr create` as one
   line, joined by `&&` so no pull request opens when the push fails: `! git push -u origin <branch> && gh pr create
   --repo chinchiang/MultiAgentAlpha --base main --head <branch> --title "<title>" --body-file <main
   checkout>/scratch/pr-body-<name>.md`, the body's path absolute (`docs/agents/owner-steps.md`, step 1). Whether it ran
   is told by its evidence (`docs/agents/owner-steps.md`, step 2). Here look at GitHub in any case, as what follows
   needs the pull request: `git ls-remote origin refs/heads/<branch>` giving the SHA `git rev-parse HEAD` gives (it
   prints nothing, and exits 0, for a branch that is not there), and
   `gh pr list --repo chinchiang/MultiAgentAlpha --head <branch> --state all` the pull request. When GitHub does not
   show it, the step did not run (owner-steps.md, step 2): look once per message. Then
   `.venv/bin/python scripts/pr_checks.py <n>` in the background. It waits until at least one check is reported and none
   is pending, printing nothing on stdout until then, so what it prints is final:
   - each check's state, and a `LOG` line for a job whose log cannot be read;
   - each tool's result line from the job logs (the script's docstring names the tools): `ok`, `NOT` with the step to
     read, or `MISS` when the logs hold fewer of the tool's steps than CI runs;
   - each pytest job's skipped tests, in full where no missing tool explains them;
   - each workflow a pull request triggers that did not run, and whether `main`'s branch protection or an active ruleset
     requires one of its checks.

   Done when it exits 0. On exit 1, read each line it marks: the step a `NOT` names, the job's log for a `MISS` or a
   `LOG`, a failed check's job, and for a required check that did not run, why it did not. When it stops because the
   head moved, run it again. Exit 2 is gh failing: read its error.
   When semgrep's accepted count differs from `main`'s or from your local run, find out why before the body states a
   number. Against `main`, read the lines `pr_checks.py` prints under the semgrep line, the **Change run** and the
   **Reference run** (`GLOSSARY.md`) and the hits either scan holds that the other does not (the script's docstring says
   when). Before taking a `+` or `-` line for the change's, read the line under the Reference run's line, when there is
   one, that says the run is not of the merge base or that the merge base is not known. Against your local run, compare
   `out/check-local/<time>/semgrep.sarif` with the job's (`gh run download <run> -n l0-sarif`, `<run>` from the
   `Change run <run>` line, or, when the semgrep line is not clean and no such line is printed, from the
   `/actions/runs/<run>/` of the job's link) by `scripts/semgrep_diff.py`, which names each timeout of either: a rule
   that timed out on a file drops that rule's hits there.
   Every push to the branch after the first, while its pull request is open, is yours: a new commit with `git push
   origin <branch>`, a rebuilt or rebased branch with `git push --force-with-lease origin <branch>`. GitHub answers each
   with a `Bypassed rule violations` list, `Cannot update this protected ref` among its lines: the ruleset R1
   (`.github/dependabot.yml`, its opening comment) is bypassed by the owner's account the push runs as. Look at GitHub
   as above, and run `pr_checks.py` again on the new head.
7. **Give the owner the merge command once step 6's `pr_checks.py` has exited 0**, with the full 40-character head SHA,
   and do not run it. Until then, say what you are waiting for and leave the command out: a command in the conversation
   is one the owner may run, and GitHub refuses a merge while a required check is pending. `git fetch` once more and
   check that `origin/main` has not moved since step 6; if it has, rebase and push again (`--force-with-lease`, step 6),
   because the branch would no longer be up to date and CI runs again, and give the command once `pr_checks.py` has
   exited 0 on the new head: the pull request's head (`gh pr view <n> --repo chinchiang/MultiAgentAlpha --json
   headRefOid`) gives the SHA `git rev-parse HEAD` gives. The ruleset R1 `update` rule keeps the state `BLOCKED` even
   when the checks pass, which is why the command has `--admin`: `! gh pr merge <n> --repo chinchiang/MultiAgentAlpha
   --merge --admin --delete-branch --match-head-commit <sha>`. A `HTTP 404: Reference does not exist` from
   `--delete-branch` only means the remote branch was already deleted; it is not a failure.
8. **After the owner says it is merged, look at GitHub before anything else.** `gh pr view <n> --repo
   chinchiang/MultiAgentAlpha --json state,mergeCommit` says `MERGED`, and `origin/main` carries the new version. When
   it does not, find the cause: with no `<bash-input>` block of the merge either, the command did not run
   (`docs/agents/owner-steps.md`, step 2). When GitHub shows it merged, switch to main, fast-forward, delete the branch
   once `git merge-base --is-ancestor` says it is in main, and update the handoff (`docs/agents/issue-tracker.md`,
   "Handoffs", its item on an issue that closes).

## Reading a catch

Steps 3 and 4 read a run of `scripts/mutate.py` as follows. Every mutation the change adds or edits is read as below; of
every other mutation of the lists the change touches, each marked catch and each `LEFT` line the summary gathers, as a
change of the code or of a test can make a `caught_by` miss an old mutation (which is why a list touched through one of
its focused test files runs). A marked catch, in a list the change touches as in one it adds or edits, fails the run
(`scripts/mutate.py`'s docstring gives the exit), and the change clears it before the push: it changes the list or the
test until no catch is marked. Of the endings of an `(expected …)` mark (**Marked catch**, `GLOSSARY.md`), `passes` asks
for the test or the `caught_by` to be fixed, the `caught_by` missing the fault; `pytest exit <n>`, for the `caught_by`
to name a test pytest runs. The marked catches and misses the lists hold on `main`, in lists no change touches, are
found by `scripts/mutate.py --all` with step 4's 3.13 interpreter (its docstring gives the command), run by hand on
`main` and read the same way.

For the mutations the change adds or edits, read where the test that caught each failed: it fails at the assertion its
name gives, not at a `TypeError`, an import error or an earlier assertion; the second and third paragraphs of "A
behaviour change commits its mutation list" in `CODING_STANDARDS.md` say where it must fail, `first_diff` and `error:`
included. `mutate.py` prints it on each `CAUGHT` line, `at:` and the source line, with `At index <n> diff:` after it for
an assertion that compares a whole output as two sequences, and `results.json` holds it as `at` and `error`, beside
`raised` (its docstring says when). Open the log its entry lists under `logs` only for a marked catch (`GLOSSARY.md`),
one with no `at:`, one whose line is not the assertion of the mutation's name, or one whose first item that differs is
not the item of that name. Every mutation names the test meant to catch it (`caught_by`; `tests/test_mutation_lists.py`
fails on one that does not), so that a catch by another is marked: for a mutation you add, the test you mean it for,
not what a run happens to report. When a mutation breaks a check that several cases of a parametrized test hold, name
the test without its parameters, so that its alone run runs every case. A `LEFT <path>` line names a path git status
lists after a run that it did not before: once you know the run left it, and not someone working in the checkout
meanwhile, remove a file it added (`git status` shows `??`) and `git restore` one it changed or deleted.

## Rebuilding a branch

A run stopped before it ends (a `scripts/check_local.py` or a `scripts/mutate.py` in the background) is waited for
before a branch is switched or rebuilt: each holds its pid in its directory (its docstring says where), and
`tail --pid=<pid> -f /dev/null` returns once that process is gone. Its checks' children (pytest, semgrep, a locked tool)
can outlive a run that was killed: wait, too, until no process of yours runs in the checkout (/proc/<pid>/cwd under it,
for each pid pgrep -u "$USER" lists), and look twice: a test may move pytest's directory for a while.

To change a commit you have made without `rebase -i` or `--amend`, start from a clean working tree (`git status --short`
prints nothing): a fix you have not committed is committed on the branch first, as a commit of its own (`git commit -am
<message>`, after `git add`, or the `git add -N` of step 3, for a new file). Otherwise, after the rename, `git switch`
refuses a fix to a file of the branch and leaves you on `<name>-old`, and carries any other change to the rebuilt
branch, where the check below does not show it. Then rename the branch (`git branch -m <name> <name>-old`), cut
`<name>` again from the base the old branch was cut from (`git switch -c <name> $(git merge-base <name>-old
origin/main)`: a later `origin/main` waits for step 6's rebase), and rebuild the commits one by one with `git
checkout <name>-old -- <files>`, which takes each file from the old branch's last commit, the fix included (a file
the old branch deleted is not carried: `git rm` it). Check that `git diff <name>-old..HEAD` prints nothing, so the
rebuilt branch holds what the old one did; then delete the old one (`git branch -D <name>-old`). A branch already
pushed takes `git push --force-with-lease origin <name>`.

To move work you have not committed to a branch cut again from `origin/main` (the branch was cut from a stale base,
say), carry it in a patch rather than the stash, whose stack every worktree and session shares. With every new file of
the change registered with `git add -N`, record the change (`git diff HEAD --binary > scratch/move.patch`) and check
that the patch holds all of it (`git apply -R --check scratch/move.patch` exits 0) before anything is discarded:
`git reset --hard -q` discards the work, and deletes a file registered with `git add -N` from the disk too, so from
there the patch is its only copy. Cut the branch again (`git fetch`, `git switch -C <name> origin/main`: `-C` resets
`<name>`, so it must hold no commit of yours), bring the work back (`git apply --3way scratch/move.patch`), unregister
what it staged (`git reset -q`) and register the new files again (`git add -N`). Check that
`git diff HEAD --binary | git patch-id --stable` prints what `git patch-id --stable < scratch/move.patch` prints; the id
leaves whitespace out, and differs when `origin/main` changed lines beside the change: read `git diff HEAD` against the
patch then. An apply that fails exits 1:
- a file both changed is marked `UU`, and a new file `origin/main` also added with other content `AA`, each with
  conflict markers; one it added with the same content applies, and shows no change;
- a file of the change that `origin/main` deleted stops the whole apply before any file is written
  (`error: <file>: does not exist in index`). Apply the rest
  (`git apply --3way --exclude=<file> scratch/move.patch`). To keep the file, write its old version back from the
  blob the `index <old>..` line of its part of the patch names (`git show <old> > <file>`, `git add <file>`) and
  apply that part (`git apply --3way --include=<file> scratch/move.patch`); it is then one of the new files.

Resolve them, `git reset -q`, `git add -N` each new file, and read `git diff HEAD` against the patch, new files
included.

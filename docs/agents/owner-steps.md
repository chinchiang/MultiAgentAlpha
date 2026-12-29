# A step the owner runs

Some steps only the owner runs:

- the push of a new branch, `gh pr create` and the merge (`docs/agents/pr-flow.md`, steps 6 to 8);
- a command on another host, such as the host's Weekly governance check (`scripts/governance_weekly.py`);
- a file put in `scratch/` for the agent to read;
- a login.

The agent gives the step, the owner runs it, and the agent goes on only on evidence: of the values, then of the run,
then of the inputs, in this order.

1. **Give the step so that it runs only on values someone chose.** The owner may paste a command whole, with `!`, as
   given.
   - A value only the owner knows is a `<…>` placeholder named for what goes there (`<MARA workspace>`). The text
     beside the command says in words that each placeholder is replaced before the command runs.
   - Every other value in the command is the real one.

   Bash reads a `<…>` left in as redirects, and the command fails, though, when the word after its `<` names an existing
   file, its `>` first creates or empties a file named for the word that follows it. An example value that looks real
   (`/path/to/workspace`), or a directory that exists but is the wrong one, runs instead.

   Done when every value of the command is either real or a `<…>` the text names.
2. **Take the step as done on evidence that it ran.** The evidence is one of:
   - the `<bash-input>` block the conversation shows when the owner runs a command with `!`, with its output;
   - what the agent checks itself: the file at its path; GitHub showing the branch, the pull request or the merge
     (pr-flow.md's steps say what to look at for theirs); for a login, the step that needed it now running.

   Take the step as done only on one of them; an owner's "done" with neither is not taken as done. Look for the result
   yourself first. When it is not there, the step did not run: say so, and ask the owner to run it again.

   A wizard the agent writes for the owner to run in a terminal (`mattpocock-skills:wizard`) gives no `<bash-input>`
   block. Its evidence is a file at its path: a script `scratch/wizard-<name>.sh` writes `scratch/wizard-<name>.log`,
   the skill's library above the `STAGES` marker left as it is:
   - each of its own stages writes the stage it reaches, and a `trap … EXIT` set in `run_wizard` the reason it stops
     (a check that failed, a refusal, the owner's "no");
   - for a login it needs, before the step that needs it, the result of the command whose exit says whether the login
     holds (resolving the AWS chain for Bedrock, say), in place of the owner's word that it holds.

   Done when the evidence is in the conversation.
3. **Before using what the step produced, check that it read the real inputs.** A `<bash-input>` block and an exit 0
   show that a command ran, not on what. `scripts/governance_weekly.py --dry-run`, for one:
   - refuses a `MARA_HOME` that names no existing directory, exit 2 (its docstring);
   - reads an existing but wrong one, and a made-up `--repo`, and exits 0.

   Read the output for a sign of each input it was meant to read:
   - a path it names exists;
   - or a line holds what only the real input holds, such as G-13 reading the training register, or G-11 the Sync
     record, of the host's workspace.

   Set an output with no such sign aside, unused:
   1. Rename it in `scratch/` to a name that marks it invalid (`<name>.INVALID-<reason>.md`).
   2. Say which sign is missing.
   3. Go back to step 1.

   Done when each input shows its sign, or the output is set aside.

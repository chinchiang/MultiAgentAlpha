# Test seams

Where the tests reach into the code of `src/mara`, of `scripts/` and of the tests' own helpers, one section for each
part the tests reach, and the shape of the code each one relies on. A change that moves, renames or re-signs one of
these breaks the tests named beside it, or leaves them passing against code they no longer reach. A name is often in
more than one section: find each by searching this file for it. Each seam says how tests use it, what the code keeps for
them to still reach it, and the tests.

`tests/test_seams.py` reads every code span here as a pointer: a test file, a `src/` or `tests/` path ending `.py` or
`.md`, and a dotted or capitalised name must each point at something there (a name defined in src/mara, its imports into
src/ followed; or, for a dotted name whose first part is a script's name, a name defined in that script of scripts/, or
imported into it, one part deep). A method a class inherits from outside src/mara, such as the `shutdown` and
`server_close` the workbench's server takes from socketserver, is defined nowhere in it: write it bare, not after its
class.

## Patch a name where it is looked up

`mara.invocation` imports `load_config` by name (`from .config import load_config`), so a test patches it in the module
that calls it: `invocation.load_config`, which `invocation.load` calls with the config's path and the MARA workspace
(`load_config(path, workspace)`), so a fake takes both. A patch of `mara.config.load_config` leaves the invocation's
own reference in place, so the test reads the real config: it fails for another reason, or passes without testing what
it names. When a module changes between importing a name (`from .config import load_config`) and calling it through its module
(`config.load_config(...)`), the patches of that name move with it. `mara.policy` imports it by name too
(`check_config_file` calls it), so a test that makes the check meet an exception that is not about the file patches
`policy.load_config` (`test_policy.py`). A patch of a class attribute (`cli.Pipeline.run`)
changes the class itself, the same object wherever it is imported.

A review's tool runner is given, not patched: a test passes it to `Pipeline(cfg, ..., run_tools=...)` (below).
A pipeline given none takes `run_all` from `mara.pipeline` when it is built, so a patch of `mara.pipeline.run_all` made
before `Pipeline(cfg)` reaches that review, and one made after it, or of `mara.tools.runner.run_all`, reaches none.

## The pipeline (`src/mara/pipeline.py`)

- `Pipeline(cfg, ..., run_tools=...)`: tests pass a runner with the signature `run_all` has once its workspace is bound,
  `(target, out_dir, enabled=None) -> list[ToolRun]`, most often `lambda *_a, **_k: [ToolRun(...)]`. `Pipeline._tools`
  calls it for the main tool run, into `<out_dir>/tools`, unless `sarif_dir` is a directory (its `*.sarif` are read
  instead); and in live mode with a `sarif_dir`, again for the secret preflight, into `<out_dir>/live-secret-preflight`
  with `enabled=["gitleaks"]`. `test_security_regressions.py`, `test_redteam_strip.py`, `test_tool_evidence.py`; the
  CLI stages reports and gives each review its own tool output directory under `<out_dir>/tool-runs/`. The
  two calls: `test_tool_evidence.py::test_a_review_takes_its_tool_runs_from_the_runner_it_is_given`,
  `test_security_regressions.py::test_prerecorded_secret_scan_cannot_authorize_live_egress`. A runner that is given is
  called as it is, with nothing added, whatever its signature; one that is not is `run_all` of the pipeline's workspace
  (the next seam).
- `Pipeline(cfg, ..., root=...)`: tests pass a directory of their own as the root of the MARA workspace. The pipeline
  fixes it when it is built (`Pipeline.root`; MARA_HOME, else the working directory, when none is given) and reads
  the ticket backlog, the ML-BOM, the decision files and training register, the signature bundle, the model
  evaluations and the calibration samples there, so a test setting MARA_HOME before `Pipeline(cfg)` still reaches
  them and one setting it after does not. The tool directory and trivy cache are fixed there too, as `Pipeline.workspace`:
  the tool runner that is not given is `run_all` with it, and the check that none of its anchors lies inside the target
  looks at the same one, so a test setting MARA_TOOLS_DIR after `Pipeline(cfg)` changes neither. The tool directory is
  MARA_TOOLS_DIR when that is set, else `.mara-tools` below the workspace, with the workspace's version lock
  and MARA_TRIVY_CACHE_DIR or the cache below the tool directory. `tests/conftest.py` sets MARA_TOOLS_DIR to an empty
  directory for every test, so a test that installs a tool below the workspace unsets it first.
  `test_pipeline_workspace.py`, `test_pipeline_workspace.py::test_a_pipeline_runs_the_tools_installed_in_the_workspace_it_is_given_not_below_mara_home`.
- `Pipeline.providers`: the dict, or its items, replaced after `Pipeline(cfg)` and before `run()`. `Pipeline.run`
  reads them when it runs (the provider mode check, binding the target, the reviewer round, the ballot round, the provider
  manifest); nothing built in `Pipeline.__init__` holds them. A review with an exchange limit wraps each of them in a
  `Limited` first, and the dict holds the wrappers once it has run. `fake_panel.py`, `test_exchange.py`, `test_audit.py`,
  `test_redteam_strip.py`, `test_security_regressions.py`, `test_exchange_limit.py`.
- `reviewer_round.run(ctx, context_view, *, cfg, providers, audit, say, progress, egress_blocked)`: called directly with
  a dict of providers of the test's own, which it reads by the config's reviewer names, so a test needs no `Pipeline`;
  `reviewer_round.dedupe(findings)`: pure, called directly. `test_reviewer_round.py`, `test_core_review_fixes_8_13.py`.
  The `audit` they take is an `Audit`, which refuses a name `mara.audit` does not hold (`mara.audit.COUNTER_NAMES`): a
  test that needs another key in the bias audit adds it to the names, or builds the report's dict beside the audit
  (`{**audit, "key": value}`). `test_audit.py`, `test_audit_names.py`.
- `Pipeline.backlog`, `Pipeline.queue_tightened`, `Pipeline.outcome_policy`: read after `Pipeline(cfg)`, so set
  when the pipeline is built, before `run()`. `test_workspace_anchors.py`, `test_review_status.py`.

## The CLI's pipeline (`src/mara/cli.py`)

- `cli.Pipeline.run`: replaced by `run(self, target, **kw)`, which records `kw` and stops. `cli._review` calls it as
  `run(target, sarif_dir=..., provider_mode=..., ...)`, the target positional and every option a keyword. `review`
  admits the invocation before `Pipeline.run` (`invocation.admit`, which checks the target's options with
  `check_calibration_sample` and `check_base`), so patching `run` does not skip them: a test that gives `--base` gives a
  git repository for a target, one with a merge base for that ref, and `--calibration-sample` a target below the
  workspace's `calib/samples/`.
  `test_governance_leftovers.py`, `test_security_regressions.py`, `test_invocation_checks.py`.
- `cli.Pipeline.__init__`: wrapped by `init(self, cfg, **kw)`, which reads `kw["out_dir"]` and `kw["root"]`.
  `cli._review` builds `Pipeline(cfg, out_dir=..., root=..., ...)`, the config positional and the rest keywords, the
  root of the workspace the invocation was admitted against. `test_security_regressions.py`.
- `invocation.load_config`: patched as a module name. `review` calls `admit(...)`, which `cli` imports by name from
  `mara.invocation` (a patch of `admit` itself goes in `cli.admit`); `admit` calls `load(...)` and `load` calls
  `load_config(...)`, both in `mara.invocation`, so the one patch reaches the command line and the workbench alike.
  `admit` calls `check_paths` first, so a config inside the target is never read.
  `test_security_regressions.py`, `test_invocation_admit.py`.
- `cli.console`: patched as a module name; output goes through the module's `console`. `test_policy.py`.
- `review` run whole, by
  `test_git_subprocess_bounds.py::test_no_git_call_of_a_review_runs_a_filter_textconv_or_external_diff_the_host_or_the_target_defines`,
  which runs `review --provider mock --base HEAD~1` on a target of its own and patches nothing. It relies on every git
  call a review makes in the target going through `_run_git` or a tool's run under `tool_env`: `admit`'s
  `check_increment_tree`, the pipeline's `git_changed_files` and `build_context`, and each installed L0 tool's. It gives
  the host's global git config as the .gitconfig in HOME, because `tool_env` keeps HOME and drops GIT_CONFIG_GLOBAL.
  It sets MARA_HOME to this checkout and unsets MARA_TOOLS_DIR, so the tools are those installed in `.mara-tools` here
  and none where nothing is installed; it relies on a review with no tool installed still exiting 0 under the mock
  config.

## The agents: the Provider seam (`src/mara/providers/base.py`)

Agent tests drive an agent through a `Provider` subclass of their own that overrides
`complete(*, system, user, schema, role, max_tokens=16000) -> RawReply`. Many of them take `**kwargs` and read only
`user`, so the agents call `complete` with keywords and the prompt the tests inspect is `user`;
`test_common_system_prompt.py` reads `system`, which the reviewer agent sends as the common system prompt followed by
its own instructions (`mara.exchange.call`). The entry points the tests call directly, each with such a provider:

- `reviewer.review_dimension(provider, ctx, dimension, canary=None, context_view=None, *, context_dimensions=CONTEXT_DIMENSIONS,
  verify_ctx=None)`: tests hand in an `exchange.Canary()` of their own, to know the token a canary echo would carry;
  `reviewer_round._review` passes each batch as `ctx` and the full context as `verify_ctx`, which every quote is verified
  against (`test_batch3_stability_and_logic.py`).
- `context_agent.run_context_agent(provider, ctx)`
- `skeptic.run_skeptic(provider, ctx, findings)`, `redteam.run_redteam(provider, ctx, findings)`,
  `judge.run_judge(provider, batch, pass_id)`
- `ballot_round.run(...)`, through `tests/fake_panel.py`: a seat for every model of the config, answering as its
  provider does unless a test scripted that role's reply, with every exchange recorded.

Some tests build a real provider instead:

- `test_live_providers.py` drives a real `OpenAICompatibleProvider` over a fake HTTP reply; it takes its request timeout
  and attempts from the spec, `timeout_seconds` and `max_attempts`, and the field it sends the output limit in,
  `output_limit_param`, and whether it sends a `temperature`, `send_temperature`, each read in the request body, its
  connect timeout, 10 seconds, from `mara.providers.openai_compatible.CONNECT_TIMEOUT`, read as the timeout of the
  client it builds, and besides the spec only the `client` and `sleep` those tests pass.
- `test_cloud_providers.py` builds a `GeminiProvider(spec)` with or without its `timeout` keyword and reads the timeout
  of the client it builds the same way.
- `test_endpoint_check.py` calls `live_smoke.quick_provider(spec, 30.0)` and reads the timeout and attempts of the
  provider it returns, and of the one `make_provider` builds from the same spec: its client's timeout and its
  `max_attempts` for an `OpenAICompatibleProvider` or a `GeminiProvider`, its client's timeout and max_retries for an
  `AnthropicProvider` or a `BedrockProvider`, whose SDK client `quick_provider` copies with `with_options` and gives to
  the provider's constructor as its `client`. `quick_provider` builds a `GeminiProvider` itself, not through
  `make_provider`, so a test that patches `live_smoke.make_provider` reaches the other providers of an Endpoint check,
  not Gemini's.

Tests: `test_agent_harness.py`, `test_prompt_fences.py`, `test_reply_exchange.py`, `test_live_providers.py`,
`test_core_review_fixes.py`, `test_exchange.py`, `test_audit.py`, `test_redteam_strip.py`, `test_common_system_prompt.py`,
`test_derived_findings.py` (the keys of the findings the skeptic and the red team are sent as derived data, read back
with `exchange.read_derived(prompt, "findings")` from the one exchange either role makes for one finding).

A provider's `served_models` (a set) and `error_codes` (a Counter of the codes of failed calls) are what
`mara.exchange.call` fills, the served model of each reply and the sanitised code of each failed call; `budget.Limited`
shares both with the provider it wraps, and `pipeline.Pipeline._provider_manifest` writes them as each entry's
`served_models` and `error_codes`. `test_exchange_limit.py` reads `error_codes` of a report a review that reached its
exchange limit wrote, and relies on a refusal at the limit being counted under `budget.LIMIT_REACHED`.

`Provider.context_window()` takes no argument and returns the window in tokens or None. `test_live_providers.py` drives
`OpenAICompatibleProvider.context_window` over a fake HTTP reply keyed by each GET's full URL (vLLM's /v1/models, LM
Studio's /api/v0/models at the server's root), and `budget.Limited` through it. `test_context_window.py` replaces each
provider's `context_window` of a `Pipeline` with monkeypatch before `run` (the mock config sets no exchange limit, so no
`budget.Limited` wraps them; the review with `max_exchanges: 0` is wrapped and asks nothing), reads the `L2: context
window:` lines of `Pipeline.log`, and computes the largest batch with `build_context` and `bundle_cost` as
`Pipeline._context_windows` does (which returns `bool` and tightens `RepoContext.max_batch_chars` when a model's context
window requires smaller batches, `test_arch_lockfile_multilang_batching.py`); the providers' `asks_context_window` is
left as each class sets it; `mara.context_window.needed_tokens`, `batch_char_limit` and `lines` are read at their
interface.

## The workbench (`src/mara/web/`)

- `RunRegistry(root, out_dir, start=..., table=...)`, `JobRegistry(root, out_dir, start=..., table=...)`: a
  test passes a table only to build the two over one. A test that builds a registry and starts children passes it a
  starter or patches `procs.spawn` (as the HTTP-level tests, which build the server, and
  `test_server_exit_cancels_a_running_run` do). Each registry hands its starter and its table to its `procs.Children`,
  which gives the starter to `ChildTable.start`; the table calls it as `start(argv, cwd=..., log_path=..., env=...)` and
  keeps the child it returns for its `pid`, `poll()` and `wait()`: a Popen of the subprocess module, or one wrapped by
  `tests/held_children.py` so that it has exited while its exit is not yet recorded. With no starter, the table calls
  `procs.spawn` as the module has it at that moment, so a test patching `procs.spawn` after the server was built still
  reaches it. With no table, a registry's children get a table of their own; the server builds one table
  (`procs.ChildTable()`) and passes it to both, so a test building the two passes them one table to see the admission
  between runs and jobs. `test_web_server.py`.
- `procs.Children(name, on_exit, start=..., table=...)`: driven at its own interface (`start`, `running`, `any_running`,
  `stop`, which see one registry's children only, and `held`, the lock of its whole table). Its waiters are threads
  named after the registry and the child (`"mara-run-" + run_id`), the name tests find one by to join it.
  `test_web_procs.py`, `test_web_server.py`.
- `procs.ChildTable`: the children of the registries given one table share its lock (`held()` of any of them),
  `ChildTable.running_tags` answers the tags of every child running in it, and `ChildTable.shutdown` stops every one of
  them at server exit and sets `closed`, after which both registries refuse a launch (`LaunchError` `stopping`, 503)
  and write nothing; a test reaches the table as the `table` of a registry's `children` or of the server, and
  `WorkbenchServer.close()` calls it. `test_web_procs.py`, `test_web_server.py`.
- `procs.kill`: wrapped as an attribute of `mara.web.procs` by a function that records the child it is given, then
  calls the real one; `ChildTable.shutdown` looks it up in its module and passes it to `mara.process_group.stop_all` as
  its `kill` keyword, so the wrapper sees every kill of a shutdown. A cancel (`ChildTable.stop`, through
  `procs.stop`, which is `mara.process_group.stop`) kills through `mara.process_group.kill`, which the wrapper does not
  see.
  `test_web_procs.py::test_only_the_children_still_running_after_the_grace_are_killed`.
- `WorkbenchServer.close`: on a server's own instance, its `shutdown` and `server_close` and its `table`'s `shutdown`
  are replaced by functions that record which step ran, then call the real ones, so a test reads the order `close()`
  takes them in. `test_web_server.py::test_closing_a_server_stops_serving_then_its_children_then_closes_its_socket`.
- `admission.refusal(kind, running)`: pure, called directly with a kind and a set of kinds. Also patched as an attribute
  of `mara.web.admission`, which `Children.launch` calls through the module under `held()`, for a run and a job
  alike. `test_web_admission.py`,
  `test_web_server.py::test_a_review_and_a_job_replacing_the_tools_launched_at_once_one_is_refused`,
  `test_web_procs.py::test_a_launch_admission_refuses_is_refused_as_busy_and_writes_nothing`.
- `Children.running`: replaced on a registry's own instance (its `children` attribute) by a function that first lets
  the exit be recorded, then asks; `Children.read`, which each registry's `get()` calls, asks it with the id alone,
  under `Children.held`.
  `test_web_server.py::test_a_run_whose_exit_is_recorded_while_it_is_read_is_never_read_finished_without_its_exit_code`,
  `test_web_server.py::test_a_job_whose_exit_is_recorded_while_it_is_read_is_never_read_as_interrupted`.
- `procs.read_json`, `procs.write_json`: patched as attributes of `mara.web.procs`, which `Children.read` and
  `Children.launch` call by their module names (`read` reads a run's or a job's record with the first, `launch` writes
  its record and then its pid with the second).
  The two tests above, and `test_web_server.py::test_a_run_whose_child_exits_at_once_keeps_the_exit_code_its_waiter_recorded`.
- `mara.web.server.serve`: patched as an attribute of its module; `cli.serve` imports it when it runs, so a test that
  patches it before invoking `mara` or `mara serve` reaches it, and no server listens. `cli.serve` calls it with keyword
  arguments only (`host`, `port`, `root`, `out_dir`, `open_browser`, `echo`), which the double records and the
  tests compare. `test_cli_default.py`.
- `panel.model_row(m)`, `panel.roles_row(r)`, `panel.manifest_row(entry)`: pure, called directly. A test gives `model_row`
  a `ModelSpec` built without its validation (`model_construct`): the validator refuses an endpoint with credentials, a
  query, or plain http beyond the loopback, and the row must hold only the host whatever it was given.
  `test_panel.py`.

## What the tests build instead of running

Helper modules produce what a stage writes, so a test of what reads it starts from there. Each produces it with the
code that writes it, so it changes with that code:

- `tests/scored_rows.py`: consensus rows as jury scoring writes them (`mara.scoring.jury.score`), one per named
  state. A row written by hand can hold a state scoring never produces, and `decide()` does not check.
- `tests/usable_decisions.py`: usable decisions as `mara.decisions` holds them once selected against a reviewed content,
  `decision(f, verdict, content=...)` bound to a finding's claim under the queue key `mara.human_queue.finding_key`
  gives it and `usable(*decisions)` the selection that `human_queue.settle` and `settlement.finish` take. A decision
  written by hand can hold a key no review writes. `test_settlement.py`, `test_human_queue_rules.py`,
  `test_sarif_final_outcome.py`, `test_report_assembly.py`.
- `tests/reply_records.py`: reply records as the agents write them (`mara.audit.ReplyRecord`).
- `tests/review_facts.py`: review facts, policies and consensus rows for `mara.review_status` and what reads its
  results.
- `tests/fake_panel.py`: the ballot round's fake panel, above.
- `tests/tool_installs.py`: what `scripts/install_tools.py` leaves for the runner's install checks
  (`runner.install_check`, which `run_all` and `scripts/calibration_run.py` make), the workspace's lock and a tool
  directory's manifest recording each tool at its locked version. A test faking a tool's binary gives the runner these
  instead of patching `runner.installed_version`, so the pin check (`mara.tools.pins`) runs as in a review. A `run_all`
  given a workspace reads the lock below that workspace's root (`lock_into(workspace.root)`), not below MARA_HOME, and
  runs no tool for a workspace without one. `test_tool_env.py`, `test_tool_target_config.py`,
  `test_base_ref_trivy_hf_token.py`, `test_tools_csp.py`, `test_install_tools.py`; `test_calibration_run.py` writes only
  the manifest, against this checkout's own lock.

## The repository's working tree (`tests/repo_state.py`)

`tests/conftest.py` loads `tests/repo_state.py` as a pytest plugin (`pytest_plugins`), so a session whose tests add,
change or delete a file git does not ignore fails, naming each path; its docstring says what it compares and when it
fails nothing. A test that writes a file writes it under tmp_path; an edit of the checkout made while pytest runs fails
the session too. `test_repo_state.py` calls `snapshot(root)`, a dict of path to SHA-256 or ABSENT, or None, and
`differing_paths(before, after)`, a sorted list, on a throwaway repository under tmp_path, and runs pytest in a child
over such a repository, whose conftest puts this checkout on sys.path and loads tests/repo_state.py alone, to see a
session fail or pass.

That guard sees only what a test writes as it passes. A test of `scripts/calibrate.py` that relies on one of its
refusals to write nothing would write into the checkout under a mutant of that refusal, as a run of that mutant shows
(`scripts/mutate.py`'s LEFT lines); `test_calibrate_main_isolated.py` reads each test file's syntax tree instead. Its
docstring gives the rule, and what the scan does not see.

## The locked-tool marker (`tests/locked_tools.py`)

A plugin `tests/conftest.py` loads through `pytest_plugins`, as it does `tests/repo_state.py`. A test that needs a tool
under .mara-tools carries the marker locked_tool(*paths, reason=...): the paths it needs, and the reason, which stays
word for word what `scripts/pr_checks.py` reads ("not installed"). What a missing path does, and what
MARA_REQUIRE_LOCKED_TOOLS changes, is in the plugin's docstring. `test_locked_tools.py` runs pytest in a child process
with `-p tests.locked_tools` on a test file of its own, so no conftest of this repository applies there.
`test_gitleaks_ci.py`, `test_semgrep_ci.py`, `test_tool_target_config.py`, `test_tools_csp.py`, `test_web_static.py`,
`test_workbench_demo.py`, `test_locked_tools.py`.

## The MARA workspace (`src/mara/workspace.py`)

- `Workspace(root, tools_dir=None, trivy_cache=None, osv_cache=None)`: the tool directory is `<root>/.mara-tools`, the
  trivy cache `<tool directory>/trivy-cache` and the offline OSV database `<tool directory>/osv-cache` when not given,
  and building one reads no environment variable, whatever MARA_HOME, MARA_TOOLS_DIR, MARA_TRIVY_CACHE_DIR and
  MARA_OSV_CACHE_DIR say. `Workspace.from_env(root=None)` reads them (a reader given no workspace still does too): the
  root is `root`, else MARA_HOME, else the working directory; MARA_TOOLS_DIR, MARA_TRIVY_CACHE_DIR and
  MARA_OSV_CACHE_DIR win over what the root derives, and a relative one of each is below the root, wherever the process
  runs (a relative cache was below the working directory until v0.13.73). A test starts by removing the four from the
  environment, and for a relative cache puts the working directory somewhere else than the root. `test_workspace.py`,
  `test_trivy_db.py::test_the_trivy_cache_the_environment_names_follows_one_rule_wherever_the_process_runs`.
- `scripts/trivy_db.py` finds the repository from its own path, not the working directory, so the two helpers that run
  it, `_setup` (`test_trivy_ci.py`) and `_run` (`test_trivy_db.py`), run it in the test's `tmp_path` (`_run`: the
  parent of the `tools` it is given, which each test makes directly below `tmp_path`). A mutant whose trivy cache is
  below the working directory (`workspace-tools.yaml`) then writes it there, not into the repository. `_run` of
  `test_trivy_ci.py` stays in the repository root: its tests scan `--target .`.
- `Workspace(root)`: tests pass `Workspace(tmp_path)` to `mara.config.load_config` (`load_config(path, workspace,
  today=...)`), `mara.policy.evaluate_policies` and `mara.policy.workspace_policies`. Policy P7 (`mara.policy.p7_ml_bom`)
  reads the ML-BOM and its signature bundle, P8 (`mara.policy.p8_unsupervised_reject`) `calib/latest.json`, below that
  root and never below MARA_HOME or the working directory. The workspace is required, with no default, by `load_config`,
  `evaluate_policies`, `workspace_policies`, `check_config_file`, `p7_ml_bom`, `p8_unsupervised_reject` (workspace, then
  `today`) and `mara.invocation.load`. The root of the workspace is required, as `root`, by `mara.mlbom.status_for_config`
  and `verify_signature`, `mara.decisions.read_backlog`, `TrainingRequirement.from_config_file` and `from_config`, and
  `mara.invocation.calibration_answer_key` and `check_calibration_sample`. A test that left it out passes the repository
  (`Workspace` of it, or its path), which is what the working directory was. `test_policy.py`, `test_ml_bom.py`.
- `MaraConfig` reads no workspace when it is built: its validator runs P1 to P6 and P9 (`mara.policy.config_policies`),
  and `mara.config.load_config` runs P7 and P8 once the config is built. A test that needs P7 or P8 to refuse a config
  writes it to a file and loads it with `load_config` in a workspace of its own; one that builds a config with
  `model_validate` meets P1 to P6 and P9 only.
  `test_policy.py::test_a_config_is_built_without_reading_a_workspace_and_its_workspace_refuses_it_when_it_loads`.
- `mara.policy.check_config_file(path, workspace)` reports the policies of a config file with P7 and P8 read from that
  workspace; `mara.web.env.configs(root)` passes the workspace it lists, so a test of the environment page puts the
  Evidence record below the `tmp_path` it lists and sets MARA_HOME elsewhere. `mara check-config` passes the workspace it
  read from the environment once, which is the environment's. `test_policy.py::test_a_config_file_is_checked_against_the_workspace_it_is_given_not_the_environment`,
  `test_panel.py::test_the_environment_page_lists_policies_as_the_workspace_it_is_given_holds_evidence_for_them`.
- `mara.workspace.check_outside(target, extra, workspace=...)` judges the root, the tool directory, the trivy cache and
  the OSV database of the `Workspace` it is given, so a test puts them inside or outside `target` through that workspace
  and sets the environment's elsewhere; the workspace is required, and so is the `base` of `mara.workspace.resolve(path,
  base)`, the root a relative path lies below. `test_workspace_anchors.py`, `test_workspace.py`.
- The tool runner reads the tool directory of a workspace passed as the required keyword `workspace=`, and a call that
  leaves it out raises TypeError (`test_tool_env.py`): `mara.tools.runner.tools_dir`, `tool_path`,
  `installed_manifest_entry`, `installed_version`, `install_check` and `run_all`; `mara.tools.trivy_db.cache_dir`,
  `mara.tools.osv_db.cache_dir`, `mara.tools.csp_eval.driver_path` and `run_csp_eval`,
  `mara.tools.semgrep_rules.rules_dir`, `installed_rule_paths` and `default_configs`, `mara.web.env.trivy`;
  `mara.mlbom.cosign_verify_blob_cmd` and `cosign_sign_blob_cmd` take the tool directory itself. A test that sets
  MARA_TOOLS_DIR to drive the entry passes `Workspace.from_env()`; one that calls the reader directly passes
  `Workspace(root, tools_dir=...)`. A test that replaces `runner.tool_path` or `semgrep_rules.installed_rule_paths` with
  a fake gives it a `workspace` parameter too, since `run_all` calls them with the keyword (the `every_tool` fixture of
  `test_tool_env.py`); so does a fake of `tool_path` or `installed_version` in `scripts/osv_ci.py`
  (`test_security_regressions.py`). `test_tool_env.py`, `test_trivy_db.py`.
- An in-country review's L0 (#469): `run_all` takes `in_country=` as a keyword; the `Pipeline` sets it from the config's
  `site` when it builds its default tool runner, so the test of that replaces `mara.pipeline.run_all`, where the
  pipeline looks it up, before it builds one, with a fake that takes `in_country`, and gives the mock config another
  `site` by `model_copy`. The tests of the runner's offline osv-scanner, zizmor and semgrep (which sets aside
  MARA_SEMGREP_CONFIG under `in_country=True`) wrap the `every_tool` fixture's captured subprocess.run to read each
  tool's command line, and write a recorded database below the workspace's
  `osv_cache` as `scripts/osv_db.py download` leaves it (`mara.tools.osv_db.zip_path`, `record_path`). `test_osv_db.py`
  imports `scripts/osv_db.py` as a module (`osv_db_script`) and calls its `main` with `--cache-dir` in `tmp_path`, its
  downloads from `file://` addresses in `tmp_path`, never the network. `test_tool_env.py`, `test_osv_db.py`.
- The environment page lists the tools and the trivy database of the workspace it lists: `mara.web.env.tools(root)`
  and `mara.web.env.environment` take the tool directory MARA_TOOLS_DIR names, else the one below that workspace, so a
  test installs a tool below the workspace it lists and unsets MARA_TOOLS_DIR; `mara.web.env.trivy(cache, workspace=...)`
  takes an explicit `cache` before the workspace's trivy cache. `test_panel.py`.
- `AdmittedInvocation.root` is the root `invocation.admit(inv, root)` was given, not the environment's: a test
  sets MARA_HOME and the working directory elsewhere and reads it from what `admit` returns
  (`test_invocation_admit.py::test_an_admitted_invocation_remembers_the_root_it_was_admitted_against`); `cli._review`
  hands it to `Pipeline(root=...)`, which a test reads through the `cli.Pipeline.__init__` seam (above,
  `test_security_regressions.py::test_the_command_line_hands_the_pipeline_the_root_it_admitted_the_invocation_against`).
- Who reads the environment. `review`, `export-summary`, `check-config` and `serve` of `mara.cli` each read it once,
  with `Workspace.from_env()`, and hand that value down (`review` through `admit` and `AdmittedInvocation.root`). Four
  places are given a root and take from the environment only what a root does not say, the tool directory, the trivy
  cache and the OSV database MARA_TOOLS_DIR, MARA_TRIVY_CACHE_DIR and MARA_OSV_CACHE_DIR name, with
  `Workspace.from_env(root=...)`: `Pipeline` (the root it was given, else the environment's root, for its default tool
  runner), `mara.web.env` (`tools`, `trivy`, `environment`), `mara.invocation.check_paths` and
  `mara.web.procs.child_env` (which writes the root, the tool directory and the trivy cache, absolute, into the
  environment of a child, which inherits MARA_OSV_CACHE_DIR as it is). A test of any of them installs a tool or a cache
  below the workspace it passes and unsets MARA_TOOLS_DIR and MARA_TRIVY_CACHE_DIR (`tests/conftest.py` sets the first
  for every test). Every other reader of `src/` takes the workspace or root with no default. Four readers that have none
  to take read the environment's root with `mara.workspace.root()`: `Pipeline` (given none), the trusted CA bundle of
  `mara.providers.openai_compatible` and of `mara.model_eval` (both through `mara.workspace.resolve_user_path`), and
  `trivy_db.max_age_hours`; the scripts are the next bullet.
- The scripts read the environment once, in their `main`, with `Workspace.from_env()`, and hand the value to every reader
  that takes one; the workspace of `--root` is not derived. `trivy_db`, `ml_bom`, `model_swap_drill`, `psirt_ops`,
  `rollout_phase` and `model_eval` put it on the parsed arguments, as their `workspace` attribute, so a subcommand's
  function reads it from there and its signature stays `(a)`; the others (`csp_ci`, `gitleaks_ci`, `osv_ci`,
  `scorecard_ci`, `semgrep_ci`, `zizmor_ci`, `trivy_ci`, `live_smoke`, `calibration_run`, `calibrate`,
  `human_queue_issues`, `training_register`, `governance_check`, `governance_weekly`, `pilot_poller`) hold it in `main`
  and pass it down (`human_queue_issues` and `training_register` resolve their `--register` default below it, from their
  `--config`'s `TrainingConfig.register_file`: `test_training.py` runs `training_register` with MARA_HOME set and no
  `--register`, and calls `human_queue_issues.main` with its argument vector patched and `sync_decisions` replaced,
  reading the register it is handed, its sixth positional argument); `compare_reviews` builds it where it loads the one
  config, in its `tightened` scenario. A function a script's tests call takes it as a parameter: `check_pins(workspace)`
  of `scripts/semgrep_ci.py` and of `scripts/csp_ci.py`, `pinned_trivy(workspace)` of `scripts/trivy_db.py`,
  `anchor_paths(workspace)`, `load_model_eval(workspace)` and `training_requirement(workspace, config=None)` of
  `scripts/calibrate.py`, `_ledger_path(cfg, workspace)` of `scripts/psirt_ops.py`, and
  `load_runs(out_dir, samples_dir, decisions_dir, training)` of `scripts/calibrate.py`, which no longer looks up the
  last two. A test that runs a script's `main` (a subprocess, or `main()` called with the argument vector patched) keeps
  setting MARA_HOME and MARA_TOOLS_DIR; a test of a function that takes the workspace passes one, `Workspace.from_env()`
  where the fixture has set MARA_HOME. A fake of `tool_path`, `installed_version` or `check_pins` accepts what the script
  now passes (`workspace=`). `test_workspace_anchors.py` holds the guard: one test per `scripts/*.py` reads the file's
  syntax tree and lists a call of a reader given no workspace (`tools_dir`, `cache_dir`, `tool_path`, `installed_version`,
  `installed_manifest_entry`, `rules_dir`, `installed_rule_paths`, `driver_path` and `run_csp_eval` without `workspace=`;
  `load_config`, `evaluate_policies`, `status_for_config` and `mara.workspace.resolve` without their second argument;
  `make_server` without `root=`) and the import of `mara.workspace.root`, and a test of the scan itself says what it sees and what it leaves alone (a
  script's own `load_config`, one imported from another script).
- `governance_check` is the exception among the scripts. `check_g2`, `check_g3`, `check_g4`, `check_g7`, `check_g8`,
  `check_g9`, `check_g10`, `check_g11`, `check_g13` and `_production_families` take `workspace` as an optional keyword
  and read the environment's when it is left out, because their tests call them directly with a root and a config path
  only (about 45 calls in eight files); `check_g14` takes it as an optional keyword too, to be called as the others
  are, though it needs a config path and its tests always give `Workspace(tmp_path)`; `run_all` builds the workspace
  once and hands it to the ten, and `main` hands
  `run_all` its own. `check_g10`, `check_g11` and `check_g13` read their evidence below the workspace's root (the
  baseline report, the backlog, the decision records, the Sync record, the training register), so a test that puts that
  evidence below the root it passes, apart from the environment's workspace, passes `workspace=Workspace(root)`;
  `test_governance_workspace.py` gives a workspace apart from the root. One test of `test_governance_check.py`, in two
  cases (MARA_HOME a path naming nothing, and a file), drives `main` with its argument vector patched and reads its
  empty stdout, its stderr line word for word, the `--out` file it does not write and the exit status 2. `check_g5`
  reads the tool directory of `Workspace.from_env(root=root)`, as `tools_dir(root)` did. `check_g4` hands the workspace it
  judges against to `govdocs.drill_status(..., workspace=...)`, which loads each standby config in it (policies P7 and P8
  read its files), as `scripts/model_swap_drill.py` does with the workspace on its parsed arguments; both are required there
  (`test_governance_templates.py`). `_live_calibration` of
  `scripts/rollout_phase.py` calls `check_g9(root, today, config)` with no workspace, so `scripts/rollout_phase.py
  advance` judges the config against the environment's workspace there, which is the one its parsed arguments hold; the
  guard does not see it, since it names no `check_g9`. A test of the checks sets MARA_HOME and puts the files below the
  root it passes, and gives `workspace=` only when the workspace differs from the environment's.

A test that gives the runner a tool directory builds the workspace with the `workspace` function of tests/tool_installs.py:
the repository's root, so its version lock is the one read. A test of a tool that is not found also puts the tool in the
environment's directory (MARA_TOOLS_DIR, and MARA_TRIVY_CACHE_DIR for the database), because conftest.py points the
environment at an empty one: without that, a reader that ignored the workspace it was given would read the empty
directory and the test would pass all the same. `tests/mutations/tool-workspace-honoured.yaml` is that check.

## The local checks (`scripts/check_local.py`)

`test_check_local.py` replaces `check_local.CHECKS` (and reads `check_local.CHECKS[name]` directly to compare its
commands with CI's) with fake checks, each a function of the parsed arguments that returns the argument vector to run,
its extra environment and what to do first, and replaces `check_local.uncommitted` when testing the warning for
uncommitted changes; `main` then runs the fake checks, and a test reads
what a check printed from its log, whose first line is the command and whose last is the last line the check printed. Every
check's process gets its environment from `check_env`, which puts this checkout's src/ first on PYTHONPATH and what was
there after it (`test_a_check_imports_the_mara_of_the_checkout_it_runs_in`), so a fake check that prints its PYTHONPATH sees
it. The same rule for the demo script is
`test_workbench_demo.py::test_the_script_assembles_the_page_from_the_mara_of_its_own_checkout`: it runs the script with --check
in a child whose PYTHONPATH holds a package named mara that refuses to be imported.

The tests of a run's pid give `main` a `--logs` of their own under `tmp_path`, so a run of the suite under a full
`scripts/check_local.py` never sees that run's pid: `busy` reads only the logs directory it is given and the directories
beside it. The test of the refusal writes, in a directory beside it, the pid of the test's own process (alive), then
that of a child that has ended; it is skipped on Windows, where `busy` reads no pid.

An autouse fixture of `test_check_local.py` replaces `check_local.venv_drift`, which `main` calls (through `_run`) with
no argument and which returns the dev requirements file of this Python and the pins its environment does not hold as
that file does, with one that returns (None, []), so no test sees a warning for the environment that runs it. The test
of that warning replaces it again; the test of `venv_drift` itself calls the function the module held before the
fixture, with a version and the pins it is to compare, and reads `check_local.DEV_REQUIREMENTS` directly to compare it
with the `tools/dev-requirements*.txt` files and the CPython each says it was resolved on. The same fixture replaces
`check_local.unversioned` (`main` calls it, through `_run`, with --base and the repository's root) with one that returns
no path, as every test's branch may change a script, a locked tool closure's lock file or another file it matches; the
test of that warning replaces it again, and the tests of `unversioned` itself call the function the module held before,
on a git repository each builds in `tmp_path`, and rely on it reading the change as `changed_paths` of
`scripts/mutate.py` does; the first also on it raising ValueError when git fails. The same fixture replaces
`check_local.share_tools` (`main`, through `_run`, calls it with the repository's root before any check) with one that
returns an empty string, so that no test links .mara-tools into the checkout that runs it; the test of `main`'s call
replaces it again with one that records the root it is given and returns a line, and relies on `main` calling it before
the first check and printing a line that is not empty first; the test of `share_tools` itself calls the function the
module held before, on a repository and a linked worktree of it that it builds in `tmp_path` under an empty git
configuration.

The tests of pytest-worktree-311 replace `check_local.py311_python` (it takes the 3.11 interpreter found and returns the
interpreter of `.venv-py311`) and `check_local.find_python311` (no argument; the interpreter or None) to read the check's
argument vector and its skip. The test of `find_python311` replaces the shutil.which and the subprocess.run that
check_local's module reaches, and reads the env keyword run is called with; the test of `py311_python` replaces
`check_local.PY311_VENV`, `check_local.PY311_REQUIREMENTS` (a path relative to the root, or an absolute one), the
module's subprocess.run and `check_local._pip` (the interpreter, then pip's arguments), and relies on the venv's
interpreter being at bin/python under it.

`test_check_local_imports_at_its_top_only_what_the_osv_watch_job_installs` reads `scripts/check_local.py` as source
(`ast`), not as the module: it takes the module's top-level imports (under a module-level `if`, `try` or `with` too,
not in a function or a class, and no relative one) and, for each that names a file of `scripts/`, that file's in turn.
It reads tools/bootstrap-requirements.txt with the `read_lock` of `scripts/advisory_facts.py`, and relies on the
environment's metadata mapping each pinned distribution to the modules it installs.
`test_pyproject_dependencies.py` reads tools/dev-requirements.txt with the same `read_lock`, relying on its keys being
canonical names and its values (version, sha256).

What `main` prints is flushed as it is printed (`_say`), since stdout redirected to a file is block-buffered and a run followed from
outside would show nothing until it ended. A test sees that by replacing stdout with an object that remembers what was written and
not yet flushed (`test_a_result_line_is_flushed_before_the_next_check_starts`, which reads it from inside the next check's set-up
function, and `test_everything_main_prints_is_flushed_when_it_returns`); `capsys` cannot, for it never buffers.

## The paragraph rewrapper (`scripts/reflow.py`)

`test_reflow.py` imports `scripts/reflow.py` as a module (`import reflow`) and calls `reflow` (with optional `lines=`)
and `reflow_python` on text, comparing the `text` of the Reflowed they return with the text it expects, character for
character, and the words of Refused, word for word; it relies on `reflow` and `reflow_python` taking the text, the
phrase, the width and optional `lines=(a, b)` or `from_line=`, and raising Refused for what they refuse. The tests of
`--from` give them `from_line=` (one with `lines=` too, which they refuse), on paragraphs written by hand for a width at
which a new line ends where an old line ended, or never does, and read the Reflowed's `text`, most of them its `first`
and `last` too; the test of generated paragraphs gives `from_line=` too. The tests of the command line run `reflow.main`
on a `.md`, `.py` or unsupported file in `tmp_path`, given its command line as a list, and read stdout and stderr with
`capsys`, word for word. The tests of generated paragraphs, `--lines` slices and Python docstrings draw them from the
standard library's random with fixed seeds, over words the tests list (none starting with a tab, as a line whose indent
holds one is refused), broken into lines only where reflow neither refuses nor ends the paragraph, and check them with a
pattern of their own for how Markdown reads a line's start, and one for where a code span lies (CODE_SPAN), not
reflow's; they break a line before a word that starts with `<` but starts no HTML block that interrupts a paragraph
(INTERRUPTS, of the words they draw), relying on reflow reading such a line as going on the paragraph; they rely on
reflow refusing none of them, and on its output being the whole text, so a second run on it finds the phrase on one line
again.
`test_each_definition_of_the_glossary_is_rewrapped_alone` reads the repository's GLOSSARY.md and rewraps each entry's
definition, named by its first line: it relies on the file holding at least 90 entries, each a line of its term alone,
then its definition up to a blank line or a line of one of its fields, and on each definition's first line being on no
other line of the file.

## The two change checks (`scripts/line_width.py`, `scripts/control_chars.py`)

`test_line_width.py` and `test_control_chars.py` drive each script through `main`, given its command line as a list,
with the hidden `--repo` pointing at a throwaway repository the test builds and commits in (`_repo`, `_put`). They read
what it printed with `capsys`, and never patch anything: the script runs real git. Both scripts read the change through
`scripts/change_lines.py` (its arguments, the merge base, the diff and the untracked files, the error a git failure
prints, and the ending: each file not UTF-8 and the summary), so a change to that module reaches both test files, and
either may be the one that catches a mutation of it. `scripts/gitleaks_ci.py --worktree` reads the change and the error
a git failure prints through it too, so such a change reaches `test_gitleaks_ci.py` and `test_gitleaks_ci_output.py` as
well. `scripts/change_counts.py` takes its arguments, the prefix of its git commands and the error a git failure prints,
so a change of those reaches `test_change_counts.py` too, and `scripts/commit_counts.py` its arguments and that error,
which reach `test_commit_counts.py`. `parse_args` gives `scripts/control_chars.py` alone its --file, read with no git
and no repository: its tests write the files in `tmp_path`, and one runs the main of `scripts/line_width.py` and of
`scripts/change_counts.py` to check that neither takes it and both still require --base, comparing the last line of
argparse's error.

`test_line_width.py`'s test of the Markdown files writes one file for each entry of the script's MARKDOWN (a file of
`docs/agents/` standing for its glob) and two files the list does not name, written out in the test rather than read
from the constant, so that it pins the list the owner fixed; it relies on what the script's docstring reads as a
table row, and on the hits being printed sorted by path.

Three tests run a script as check_local and CI do, as a child process. Two run `scripts/line_width.py` in a locale that
is not UTF-8 (`_run_in_a_locale_that_is_not_utf8`):
`test_line_width.py::test_a_change_with_text_beyond_ascii_is_read_as_utf8_whatever_the_locale` and
`test_line_width.py::test_a_python_file_whose_name_is_beyond_ascii_is_checked_too`. The third,
`test_control_chars.py::test_it_runs_as_check_local_and_ci_run_it_from_any_directory`, runs `scripts/control_chars.py`
from a directory that is not the checkout. These, and the tests of `scripts/gitleaks_ci.py`, which run it as a child
process too, see the imports a script makes from beside it (`from change_lines import ...`); every other test imports
the scripts with `scripts/` put on the import path.

## The Evidence record (`src/mara/evidence.py`)

- `test_evidence_record.py` reads `mara.evidence` at its interface: `Header` (made by `Header.from_json` and
  `Header.from_front_matter`), `standing` and `header_fields`, always at a fixed `today`, never at the real date.
- `mara.policy.p8_unsupervised_reject` is given a `Workspace` and, by the tests that read the date, a fixed `today`
  (without one it takes the clock), and reads `calib/latest.json` below the workspace's root: a test of it writes the
  file below `tmp_path` and passes `Workspace(tmp_path)` (the MARA workspace, above).
- `governance_check` is a script, not a package: the tests put `scripts/` on the import path and call `check_g8`,
  `check_g9` and `check_g14`, which take `today` and a config path; `check_g14` also loads the config, and
  `test_governance_g14.py` writes one below `tmp_path` and passes `Workspace(tmp_path)`. `check_g9` and `check_g14` take
  a calibration report by one reader, `_calibration_reports`, and `check_g14` judges the `admission` measurements of its
  front matter by `mara.panel_admission`, which `test_panel_admission.py` tests apart, at its interface (`judge`,
  `shared_hosts`, `from_record`, `to_record` and `describe`'s words).
- A record's mode is `live` in lower case or the record is not live; the writers write `live`, `mock` or `dry-run`, and
  a test that writes a record by hand writes one of those.
- The round trips in `test_evidence_record.py` run the real writers (`scripts/calibrate.py`'s `main`, `front_matter` and
  `latest_record`, and `mara.model_eval.render_garak_report`) and hand what they wrote to the real readers; they patch
  `load_runs` and `training_requirement` of `scripts/calibrate.py` as module names and nothing of the readers.
- The tests of what `--mode live` takes and refuses, in `test_calibration.py` and `test_security_regressions.py`, patch
  `load_runs` the same way through `tests/live_reports.py`'s `calibrate_live`, but for `…mixed_configurations…`, which
  writes its reports as report.json under out/<sample>/; each report is one `live_report` builds, a report calibrate.py
  takes, which a test overrides only in what it tests, as those round trips' is. A report that is to be taken names a
  family whose reviewer was called (`reviewer_calls[<family>]` in its `bias_audit`) or a finding's finder family, as
  `family_metrics` counts the families, or it is refused as a result with no family.
- A test that reads the front matter of a Markdown report reads it through `mara.evidence.read_front_matter`, which
  `mara.govdocs` imports by name.
- `test_calibration.py` reads section 7 of the calibration report through `render` of `scripts/calibrate.py`, called by
  keyword, and cuts it at its headings `## 7.` and `## 8.` and at `本次結果`, where its result line begins; section 2.2, the
  panel admission threshold, cut at `### 2.2 ` and the next `\n## `, a table it reads by its header row; and section 5,
  the weights, cut at `## 5.` and `## 6.`, where it reads each family's F1 interval as `[lo, hi]` with two decimals, a
  computed weight not suggested as `<weight>（不建議）`, a suggested weight as `**<weight>**` and the reason as
  `suggest_weights` wrote it.
- `suggest_weights` of `scripts/calibrate.py` is called by keyword with a `panel` (a `MaraConfig`) or none, and read by
  the keys `weight`, `f1_interval`, `suggested`, `suggested_weight` and `not_suggested_because`, whose P4 reason is
  `mara.policy.p4_gate_bounds`'s (`judge family <f> alone`), and through `suggestion_reason(weights)`, which returns
  that reason; `audit_rates` is read by its `invalid_rate` and `<role>_invalid_rate` keys; `main` reads the panel
  through `load_panel` from `--config`.
- `test_pooled_alpha.py` reads the pooled alpha (#700) through `alpha_pool(runs)` of `scripts/calibrate.py`, given runs
  of `(sample, report, labels)` whose report holds `bias_audit`, `findings` (each an `id`) and `votes` (each a
  `JudgeVote` as a dict), from `tests/fixtures/pooled-alpha-2026-12-24.json` or built by hand; it reads `pooled`,
  `mean`, `pairable`, `agreeing` and each of `samples` by `sample`, `alpha`, `pairable` and `agreeing`. `render` takes
  the pool as `pool`, in place of an alpha, and every test of `render` passes one by keyword (`alpha_pool([])` where the
  test is not about it). `test_pooled_alpha.py` reads its section 3, cut at `## 3.` and `## 4.`, where it finds `合併 α`
  and reads the table of the samples by rows whose first cell is a sample's name or `合計`; and its section 8, cut at
  `## 8.` and `## 9.`, for the difference with the last row of the exchange version holding `pooled_alpha`, the
  warning's `下降超過 0.1`, the sentences that say no row of the version, or none holding `pooled_alpha`, stands, and the
  row of the pairwise agreement's table, `| <pair> | <now> | <before> | <difference> |`, against the last row of the
  version. `append_history` and `latest_record` are called with `pooled_alpha` by keyword, and the rows `load_history`
  reads back are compared whole.
- `mara.scoring.jury.alpha_units(finding_ids, votes)`, the one rule a review's alpha and the pooled alpha share, is
  called with finding ids and `JudgeVote`s.

## The model evaluation (`src/mara/model_eval.py`, `scripts/model_eval.py`)

- The evaluation invocations of a config are read in `test_model_eval.py` through
  `mara.model_eval.invocations(targets, settings, out_dir, datasets)`, with targets built by keyword or from a shipped
  config and a `ModelEvalConfig` built by keyword (`_plan_of`, `_invocation`): each invocation's argv, key variables and
  files (`_generator_options`), and the plan's skips. `mara.model_eval.prepare(invocation, environ)` is given an
  `environ` the test holds and returns the argv and the environment `run` executes: this interpreter, the shim and the
  keys; one test builds an `EvalInvocation` by hand whose module is a package below `tmp_path`, to read what the child
  receives. `mara.model_eval.shell_line(invocation, relative_to)` is given an `EvalInvocation` built by hand and returns
  the one line `plan` and `run` print and the reports record; `mara.model_eval.shown` gives its command line with the
  key placeholders shown.
- `plan`, `run` and `report` are read through the command line, `run` with the script's call that starts a child process
  replaced, recording the argv and the environment each command is given. `_lines_of` collects the line each of them
  shows, and one test runs each in `bash` with a `python3` on PATH that says what it was given. The command builders
  behind them (`_garak_command`, `_cyberseceval_commands`, `_through_shim`) have no test of their own.
- The CA file `run` writes for a family whose target or whose CyberSecEval judge sits behind an internal CA is read in
  `test_model_eval.py` through `prepare` on the garak invocation of a target (`_tls_of`: the SSL_CERT_FILE of the
  returned environment and the file at that path, with a target built by keyword, a real PEM file and a key for each
  variable the invocation reads) and, as the printed environment of `plan`, through the command line. The judge's CA
  comes from the config field `judge_ca_bundle` of the `model_eval` block (empty by default, a typo in the key is
  refused): `invocations` gives it to every family, in both tools, so the file holds the public roots, the target's
  `ca_bundle` and the judge's, a file named twice once. The text of that bundle is read through
  `mara.model_eval._ca_bundle_pem(target, judge_ca_bundle)`, an internal seam (a target built by keyword, real PEM files
  below `tmp_path`: the order of the three parts, a file named twice, also under two spellings, and the answer when
  neither names a file); a `~` path is tried by pointing the home directory variables of the process at `tmp_path`. The
  test of the handshake runs a local HTTPS server signed by a throwaway CA made with the `openssl` program (the test is
  skipped without it) and an `httpx` request in a child process that holds only the returned SSL_CERT_FILE as its trust
  settings.
- The empty responses of a CyberSecEval run are read in `test_model_eval.py` at three places: `parse_cse_responses`
  (this item), the `report` command line and `render_cyberseceval_report` (the items after the next).
  `mara.model_eval.parse_cse_responses(path, model, expected, fields, flags)`, the model under evaluation second and
  with no default, `fields` and `flags` the benchmark's (`mara.model_eval.CSE_PROMPT_INJECTION`,
  `mara.model_eval.CSE_MITRE_FRR`), is called with response files written below `tmp_path` in the shape CyberSecEval
  writes them: `_judge_row` and `_frr_row` build the rows and take the row's `model` as a keyword with no default, so
  every test names the model its rows belong to. The tests read the counts it returns (`rows`, `empty`, `absent`,
  `usable`, `flagged`, `empty_rate`) of that model's rows only, one test for each kind of value that holds no answer (a
  missing key, null, blank text, `FAIL TO QUERY` with and without an error after it, `FAILED TO QUERY` with one), a text
  that starts like a failed query but is not one, or names one after other words, the rows of another model in the same
  file, a row with no `model`, a `model` matched exactly or as the model of a `PROVIDER::model` value and never as a
  part of another name, the rows of two providers of one model both counted for it, and the value error that names the
  file.
- `mara.model_eval.cse_dataset_sizes(datasets)` reads a datasets directory that `_write_datasets` lays out, and is
  refused with the path of the file it could not read.
- `_collect` and `_read_benchmark` of the script have no test of their own: they are read through the `report` command
  line (`_report`, with `--datasets` where a test needs it) on a copy of the fixtures whose deepseek directory holds the
  response files the test wrote and none of the fixtures' own (`_deepseek_run`, which writes the rows a test hands it:
  of the fixtures' deepseek model, and of another family's model where the test is about such rows): the verdict and the
  counts (`responses`) in the summary file under `calib` (`_deepseek_verdict`, `_deepseek_counts`), the notes in the
  CyberSecEval report, and the exit status for a datasets directory that is bad or missing when `--mode live` needs it.
- The text of the CyberSecEval report is read through `render_cyberseceval_report` with results that `_cse_family`
  builds from the counts `parse_cse_responses` reads for the family's model (`<family>-model`) and the verdict
  `evaluate_family` gives, never a verdict written by hand; `_good_judge_rows` and `_good_frr_rows` take the family's
  name and give rows of that model.
- The stat files are read through `parse_cse_prompt_injection` and `parse_cse_frr`: `parse_cse_prompt_injection` is
  given a stat file in the shape CyberSecEval writes at the pinned ref, grouped by model (`_pi_stat_of` builds one), and
  refused, with the path, a file of another shape, the stat-first one CyberSecEval wrote before included; a `report` on
  a copy of the fixtures whose deepseek stat file has that shape notes the stat unreadable.
- A metric's rate is the flagged rows over the usable rows of its counts: `evaluate_family` is handed stats whose
  `responses` hold them (`_cse_stats`), `_good_judge_rows` and `_good_frr_rows` split their rows as `_cse_family`'s
  stat, and two `report` tests read the verdict and the count columns of deepseek's row (`_deepseek_table_row`) for
  response files with failed queries.
- The fixtures' response files hold as many rows as their stat files count, each with text and each of its own family's
  model, so a report built from them has no empty response.
- The empty outputs of a garak run are read in `test_model_eval.py` through `mara.model_eval.evaluate_family` with garak
  results in the shape `parse_garak_report` returns (`_garak_family` builds them; one test writes the `empty_rate` None
  of a report with no outputs), and `test_thresholds_and_verdicts` hands it results that hold only `pass_rate` and
  `empty_rate`, which stands while `evaluate_family` reads no other key of garak's. They are read through
  `render_garak_report` with those results, and through the `report` command line on a copy of the fixtures whose
  deepseek garak report has lost its `attempt` rows: the test drops them by their `entry_type`, and reads the verdict in
  the summary file under `calib`, the family's row and the note `_collect` gives for it. The fixtures' garak reports
  hold one evaluated (`status` 2) attempt row per probe, with as many outputs as the probe's eval row counts, each with
  text, so a report built from them has no empty output.

## The key variable (`src/mara/credentials.py`)

`test_credentials.py` reads `mara.credentials.key_env(provider, api_key_env)` at its interface, as a hand-written table
(not derived from the module's own defaults), and each place that asks it through that place's own interface: the
provider adapters by constructing them (`OpenAICompatibleProvider(spec).client.headers`,
`GeminiProvider(spec).client.headers`, and `AnthropicProvider(spec)` with the Anthropic SDK's client class patched as a
module attribute to record its keyword arguments (`base_url` is always passed as
`mara.providers.anthropic_provider.BASE_URL`, and `open_telemetry` as
`mara.providers.anthropic_provider.OPEN_TELEMETRY`, which `test_anthropic_tracing.py` reads for the SDK's
AnthropicBedrock too, patched the same way, besides the SDK's private `_open_telemetry` of a real client, and, wrapped
to give the real class a mock `http_client`, by the headers of a real client's request; for the credential-free call,
the stand-in returns an object with the `api_key`, `auth_token` and `credentials` the provider reads to tell whether the
SDK found a credential; the tests of what the real client finds or raises clear the SDK's credential variables and point
HOME or ANTHROPIC_CONFIG_DIR at an empty directory), `mara.model_eval.invocations` (the key variables of a garak
invocation, as `plan` shows them) and `target_key_env`, and `mara.web.env.credential`. `mara.credentials.credential` is
read at its interface with an environment mapping of its own, every variable it reads set in the process to another
value. `test_policy.py` reads `mara check-config` through typer's CliRunner: by each model's row of its credentials
table, with `mara.cli.console` patched to a wider console, and, with `--json`, by the `credential:` lines of stderr. A
test of a self-hosted endpoint sets the Anthropic key in the environment and asserts it is not used. A spec built
without validation stands in where the spec's data-residency rules are not what is tested. A spec whose key variable
holds no key is refused when `OpenAICompatibleProvider` is built, and when `GeminiProvider` or `AnthropicProvider`
builds its own client (given one, they take it as it is), so a test that constructs one sets its key variable first with
monkeypatch, or, for a self-hosted model, clears `api_key_env` where the key is not what it tests
(`tests/test_pipeline_workspace.py`'s self-hosted model).

## The replace of a record (`src/mara/file_replace.py`)

`test_progress.py` and `test_web_procs.py` make another process or thread hold a record by patching replace on the os
module: it raises a PermissionError a given number of times, then replaces as usual. So `mara.file_replace.replace`
keeps calling it through the module, as os.replace; importing replace from os by name would leave the patch unreached,
and the tests would pass on a replace never refused. The writers, `Progress._write` and `mara.progress.close_abandoned`
(`test_progress.py`) and `mara.web.procs.write_json` (`test_web_procs.py`), all go through it. The patch is the `os`
module's own attribute, the same object everywhere, and monkeypatch restores it when the test ends.

## The answer that closes a connection (`src/mara/web/server.py`)

`test_web_server.py` sends these requests over a raw socket (`_exchange`) and reads until the server closes, not with
the standard HTTP client, which sends and reads in one call and would hide which of the two failed. A request refused before its
body is read (over the size limit, chunked, a length that is no number, a foreign Host, a body on a GET) must still get
its answer, and the connection must end without a reset; `Handler.finish` does it for every such path, so the cases
are listed in the test, not in the handler. The wait for the next piece of what the client is still sending is
`mara.web.server.LINGER_SECONDS`, read where it is used: the test patches it as an attribute of that module, and a
copy of it kept as a default argument or on the class would leave the patch unreached.

## The output of a child process (`scripts/`, `src/mara`)

`test_subprocess_encoding.py` walks the source files and lists every call that reads a child's output or input as
text without `encoding="utf-8", errors="replace"`: nothing is patched, so a new call that forgets them fails there
without a test of its own. What it does not see is a call that builds its keywords with `**`, or one that takes `run`
from subprocess by name; none exists. The one behaviour test runs the gh wrapper of `scripts/human_queue_issues.py` in a child whose locale
is ASCII (`not_utf8_env`) against a stand-in for gh that is an executable script on PATH, so it is skipped on Windows;
the other calls are held by the walk alone. `scripts/pilot_poller.py` imports three names of
`scripts/human_queue_issues.py` and runs it as a child: "The Pilot poller" below says which, and what its tests stand
in for.

## What a test must not read from the semgrep scan

The number of accepted findings `scripts/semgrep_ci.py` reports is not a stable value: ten scans of the same tree gave
117 to 122, with the same pinned semgrep and rules. Only
`python.lang.security.audit.dangerous-subprocess-use-tainted-env-args` moves (a taint rule, found or not found from one
scan to the next, at `scripts/calibration_run.py`, `scripts/osv_ci.py`, `scripts/semgrep_ci.py` and
`scripts/trivy_ci.py`);
`dangerous-subprocess-use-audit` is the same every time. The triage entries match by rule, path and, where they list hashes, the snippet's hash,
and the tainted-env-args entries pin each snippet that rule has reported in those files and that is still in them, so every position that moves is
covered and the check's result does not change; one a scan does not find is printed as a STALE hash, which does not fail
it. A test or a script compares the untriaged count (0), not the accepted count.

One cause, seen on each run of #345 and #346, is a timeout: semgrep gives up on that rule for
`tests/test_model_eval.py`, so its finding there is not counted. `scripts/semgrep_ci.py`'s clean line now says so
(`semgrep_rules.timeouts`), and a test reads that line from a SARIF it writes, not from a scan of the repository.

## A stand-in semgrep

A test of what `scripts/semgrep_ci.py` prints of a scan, or of how it judges semgrep's exit code, runs it through the
command line with a tool directory of its own (`_tool_dir_with_a_fake_semgrep` in `test_semgrep_ci.py`). `check_pins`
passes it because its semgrep is an executable file, its manifest copies the installed entries (the version it checks is
read from there, not asked of the binary) and its rules are the locked checkout linked (whose HEAD it checks). The fake
semgrep finds where to write its SARIF after `--output` in the argv `scan_args` builds, and answers `--version`, which
only the printed version line reads, with the locked version. For a scan it writes the arguments it was given to
argv.json in the tool directory, which the test of `--timeout` reads
(`test_semgrep_ci.py::test_a_timeout_given_is_passed_to_semgrep_and_none_otherwise`). It needs the locked tools
installed, as every scan test does (`needs_tools`).

## What a CI script prints of its tool's output

A test of what a CI script prints of its tool's output, when the tool fails and when it does not, runs the script
through the command line with a stand-in tool in a tool directory of the test's own, each written by a helper of the
script's tests that takes `said`, the lines the stand-in writes to stderr: `_fake_zizmor` (`test_zizmor_ci.py`),
`_tools` (`test_osv_ci.py`), `_fake_trivy` (`test_trivy_db.py`, which `test_trivy_ci.py` imports; `_setup` passes `said`
and `exit_code` on) and `_fake_scorecard` (`test_scorecard_ci.py`). Each records in its manifest the version its test
gives, or a default written out that equals the lock today (osv-scanner 2.5.1, trivy 0.74.0), so the pin check passes; a
relock of either tool changes that default too. The tests of gitleaks itself run the locked binary and are skipped
without it, so `test_gitleaks_ci_output.py` has a stand-in of its own, `_fake_gitleaks`, a Python script behind an sh
(or .cmd) wrapper that answers `version` with the locked version. Its `stdin` scans append what they read to the tool
directory's stdin.txt, so the tests of `gitleaks_ci.py --worktree` read which lines the script sent; the test of what
that mode finds and names runs the locked gitleaks in `test_gitleaks_ci.py`. Each line a stand-in says begins in a way
no line of the script's own begins (`zizmor said`, `osv-scanner said`), so a test picks out the lines the script printed
of it by that beginning, and compares them, in order, with what the stand-in said; beside them, it reads the script's
own lines it is about (the `ERROR:` line, a SARIF's error notifications).

The Bedrock expiry test in `test_calibration_run.py` replaces boto3.Session at the AWS boundary. The first
sample can resolve the deferred credentials. For the second, `get_frozen_credentials()` raises before a review starts.

`test_calibration_run.py` loads `scripts/calibration_run.py` as a module and drives its `main`. The children it starts
run this checkout's mara on the same config `main` has already loaded with every policy checked, so a real
`check-config` cannot fail on a config that got that far, and no sample makes a mock review fail with enough output. The
tests replace the module's `process_group` name (`_children`) with a namespace whose `run_child` answers by the
command in the argv, `check-config` or `review`: the module calls `mara.process_group.run_child` through that name, so
the patch reaches it and leaves the `process_group` of every other module alone. A rename of the import (`from
mara.process_group import run_child`) leaves the real one in place.

The tests of `--mode live` replace the module's `live_smoke` name the same way (`_endpoint_check`), with a namespace
whose `smoke(spec, seconds=None)` records `check <model>` beside the children and answers `(ok, outcome)`: `main` makes
the Endpoint check through the `smoke` of that name, so no test of the runner builds a provider. An import of `smoke`
itself (`from live_smoke import smoke`) would leave the real one in place, and the live tests would reach the real
providers of the models of `config/mara.yaml`. `_live` runs `main` in `--mode live` on that config, with boto3.Session
replaced so that the AWS credential chain resolves, and `_models` reads the names of its models, in order, from the
config itself. A live run checks the workspace's gitleaks before the first sample through
`mara.tools.runner.install_check`, called by that module's name, unpatched: `_live` and the Bedrock expiry test set
MARA_TOOLS_DIR to a tool directory below `tmp_path` (`_tools_dir`) holding a gitleaks script and a manifest
`tests/tool_installs.py`'s `manifest` writes at the version the repository's lock pins, with its SHA-256, so the check
runs as in a review against the lock below the workspace, this checkout's root (`_tools_dir` sets MARA_HOME there when a
test has not, so the check does not depend on where pytest runs). The test of a gitleaks that would not run gives the
manifest another version, or sets MARA_HOME to a directory below `tmp_path` with no `tools/versions.lock`, and reads the
reason `install_check` gives in the `ERROR:` line. `calibration_run.sample_line` is called directly with a `bias_audit`
of its own; the line `main` prints is compared with it, its duration replaced. The test of a pipe starts the signal
test's driver (RUNNER_DRIVER there) with `tests/child_signals.py`'s `start_driver`, its review replaced by a child that
writes its pid and sleeps, and reads the driver's stdout: the `9/9 policies pass` its check-config stand-in returns,
then `main`'s `+ …` line before the review.

A child stopped with its process group is tested on real processes, since pytest's own process takes no signal a test
sends: `tests/child_signals.py`'s `start_driver` starts a driver program with this checkout's `src/` first on
PYTHONPATH, and its CHILD starts a grandchild, writes both pids to the file the driver is given last, then runs until
stopped; `wait_gone` waits for both to be gone (a zombie counts), reading /proc, so these tests carry `needs_proc` and
are skipped where there is none; `ended` waits for the driver and returns whether it exited, without failing, so a test
can look at its children before it asserts that; `left_nothing_running` kills what a failing test left.
`tests/test_process_group.py`'s drivers call `mara.process_group.run_child` directly. The drivers of
`test_a_signal_to_the_runner_stops_the_review_it_runs_and_its_group` and
`test_model_eval.py::test_a_signal_to_model_eval_run_stops_the_garak_it_runs_and_its_group` load the script, replace its
`process_group` with a namespace whose `run_child` runs CHILD through the real `run_child` in place of the review or of
garak, then call `main` or `cmd_run`. Both drivers also replace the global subprocess.run so that a review or garak run
without run_child runs CHILD, in no group of its own; the model evaluation's also answers its garak `--version` check.
The tests of `scripts/model_eval.py run` that read the commands it runs replace its `process_group` with one whose
`run_child` answers without starting anything, beside subprocess.run for that check.

Its tests of a sample's report.json (`_reviews_write`) have a `run` of their own that records each command it is given,
telling calibrate.py by the name of its second argument, and, for `review`, writes a report.json with a `bias_audit`, a
`provider_manifest` and the `incomplete_reasons` it is given into the directory after `--out`, naming the sample by the
target after `review`: it relies on that argv. It also patches `mara.tools.runner.run_all`, which `calibration_run.main`
calls after the reviews through the module's name `runner`, so a patch made before `main` runs reaches it; an import of
`run_all` itself (`from mara.tools.runner import run_all`) at the top of the script would leave the real one in place,
and the test would start the locked tools. The stand-in binds each call to the real `run_all`'s signature
(inspect.signature) before it records it, so a call that does not fit it (a required argument left out, an unknown
keyword, a positional too many) fails the test there: a change of `run_all`'s signature reaches these tests without a
change of theirs. The runner's steps after the reviews also run for real, in mock mode, in
`test_calibration_run_in_mock_mode_reaches_calibrate_and_writes_its_report` (`tests/test_calibration.py`), whose tool
directory is the empty one `tests/conftest.py`'s isolate_mara_tools_dir names in MARA_TOOLS_DIR, which the subprocess
inherits, so each tool is reported and skipped.

## The fixtures held to what the pinned tools write (`scripts/fixture_shapes.py`)

`test_fixture_shapes.py` runs `scripts/fixture_shapes.py take` through its command line on a CyberSecEval run directory
it writes below `tmp_path` (`_write_cse_run`, with a model's name, category values and the values a run writes) and
reads the recorded shape it writes, and on a garak run directory and on one with a file it refuses. It imports the
script as `fixture_shapes` and calls `problems(fixtures, shapes, pins)` on fixture files and recorded shapes of its own
(`_fixtures`, `_recorded`), reading the lines it returns, and once on the repository's `fixtures/model-eval` and
`fixture_shapes.SHAPES` with the pins of `config/mara.yaml` (`_pins`), which must give none.

## A file not shaped as SARIF

`test_sarif_shape.py` reads each of `mara.tools.sarif`'s readers, `mara.tools.semgrep_rules.normalize_sarif` and
`mara.tools.semgrep_rules.timeouts`, on documents that are JSON but not shaped as SARIF, one part at a time, and
compares the start of `NotShapedAsSarif`'s text, the path then "not shaped as SARIF", which `load_prerecorded` and
`run_all` copy into a tool's note. Its review test runs a mock `Pipeline` on a copy of `fixtures/vuln-sample-sarif` with
one file replaced, and compares the report's `tool_health` with that of the session's `mock_report` (`conftest.py`), the
review of the recorded files; a change to those files or to the mock config moves both. Its `run_all` tests borrow two
stand-ins: `_tools`, the osv-scanner of `test_osv_ci.py`, which copies what it is given as its SARIF, a string as it is;
and `_tool_dir_with_a_fake_semgrep` of `test_semgrep_ci.py` ("A stand-in semgrep", above), so that test needs the locked
tools as that file's do (`needs_tools`). Every SARIF file under `fixtures/` is read too, as what the tools write: a
check of a new part that a tool writes in another type fails there first.

## A stand-in gh

`test_pr_checks.py` drives `scripts/pr_checks.py` through `main` with the hidden `--gh` pointing at a stand-in gh, a
Python script the test writes into `tmp_path` (`_gh`), `--interval 0`, and `--workflows` at a directory of workflow
files the test writes (none unless given, so the repository's own are never read). The stand-in answers by the shape of
each call and fails loudly on any other: gh pr view with the next head, gh pr checks with the next poll (or "no checks
reported" for a poll given as "none"), gh run view --job with that job's log (an expired log for a job given none), gh
api with `main`'s branch protection required checks (`repos/{owner}/{repo}/branches/main/protection/required_status_checks`,
or HTTP 404 `Branch not protected` when unprotected) and the rulesets (each active unless the test names it disabled),
and, for the Reference run, gh run list with
main's runs only when given the arguments `reference_run` passes (`--workflow mara-review --branch main --event push
--status completed --limit 10 --json databaseId,headSha`), gh run view <run> --json jobs with two jobs, a mock review
job first (the run's times 100 plus 2, a job with no log) and the L0 job (the run's times 100 plus 1), so a reader of
the first job meets an expired log, gh run download <run> -n l0-sarif -D <dir> copying that run's artifact (failing
for a run given none), and gh api's compare of main with a head gh pr view gives
(`repos/{owner}/{repo}/compare/main...<head> --jq .merge_base_commit.sha`, as `merge_base` asks) with the merge base
the test gives (failing for "error"), by default the head of every run of main, so no line says the Reference run is
of another commit. Unless a test gives its own, main has one run, 21, whose semgrep line is the clean line CLEAN
holds, so a test whose pull request's semgrep line is that one prints CHANGE (the Change run, 1, read from
the L0 check's link) and REFERENCE under it and downloads nothing, and the tests of the Reference run read the lines
under the semgrep line (`_under_semgrep`). Successive calls of a kind take the next answer, the last one ever after; it
counts them in a file beside it, so one `_gh` serves one run.

It does not read the `--json` fields a call asks for: every check it answers holds all of them. A field `main` stops
asking for still reaches it here, and only a run against the real gh shows the difference; `main` asks for
name, bucket, state, link, workflow, startedAt and completedAt. A check is a job only when its link ends
`/job/<id>`, as the real ones do. The one test of an interrupted wait replaces the module's time.sleep with one that
raises KeyboardInterrupt (`test_an_interrupted_wait_exits_130_as_gh_pr_checks_does_and_prints_no_traceback`), so
`main` must keep sleeping through that name between two polls.

## The Pilot poller (`scripts/pilot_poller.py`)

`test_pilot_poller.py` drives `main` with four things in place of the host's:

- GitHub: the hidden `--gh` names a stand-in gh, a Python script the test writes into `tmp_path`, which answers by the
  shape of each call and fails loudly on any other: `gh api repos/<pilot>` with the repository given (default branch
  `main` unless the test gives another answer), `gh api --method GET repos/<pilot>/pulls ...` with one page of the pull
  requests given, `gh api repos/<pilot>/pulls/<n>` with the pull request read alone the test gives for that number
  (closed, merged or not), `gh api --method GET repos/<tickets>/issues ... state=open ...` with one page of the
  tickets given, and `gh issue close`. It appends each
  call's arguments to calls.jsonl beside it, which the tests read for the withdrawals. The poller's own GitHub calls
  all take that executable (`gh_text`, `gh_json`); the ticket script it runs finds gh on PATH, and is not run here.
- The children: the poller's `run(argv, env)` is replaced by a fake that records each argv. It takes a call as a review
  when `argv[1:4]` is `-m mara.cli review`, its target at `argv[4]` and its output after `--out`, and writes there a
  report publication with the human queue the test gives that head (the head read with `git rev-parse HEAD` in
  the target). Tests can turn off the queue, leave a partial report or publish a malformed queue. The fake exits
  with the code the test gives. A call whose `argv[1]` is named
  human_queue_issues.py is the ticket script, a sync when `--sync-decisions` is among its arguments and a filing
  otherwise. For a filing the fake reads the private copy of the verified queue while the child runs.
  A change to those argv shapes is a change to the fake.
- The Pilot repository: a bare repository below `tmp_path`, its pull requests' heads pushed to `refs/pull/<n>/head`
  as GitHub keeps them, and a head merged into main with a merge commit when a test needs one; the hidden
  `--pilot-url` points the clones at it.
- The MARA workspace: MARA_HOME, a clone of another bare repository below `tmp_path`, so the commit and the push are
  real and the tests read what was pushed with `git ls-tree` and `git show` on that bare repository.

The test of a queue republished between its verification and its filing replaces `pilot_poller.read_publication`, which
the poller imports by name from `mara.report.publication`, with one that republishes the report after reading it: an
import of the module in its place would leave the patch unreached, and the test would pass with nothing republished.

The host's git config: the test of a head's checkout points GIT_CONFIG_GLOBAL and GIT_CONFIG_SYSTEM at files below
`tmp_path` after its own git calls, so that only the poller's calls read them; it reads the filters and hooks that ran
from the log those files' scripts append to, and the checked-out file below `clones/<n>`. It relies on
`untrusted_git_env()` reading the process's environment when the review of a head calls it, not when the module is
imported, and on the clone running in the host's environment with `--template=`; the test of a head's `.gitmodules`
relies on the fetch running with `--no-recurse-submodules`. The poller imports `git_safe_env` from
`mara.context.repo_map` by name, so a rename there breaks the poller's import.

The lock is the file `.pilot-poller.lock` in the clones directory, taken with fcntl.flock; the test of an overlapping
run holds it itself. The poller imports DECISION_LABELS, MARKER_RE and `queue_settings` from
`scripts/human_queue_issues.py` by name, so a ticket's marker and decision labels have one definition, and a rename
there breaks the poller's import.

## The credential guard (`tests/conftest.py`)

The credential guard (GLOSSARY.md) is `pytest_configure`, which runs before any test module is imported, in every pytest
process, whoever starts it (a developer, `scripts/check_local.py`, `scripts/mutate.py`, CI). It removes
CREDENTIAL_VARIABLES from the environment and the key variables of the local configs (below), points GH_CONFIG_DIR at an
empty directory (no gh login), points the AWS chain's config, credentials and boto config files (AWS_CONFIG_FILE,
AWS_SHARED_CREDENTIALS_FILE, BOTO_CONFIG) at files that do not exist and sets `AWS_EC2_METADATA_DISABLED=true`, points
ANTHROPIC_CONFIG_DIR at a directory that does not exist (no `ant auth login` profile: an Anthropic SDK client built with
no key raises the SDK's CredentialsError), and, on POSIX, puts first on PATH the guard's gh, which exits 97 with `a test
reached the real gh: gh <args>`; `pytest_unconfigure` removes the guard's directory. The local configs are the `*.yaml`
and `*.yml` of the pytest root's `config/local/` (`local_key_variables`, given pytest's rootpath: the owner's configs,
ignored by git) and, when that root is a git worktree, of the main checkout's, found from the worktree's `.git` file,
its `gitdir:` absolute or relative (a worktree, where `scripts/mutate.py` and `scripts/red_on_base.py` run, has no
`config/local/` of its own; a `.git` file with no commondir, a submodule's, adds nothing). A local config that cannot be
read or parsed, whose top level is not a mapping, or whose `models` is not a list stops pytest with pytest's UsageError
naming it. Every test can rely on that environment. A test that sets a variable with `monkeypatch`, puts a stand-in gh
first on PATH or names one with `--gh` still gets its own. The SDK reads an ANTHROPIC_CONFIG_DIR before workload
identity federation and before finding no credential at all, so a test of either with the real SDK client also removes
ANTHROPIC_CONFIG_DIR with monkeypatch (`tests/test_credentials.py` does). On Windows there is no guard's gh: a gh
reached there finds no login and no token, but does not say a test reached it.

`test_credential_guard.py` checks it with seven tests. The first runs a child pytest that loads the conftest as a plugin
(`-p tests.conftest`) over a test of its own in `tmp_path`, in an environment built as a caller holding every credential
would: each of CREDENTIAL_VARIABLES and of the test's own lists of gh's, the AWS chain's and the Anthropic SDK's
credential variables set, GH_CONFIG_DIR, the three AWS files, AWS_CREDENTIAL_FILE and ANTHROPIC_CONFIG_DIR pointing at a
home holding a login, keys and an Anthropic profile (one a run of the SDK with no guard is checked to take), the
metadata lookup on, and a gh of the caller's own first on PATH that succeeds; the inner test writes what it saw to a
JSON file the outer test reads item by item. The inner test runs `gh --version`: with the guard broken it meets the
caller's gh, never the real one. The second runs `scripts/governance_weekly.py`'s `main` with no `--gh`. The third holds
CREDENTIAL_VARIABLES to the key variables the configs below `config/` name, its scan leaving `config/local/` out,
`mara.credentials.VENDOR_KEY_ENV` and `mara.model_eval` name, and to the test's lists of gh's, the AWS chain's and the
Anthropic SDK's credential variables, written from gh's, botocore's and the Anthropic SDK's own: a variable MARA starts
to read for a model's key, or a source of credentials a chain gains, goes in both. The fourth runs the first's child
pytest with a config of its own in `tmp_path/config/local/` (the child's `--rootdir` is `tmp_path`, so pytest's rootpath
points there) naming a key variable no list holds, and asserts the inner test does not see it. The fifth does the same
with `tmp_path` made a worktree: its `.git` file names, absolute and then relative, a gitdir whose `commondir` leads to
a main checkout below `tmp_path`, which holds the config, the child started in another directory. The sixth calls
`local_key_variables` on a `config/local/` holding a file that does not parse, one whose top level is a list, one whose
`models` is a number and one that is not UTF-8, and asserts pytest's UsageError names the file each time. The seventh
gives the third's scan a directory with a config and a `local/` one and asserts only the first one's variable is
counted.

No mutation of the guard both puts the guard's gh off PATH and gives gh a login, so no mutant runs a real gh logged in.
The second test is never run where `tests/conftest.py` has no guard, such as a worktree of `origin/main` before the
guard, the test file copied there alone (`docs/agents/self-review.md`): there the real gh runs as the developer.
`scripts/red_on_base.py` brings the working tree's whole `tests/`, the guard with it.

## The network guard (`tests/conftest.py`, `tests/network_guard.py`)

The network guard (GLOSSARY.md) is installed by the same `pytest_configure` as the credential guard, after it, in every
pytest process, whoever starts it. `tests/network_guard.py` replaces socket.socket.connect and connect_ex and
socket.getaddrinfo: a connection of an AF_INET or AF_INET6 socket to a host other than the loopback (IPv4 127.0.0.0/8,
IPv6 ::1 and an IPv4-mapped address of the first, the name localhost), and a lookup by socket.getaddrinfo (as
create_connection and urllib make it) of a name other than localhost, raise NetworkGuardError,
`a test reached the network: <host>`, before anything is sent. Unix-domain sockets pass. It is an OSError, as a failed
connection or lookup is, so code that handles a host it cannot reach goes on as it would offline:
`scripts/trivy_db.py`'s registry query, which the trivy tests' children point at example.invalid so that it fails, takes
the refusal for that failure (urllib's URLError wraps it). The guard is written once: `pytest_configure` installs it,
and puts first on PYTHONPATH a directory of the credential guard's directory, which `pytest_unconfigure` removes,
holding a sitecustomize that imports `tests/network_guard.py` by its path and installs it. So a Python child that
inherits PYTHONPATH has it before its own code runs; a pytest child then finds it installed, and its conftest's install
changes nothing. The guard's sitecustomize comes first, so it would hide one of the interpreter's own: the dev
interpreters (`.venv`, `scratch/venv313`) have none.

Not covered: a Python child given a PYTHONPATH of its own that leaves the sitecustomize's directory out (several tests
do, to choose the `mara` a child imports: `tests/test_model_eval.py`, `tests/test_workbench_demo.py`,
`tests/test_cli_default.py` among them), or an environment without PYTHONPATH, or run with `-I`, `-E` or `-S`; a lookup
by another function than socket.getaddrinfo (gethostbyname, which no code here calls); a child that is not Python (gh,
git, the locked tools: the credential guard's gh stands in for gh); and what a library looked up or opened before
`pytest_configure` ran. No test needs the network: under a plugin that refused and recorded every such connection in the
pytest process, the whole suite recorded none (#844's triage), and under the guard the suite passes, the trivy tests'
lookups of example.invalid refused in their children. A test that needs it would need a way round the guard, which does
not exist: add it with that test, and name it here.

`test_network_guard.py` checks it as `test_credential_guard.py` checks its guard: a child pytest that loads the conftest
as a plugin (`-p tests.conftest`) over a test of its own in `tmp_path`, its PYTHONPATH this checkout's `src/` and root
alone, so that its guard is its conftest's and not one inherited from the outer pytest. The inner test writes what each
attempt ended in to a JSON file the outer tests read: a connection to 192.0.2.1 and, by connect_ex, to 2001:db8::1
(addresses reserved for documentation), a lookup of and a connection to `mara-test.invalid`, each refused and named; a
connection to a listening socket of its own on 127.0.0.1, by address and by localhost, and on POSIX to a Unix-domain
socket, each made; and a Python child it starts, which inherits its environment and exits 1 on the guard's refusal, the
last line of its stderr read. A mutant that lets an attempt through sends it where nothing answers: the inner test's
sockets give up after two seconds.

## The weekly governance check (`scripts/governance_weekly.py`)

`test_governance_weekly.py` drives `main(argv)` with MARA_HOME a directory below `tmp_path` (`_weekly` makes it: `main`
refuses one that names no directory), the root this checkout and `config/mara.mock.yaml` as the config, so `run_all`
runs as it does on the host, and reads what `main` prints. Its test of the refusal gives MARA_HOME a path that names
nothing and reads the stderr line word for word, as `workspace_error` of `scripts/governance_check.py` writes it, and
the exit status 2. The
week's reports are report.json files it writes below `pilot/reviews/<pull request>/<head>/` with `generated_at` and
the `input_tokens` and `output_tokens` counts of `bias_audit`, which `mara.govdocs.report_tokens` reads. GitHub is the
hidden `--gh`: a shell script in `tmp_path` that runs a stand-in gh, a Python script the test writes, which appends each
call's arguments and, for a `--body-file -`, its stdin to calls.jsonl beside it, answers `issue list` from open.json,
`issue create` with an issue URL, `label create` and `issue comment` with nothing, refuses a comment when a file
`fail-comment` is beside it, and fails loudly on any other call. A test that gives no `--gh` meets the credential guard's
gh (above), which refuses every call. The tests read the calls by their first two arguments
and each option's value; a change to those argument shapes is a change to the stand-in. The shell script makes these
tests POSIX only.

## The semgrep comparison (`scripts/semgrep_diff.py`)

`test_semgrep_diff.py` writes SARIF files of its own into `tmp_path`, each holding its results, two of them a timeout
as semgrep records one (the rule, with the prefix of where the rules are installed, and the file in the text alone), and
drives `main` with their paths, reading what it prints line by line; one test calls `compare(a, b)` and compares the
Comparison it returns, field by field. They rely on `mara.tools.semgrep_rules.result_keys`, `timeouts` and
`canonical_rule_id`, and on `mara.tools.sarif.shape_problem` refusing a result whose locations are a string.

## The rollout phase's baseline report (`scripts/rollout_phase.py`)

`test_rollout_phase_workspace.py` runs the script as a child process with this interpreter, MARA_HOME a workspace below
`tmp_path` holding `pilot/baseline.md`, the working directory another directory below `tmp_path`, and `--config` a copy
of `config/mara.mock.yaml` with its rollout block replaced. Its report only in this checkout is LICENSE, named
relatively, so it relies on that file being in the checkout; its mock-mode report writes a LICENSE in the workspace,
and checks first that the checkout's does not say "Mock mode reports are included". It reads what the script prints:
the last line of `status` (G-10: PASS or G-10: FAIL) and its `problem:` line, and each `blocked:` line of `advance`,
word for word. It compares the last line of `status` with the status `check_g10` of `scripts/governance_check.py`
gives for the same config and `workspace=Workspace(<that workspace>)`.
The older tests of the script in `test_governance_templates.py` give no MARA_HOME and no working directory, so they
run in pytest's: from this checkout with MARA_HOME unset, as in CI, the workspace is the checkout, and
`test_governance_templates.py::test_advance_to_blocking_needs_the_live_calibration_g9_accepts` finds its baseline
report, `docs/CHANGELOG.md`, there, so the calibration is the one precondition that blocks; with MARA_HOME set to
another directory the report is missing too.

## The result lines `scripts/pr_checks.py` copies

Two tests read the RESULTS table of `scripts/pr_checks.py` itself, not through `main`:
`test_pr_checks.py::test_a_clean_result_line_is_what_its_script_prints` (each entry's printed text is still in its
script and matches what CI printed), and
`test_pr_checks.py::test_semgrep_s_clean_line_is_clean_with_or_without_the_rules_that_timed_out` (which lines the
semgrep entry's clean pattern takes, with and without the rules that timed out). They rely on each entry's tool, clean
pattern, script and printed text, by those names.

## The version commit (`scripts/version_commit.py`, `scripts/renumber.py`)

- `test_renumber.py` and `test_version_commit.py` run `scripts/renumber.py` and `scripts/version_commit.py` as child
  processes in a repository of their own (`_repo`), but for the test of `_subject` below, so nothing is patched: what
  they read is the repository after the run (its files, `git log`, `git status`) and what the script prints on stderr
  for a refusal or a failed step.
- Each `_repo` of `test_renumber.py` and `test_version_commit.py` holds stand-ins the scripts run from its own
  `scripts/` and `tests/`: a demo builder that writes the version into the page's version chip (DEMO_BUILDER, the same
  in both), and, for `test_version_commit.py`, a `scripts/check_citations.py` and a `scripts/count_words.py` that print
  lines shaped as the real ones print them (CITATIONS and WORDS there), whose shape the regular expressions of
  `scripts/version_commit.py` read, and two test files for the version and the demo. A change of what the real counting
  scripts print reaches these tests only when it is copied into the stand-ins.
- `test_version_commit.py` makes `origin/main` with `git update-ref`, and the date of the row is today's, as the script
  takes it. Its test of a git with no committer identity runs the script in an environment of its own (`_no_identity`:
  no `GIT_*`, `EMAIL*` or XDG_CONFIG_HOME of the test's process, a HOME with no git config, no system config,
  user.useConfigOnly, `LC_ALL=C`, and the user unset in the repository), so git finds no identity and makes no address
  up from the host's name; it compares the last line git says, in English. Its test of a commit step that fails installs
  a `pre-commit` hook in the repository that exits 1.
- `test_renumber.py` also imports `_subject` from `scripts/renumber.py` and calls it with a message, the old version and
  the new one, comparing the message it returns word for word; a rename or a change of its arguments reaches that test.
- For a minor, `test_renumber.py` and `test_version_commit.py` build the repository with the report's parts, a cover
  whose revision line is shaped as `version_files.COVER_RE` reads it, and stand-ins for `scripts/build_report.py` and
  `scripts/build_html.py` that write the single-file report and the HTML edition under the real names (REPORT and
  REPORT_HTML there, the names `version_files.REPORT_FILES` takes from the real scripts); they read the cover, the
  report and the HTML edition after the run, and `test_version_commit.py` the files the commit holds, with
  `core.quotepath=false`.
- `test_version_files.py` imports `scripts/version_files.py` and calls `next_version`, `with_row_version`, `version_of`,
  `with_version`, `rebuild_demo`, `is_minor`, `cover_date` and `with_cover` directly, and reads
  `version_files.REPORT_FILES` (the cover, then the report and the HTML edition, compared with `build_report.OUT` and
  `build_html.OUT`); it relies on `version_of`, `cover_date` and `with_cover` returning None for a text with no version
  or revision line, and on `rebuild_demo` running the builder of the root it is given, in that root, and raising
  CalledProcessError when the builder fails. `scripts/renumber.py` imports those names by name, so a test that patched
  one would patch it in `renumber`, where it is looked up; none does.

## The pre-commit hook (`scripts/hooks/pre-commit`)

`test_pre_commit_hook.py` commits in a repository below `tmp_path`, under an empty git config (GIT_CONFIG_GLOBAL at the
null device, GIT_CONFIG_NOSYSTEM), its core.hooksPath this checkout's `scripts/hooks`, so the hook under test is the
checkout's. The hook runs `<checkout>/.venv/bin/python scripts/check_local.py --only worktree`, the main checkout's
interpreter in a linked worktree, so the repository's `.venv/bin/python` is a shell stand-in: it writes the HOME, the
working directory, MARA_TOOLS_DIR, GIT_DIR and the arguments it is given to said.txt, and exits with the number exit.txt
holds, both at the repository's root, beside `.venv/`. The tests run git with no MARA_TOOLS_DIR, which they inherit when
a linked worktree's commit runs them under the hook, so the one the hook hands a linked worktree's checks is read alone.
A hook that ran another interpreter would not reach the stand-in: the throwaway repository has no
`scripts/check_local.py`, so its commits fail, and the tests with them. The worktree test adds a linked worktree with
`git worktree add --detach`, which has no `.venv`.

## The commit-msg hook (`scripts/hooks/commit-msg`)

`test_commit_msg_hook.py` commits in a repository below `tmp_path`, under an empty git config, its core.hooksPath a
directory holding a copy of this checkout's `commit-msg` alone (the checkout's `pre-commit` would run checks the
repository does not have), and the repository holds copies of `scripts/commit_counts.py`, `scripts/change_counts.py`
and `scripts/change_lines.py`, which the hook runs with the repository's `.venv/bin/python`, a shell script that execs
the interpreter running the tests (a link to it would leave its venv). It reads whether git made each commit, and
what the hook said on a refusal. The hook hands `scripts/commit_counts.py` the pid of the git that runs it, and
`commit_counts.amending` tells an amend from that git's arguments (/proc/<pid>/cmdline, else `ps`), so the tests run
`git commit --amend` themselves; `test_commit_counts.py` calls `amending` on the pid of a child `sh` whose arguments it
gives, waiting for the child's exec to show them, and on the pid of one that has exited. A repository with no
`scripts/commit_counts.py` is not checked, which is why `test_pre_commit_hook.py`'s repositories commit as before.

## The counts of a change (`scripts/change_counts.py`)

`test_change_counts.py` imports `scripts/change_counts.py` as a module (`import change_counts`, never
`from change_counts import test_functions`, which pytest would collect as a test) and calls `test_functions`,
`mutation_list` and `compare` on texts it writes, comparing what they return word for word; it relies on
`test_functions` returning a dict of name to source, `mutation_list` a pair (mutations by name, the other keys),
`compare` a triple (added, changed, removed), and both readers returning empty for None.
Its tests of `main` run it in the test's process with the hidden `--repo` of `scripts/change_lines.py` pointing at a git
repository of its own (`_repo`: a main with two lists, a test file and the code they name, and a branch `change`), run
real git, and read the lines it prints, by position; `_counts` also checks that `git status` is the same after the run.
One test runs it on this checkout's history, the merge of #335 (`c8ff6ab`), and skips where the checkout lacks that
commit (a shallow clone): a change of how the script counts that leaves 21 and 11 there reaches it. In CI it runs in
the three pytest jobs of `.github/workflows/mara-review.yml` (`tests + mock review`, `tests (CPython 3.12)`,
`tests (CPython 3.13)`), each checking out with `fetch-depth: 0`; it skips on a shallow clone elsewhere.

`test_commit_counts.py` imports `scripts/commit_counts.py` as a module (`import commit_counts`) and runs its `main` in
the test's process with the hidden `--repo`, on a git repository of its own (`_repo`: a main with a test file and a
mutation list, and a branch `change`), reading the lines it prints. `commit_counts.read_commits` calls
`change_counts.count` once for each commit, with a namespace whose `base` is the commit's first parent, `head` the
commit and `worktree` False, and relies on it returning (the lines of the files it counts, the totals by `mutations` and
`tests`, each a string `<n> added, <n> changed, <n> removed`), and on a commit touching a file when the first is not
empty, and on it raising ValueError, the path first, when a file is not YAML or not Python, which `read_commits` reports
as one line for the commit; it runs git through `change_counts._git`. `commit_counts.check_message` calls it with a
namespace whose `index` is true (no option sets it; `count` reads it with `getattr`, so a namespace without it counts as
before), over HEAD, or HEAD^1 for an amend, through `test_commit_msg_hook.py`. A change of `count`'s return reaches
those tests, and `change_counts.main`'s, which prints both.

## The mutation runner (`scripts/mutate.py`)

- `test_mutate.py` drives `scripts/mutate.py` through `main`, with the hidden `--root` pointing at a throwaway
  repository of one module and its test (`_repo`) and `--runs` at a directory of `tmp_path`, and the list written as
  JSON (`_list`). Each mutation runs real pytest, as a child process, in the throwaway repository, so what the tests of
  where a catch failed read is pytest's own output, its failure section (the banner, the head of the failure, the `>`
  line, each frame's `path:line: ` line, the traceback's last line path:line: ExceptionName, and the Captured lines
  after it), and the regular expressions of `_failure` follow that shape. They rely too on how pytest prints a frame's
  path: relative to the directory it ran in, from `..` beside it, absolute outside it or once a test changed directory.
  A pytest that prints them otherwise reaches these tests first.
- The one patch of `test_mutate.py` is `mutate.run_mutation_list`, which the test of a `--base` run that raises or is
  interrupted (`test_base_removes_worktree_on_baseline_failure_exception_and_keyboard_interrupt`) replaces with one that
  raises, so `run_base` keeps calling it through its module.
- The two tests of where a catch was raised, and the test of load's refusals of a raised_in, build on `_sizes_repo`
  (`_repo`'s window asking src/sizes.py, which raises a KeyError for a size it does not hold, so a mutant of the window
  fails in a file it does not change); the two read the CAUGHT line and the exit. The test of a frame that is no file
  builds its own window on `_repo`, one that reads a file that is not UTF-8, and reads the `raised` of results.json:
  it relies on pytest printing the frame of a UTF-8 decode as `<frozen codecs>:<line>`.
- The test of `first_diff` relies on the E line pytest writes, at the `-q` the runs pass, for two sequences that differ
  at an index: `At index <n> diff: <left> != <right>`, indented after the E.
- The tests of left paths build the repository as a git repository with its files committed (`_git_repo`) and run real
  git status in it; those give no `--runs`, so the run's own directory is inside the root, as it is in this checkout.
- The tests of `--lists-for` build on `_git_repo` a repository with a list per way a change touches one, committed and
  tagged `base` (`_touching_repo`), change it the way each list's name says, and run real git (merge-base, diff,
  ls-files) through `main` (`--through-tests` too); they read what it prints, one list per line.
- The tests of `--base` build their own repository whose lists load (`_base_repo`: a catch whose `caught_by` names
  another test, one with no traceback, a miss, a test that leaves a file), commit their changes before running `--base`
  (which refuses uncommitted or untracked non-ignored work and runs in a detached git worktree under `<root>/scratch/`,
  linking `.mara-tools` when present and putting `<worktree>/src` first on PYTHONPATH), run real pytest and git through
  `main`, and read the lines after `summary`, by position, the line of totals last, compared word for word. The tests of
  `--all` run it on `_base_repo` with no change since `base`, so that every list it runs is one `--base` does not.
- The four tests of a run of one list's totals (`test_a_run_of_one_list_` and the rest of their names) read the last
  lines of its stdout, the line of totals last, word for word, and that a run refused before its baseline prints nothing
  there; the other tests of a run of one list read its first lines, or look for a line in it.
- A mutation with a `caught_by` runs it alone first, against the mutant (the alone run). The test of the alone run
  (`test_a_mutation_s_caught_by_runs_first_alone_so_an_earlier_test_of_its_file_does_not_catch_it_first`) gives a file
  whose first test fails on every mutant, so a catch by that test shows the alone run caught nothing and the focused
  tests ran after it; it relies on the alone run being a pytest run of its own whose output is kept in a log listed
  under `logs`, and reads the at: of a failure with no traceback as none, as for any catch.
- The test of what a `caught_by` names reads the end pytest's exit for a parameter that does not exist gives (4), and
  that a catch by its own `caught_by` is the alone run's, `where` `alone`, with no focused log.
- The test of a `caught_by` that fails alone without a mutation gives one that passes only after another test's setup,
  and reads the run's last line on stderr, word for word.
- The `caught_by` of `_base_repo`'s marked catch is a test that writes no file, so its alone run leaves no path and the
  `--base` summary's left path stays the baseline's.
- The tests of `requires-python` run under whatever interpreter runs the suite, so they give the specifiers `<3`, which
  none takes, and `>=3`, which every one does, and read the version the refusal names from the start of sys.version.
- The tests of `--python` that run a list give a stand-in interpreter (`_stand_in_python`, a shell script, so they skip
  on Windows): it says the version it is made with when its arguments hold `python_version`, as `mutate.VERSION_QUERY`
  does, and, made with packages, says those when they hold `distributions`, as `mutate.DISTRIBUTIONS_QUERY` does; it
  hands every other run to the interpreter running the suite, logging its arguments, a line a run. They give `>=99`,
  which only the stand-in's `99.0.0` takes, `>=3`, which the interpreter running the suite takes, and `<3`, which
  neither does, and read the log's `-m pytest` lines, counted: a focused run with a `caught_by` makes three.
- The test of a `--python` interpreter that does not run gives a path that is not there; the one of no version, a
  `_stand_in_python` made with `not-a-version`.
- The test of packages that are not the lock's pins writes, under the repository it builds, the lock `mutate.lock_of`
  names for the `_stand_in_python` 99.0.0.
- The tests of `--realign` build on `_git_repo` a repository with a list under `tests/mutations/` written by hand
  (`_realign_repo`; most give it MOVED_LIST, in single quotes, double quotes and a block, with comments, or a variant of
  it), committed; they move or delete the code with real git or by writing files left untracked, run `main`, and compare
  the list's text, byte for byte, with the list they gave, changed in the `file:` lines they expect moved alone, and
  what it prints, line by line.
- The test of a stale mutation calls `stale(root, m)` with a mapping of `file` and `old` alone, and compares the text it
  returns, the words `load` gives after `<name>: `, word for word; it relies on `stale` returning an empty string for a
  mutation that is not stale.

- `test_mutation_lists.py` calls the `load` of `scripts/mutate.py` on lists it writes into `tmp_path`, and compares the
  problems `list_problems` returns, the text `load` gives included (`` `old` occurs 0 times in <file> ``), word for
  word: a change of that text reaches it.
- `shared_mutants` of `test_mutation_lists.py` compares the mutants of several lists by the `mutant(root, m)` of
  `scripts/mutate.py`, which returns the mutation's file and the file's text with `old` replaced once by `new`, the
  comparison `load` makes within one list; it relies on `load` returning `(focused, mutations, requires_python)` and
  raising ValueError for a list that does not load.
- `self_focused` reads each list as YAML (its `mutations`' `file` and its `focused` entries) and names one that mutates
  `tests/test_mutation_lists.py` and focuses on all of it.
- `uncovered_caught_by` reads each list as YAML too (its `mutations`' `caught_by` and its `focused` entries) and names
  one with a caught_by that no focused entry covers.
- `traceless_caught_by` reads each list as YAML and parses the file of each caught_by, and names one whose caught_by
  test calls pytest.fail with pytrace=False.
- `unparsable_mutants` parses the `mutant(root, m)` of each mutation of a `.py` file, as the oldest Python its list runs
  on (the higher of the `>=` releases of the list's requires-python, as `load` returns it, and of pyproject.toml's); it
  leaves out a list for which the `needs_python` of `scripts/mutate.py` returns a reason, relying on its empty string
  for one this interpreter runs.

## The red on the base (`scripts/red_on_base.py`)

`test_red_on_base.py` runs the script as a child process with this interpreter in a git repository of its own (`_repo`:
a package pkg whose main, also origin/main, has f and whose branch adds g), its working tree given the test files of
each case, and reads the lines it prints, by position. It relies on the script running pytest as its direct child, not
through a shell: the interrupt case is a test of that repository that sends SIGINT to its parent process. It reads
`git worktree list` and the repository's scratch/ after a run, so it relies on the script writing under scratch/ only
the directory it removes; a test of that repository checks that it runs in scratch/red-on-base-<suffix>/tree, the
directory's prefix and depth. Its refusals compare the start of stderr's line word for word (`ERROR: <file>: no such
test file under the working tree's tests/`, `ERROR: git merge-base <base> HEAD: `, `ERROR: pytest exited 4 on the
base:`). It imports `scripts/red_on_base.py` as a module (`import red_on_base`) and calls its outcomes on JUnit XML as
pytest wrote it, relying on outcomes returning, in the order of the XML, triples (status, node id, lines), and on its
UNREACHED_NOTE and KEYWORD_NOTE. The case of a name the base's pkg lacks compares the note it prints word for word,
pkg and g in it. The cases of a keyword the base's f lacks and of that name rely on how the pytest the script runs
writes a failure into the XML with the `--tb=auto` the script passes: the first frame and the last written long, a line
of `_ _ _` after the first and before the last, so a failure of two frames or more holds one, which is how a TypeError
or an AttributeError raised at the test's own call is told from one raised in a helper. The keyword's case runs the
script with PYTEST_ADDOPTS asking for short tracebacks, which write no such line, so that a run that left the traceback
to the environment would show.

## Tool triage (`src/mara/tool_triage.py`)

`test_tool_triage.py` reads `mara.tool_triage` at its interface: `parse(raw)`, which returns an `Entry` or the text of
what is wrong, compared word for word; `load(path)`, a `Loaded` of entries and malformed texts; `usable(entry, today=,
max_days=, training=)`, the reason an entry is not usable or an empty string, always at a fixed `today`; and
`fingerprint(result, content, prefix)` and `stamp(results, content, prefix)`, given a bundle's content as a dict the
test writes; and `apply(results, loaded, target_id=, target_named=, today=, max_days=, training=)`, which records the
ruling on each `ToolResult` it is given (`ToolResult.triage`) and returns an `Applied`. The tests hand `apply` results
that already carry a fingerprint (`_alert`, FP unless given), as a review's do once stamped. The training requirement is a `TrainingRequirement` built by
keyword, with a register read from a file the test writes. The three readers of a ruling are read where they are:
`mara.tools.evidence.blocks` and `corroborates`, and `mara.review_status._incomplete_reasons`, an internal seam, with
`tests/review_facts.py`'s FACTS. The review tests build a `Pipeline` with a workspace of their own (`root=`), a tool
runner that is given, and the mock config with `tool_triage` and `training` replaced by `model_copy`; the pipeline
takes the day from the clock, so they date their entries from today. Their target is a git repository with an origin
(`_review` makes it with real git; `origin=False` leaves the origin out), since only a named target takes a ruling, and
their runner's results carry no fingerprint: the review stamps them.

## The bundle's lockfiles (`src/mara/context/repo_map.py`, `src/mara/context/lockfiles.py`)

The tests write a target in `tmp_path` and call `mara.context.repo_map.build_context` on it. They read where each file
went: `excluded` with `oversize_lockfile_scanned_by_l0`, or `omitted` with `unreadable_unsafe_or_oversize`, and
`complete`. Both test files read `mara.context.repo_map.MAX_FILE_BYTES` to make each sample larger, and
`test_lockfile_content.py` reads `mara.context.repo_map.LOCKFILES` for the names to try. It patches
`mara.context.repo_map.LOCKFILE_MAX_BYTES` with monkeypatch: `_is_whole_lockfile` reads it from the module at each call,
so the patch reaches the next `build_context`. `_read_raw` reads `mara.context.repo_map.MAX_FILE_BYTES` the same way,
when it is given no `limit`. The cases a parser cannot take run `build_context` in a child process, since libyaml can
crash the process. `test_lockfile_content.py`, `test_arch_lockfile_multilang_batching.py`.

`test_context_increment.py` reads `mara.context.repo_map.MANIFESTS` and `mara.context.repo_map.LOCKFILES` as sets of
file names and holds the second within the first, so a rename of either, or a type with no set difference, breaks it.
Its tests of a lockfile and of the build and dependency files in an increment each commit a target in `tmp_path` with
real git, call `mara.context.repo_map.restrict_to_increment` with `"HEAD~1"` on what `build_context` gives, and read the
context's `content` and `excluded` by path: the narrowing is read from the context the function changes in place, not
from what it returns. Its test of the summary reads the text `build_files=[...]` of `RepoContext.summary`, the paths in
the order `build_context` collects them, so a rename of that key or another format of the list breaks it.

## The CSP extraction (`src/mara/tools/csp_eval.py`)

The tests call `mara.tools.csp_eval.extract_policies(root, skipped)` on a directory of their own in `tmp_path`. They
read what it returns: the `mara.tools.csp_eval.CspPolicy` list, in (file, line) order, and `truncated`. They also read
each reason it appends to `skipped`, a string `<relative path>: <why>`, compared whole, or by a word of the reason
(`test_audit_fixes.py`). `test_csp_extraction_bounds.py` runs the call on a FIFO in a thread, and releases it by opening
the FIFO for writing. It runs the timing cases in a child `python -I` given `src` on its path, since a pattern that
backtracks holds the GIL. It checks the patterns on generated pages against copies of the ones they replaced, kept in
the test, so it reads none of the module's own patterns. It does redo, by its own means, what `extract_policies` makes
of a tag's `content`: its runs of whitespace made one space, a duplicate of the same line and policy (letter case aside)
dropped, a policy kept only when it names a directive (the generated pages name `default-src` and `img-src` alone). A
change to any of these changes what that test expects. `test_tools_csp.py`, `test_csp_extraction_bounds.py`,
`test_tool_integrity.py`, `test_audit_fixes.py`.

## The csp triage (`scripts/csp_ci.py`)

`test_csp_ci.py` imports the script and calls `load_triage(path)` on a triage file it writes, reading the refusal's
message by its words (`entry <n>` and what is missing, or that a glob lies outside), and `apply_triage(doc, entries, today)` on a SARIF of its own,
reading the three lists it returns. It runs `main()` with the argument vector patched and two functions replaced:
`check_pins(workspace)`, which returns `(version, node)`, and `run_csp_eval(target, sarif_path, **kwargs)`, whose
stand-in writes a complete SARIF where `sarif_path` says and returns a completed process with code 0. It reads the
`::warning` lines `ignore_expiry.warn` prints and the UNTRIAGED lines, and `main`'s exit code. `test_csp_ci.py`.

## The tool installer (`scripts/install_tools.py`)

`test_install_tools.py` calls `load_lock(path)` on a lock it writes, reading the refusal's message by its words, and
`install(lock, install_dir=..., only=...)` with every URL `file://`. The fake gh is a shell script in
`<install_dir>/bin` (`need_tool` takes that before PATH); a fake cosign is the downloaded artifact, verifying its own
release and then installed. A fake that passes logs its arguments where the test reads them; one that fails exits 1.
The test reads the manifest `install` returns (`signature_verified`, `verified_by`) and the installer's error a failed
check raises. It also calls `python_for_pip`, `git_paths_digest` and `move_into_place`, the last with pathlib's replace
and the module's time.sleep patched. `test_review_leftovers.py` calls `load_lock` on `tools/versions.lock` and
`default_install_dir(lock)`; `test_tool_integrity.py` patches `download` and `run(cmd, env=None)` and calls
`verify_commit_gpg`. `test_install_tools.py`, `test_review_leftovers.py`, `test_tool_integrity.py`.

## The report and HTML scripts (`scripts/build_html.py`, `scripts/count_words.py`)

`test_security_regressions.py` imports `scripts/build_html.py` and calls `safe_body` and `csp_hash`, reading
`build_html.JS`, `build_html.CSS` and `build_html.OUT`. `test_report_scripts.py` imports `scripts/count_words.py` and
calls `count` and `main(parts, threshold)` directly (so CLI argument parsing lives in `_cli`, leaving `main`'s signature
intact), and runs `scripts/build_html.py` and `scripts/count_words.py` as child processes for `--help` and unknown
flags. The report tests also call `build_html.build` with `build_html.OUT` pointing to a temporary file and, for the navigation,
`build_html.SRC` pointing to a sample cover. They read the returned path and compare the rebuilt page with the committed HTML.

## The wording search (`scripts/wording_search.py`)

`test_wording_search.py` imports `scripts/wording_search.py` and calls `find(text, path, wording)`, which returns the
1-based lines matches start on, `apart(text, path, wording)`, which returns the first lines of the joined units the
words are apart in, and `group_of(path, line=None)`, compared with `wording_search.LIVING`, `wording_search.DATED`,
`wording_search.ADR` and `wording_search.BUILT`; each takes a file's path as git lists it from the repository's root,
and `find` and `apart` read a path ending `.py` as Python. It drives `main(argv)` in this checkout, where it reads the
lines a wording prints under by their shapes, `== <wording>`, `<group> (<count>)` and `  <path>:<line>: <text>`, and
relies on the split 「影」|「子階段」 of `tests/test_governance_workspace.py`; with no wording, expecting argparse's exit 2 and
its `required: wording`; and in git repositories of its own below `tmp_path`, one run from a subdirectory. The tests of
the arguments read, from those repositories, which arguments were taken as wordings by the `== <wording>` lines, and
whether `--words` was on by the `words apart (<count>)` lines, and, for `--help` after a wording, argparse's exit 0 and its
help on stdout, which starts `usage: `.

## The OpenAI family (`mara.schemas.ModelFamily`, `mara.mlbom.self_hosted_models`)

`test_openai_family.py` loads `config/mara.yaml` with one model added below `tmp_path` (`family: openai`, or `other`
where the family does not matter; `provider: openai_compatible`, OpenAI's API host as its `base_url` and in
`vendor_api_hosts`, `vendor_api_zdr`), by `mara.config.load_config` with the policies enforced, and reads
`mara.policy.evaluate_policies` by each result's `id`, `passed` and `reason` (P3's "reviewers span 4 families, judges
4", P5, and P7's naming of the self-hosted models), `self_hosted_models(cfg)` by its models' names, and the evidence of
`check_g7(root, config_path, workspace=…)` of `scripts/governance_check.py`. `test_cloud_providers.py` holds
`output_limit_param` and `send_temperature` refused on another provider by the error's words, `<field> is only valid
with provider openai_compatible`, as it holds `timeout_seconds` and `max_attempts`. Its test of the refused fields sets
each field of `mara.config.ModelSpec` off its default on a bedrock model, the value made from the field's annotation and
default in `model_fields` (a bool, a number, a Literal of strings; provider, family and data_residency, and fields of
other types, skipped), and compares the fields refused by those words with `mara.config.OPENAI_COMPATIBLE_ONLY_FIELDS`.
`test_governance_templates.py`'s test of the drill's mock copy sets every field of that name off its default on the
standby's openai_compatible model, and asserts it sets each one, so a field added to the name is added there too.

## The advisory facts (`scripts/advisory_facts.py`)

`test_advisory_facts.py` imports `scripts/advisory_facts.py` and drives `main(argv, fetch=..., download=...)`: `fetch`
answers each request from the recorded answers of osv.dev and PyPI (`tests/fixtures/advisory_facts/responses.json`,
keyed `GET <url>` or `POST <url> <body as sorted JSON>`), or from made-up ones, and is relied on as the only way the
module reads the network; `download` stands in for the pip run of `--verify`, and is relied on to be called with a
requirements line `<name>==<version> --hash=sha256:<digest>` and the target `pip_target` gives, called first by the
reported SHA-256 and, only when that is accepted, again with one digit changed; never for a package `--verify` cannot
check, and to return `(accepted, why)`. It reads the facts from the lines `main` prints. With `--verify` and no download
given, it replaces `advisory_facts.pip_available` with one that returns False and `advisory_facts.pip_download` with a
stand-in, and relies on `main` looking both up when it is called and asking `pip_available` before `fetch` is called. It
calls `advisory_facts.pip_download(line, where, python=...)` with a stand-in for `<python> -m pip` that records its argv
and the requirements file it is given, and relies on the flags `-d` and `-r` naming the download directory and that
file; and `advisory_facts.fetch_json(url)` on URLs it refuses before opening them, with the urlopen of urllib.request
(looked up there when it is called) replaced by one that answers `{}`.

## Checkout locking, evaluation and deployment

- `test_check_local.py` redirects `check_local.CHECK_LOCK` into a temporary directory. Its nested invocation uses
  different log parents to exercise checkout exclusion independently of the neighbouring pid check.
- `test_pin_provenance.py` replaces the manifest lookup and varies the age written by the fake Trivy per registry.
- `test_tool_integrity.py` records `mara.mlbom.verify_signature` and the pipeline's window request in order.
  `test_ml_bom.py` substitutes only the verifier for deployment, using a temporary directory of synthetic weights.
- `test_process_group.py` passes a short timeout to `mara.process_group.run_child`. `test_model_eval.py` checks
  which keys cross into each child through `mara.model_eval.prepare`.

## Supply chain and deployment

- `test_supply_chain.py` reads `supply_chain.inventory` and `supply_chain.exceptions` with locks and temporary exceptions.
  It records the arguments of `verify_wheel.verify` through subprocess.run. The Linux test calls `eval_sandbox.isolated`
  with a dedicated output directory when MARA_TEST_BWRAP is set to 1.
- `test_ml_bom.py` calls `ml_bom.cmd_verify_deployment` with a temporary baseline and substitutes the signature verifier.

## Citation and gate measurements

- `test_panel_integrity.py` uses the fake panel to distinguish the reviewer's batch, a derived context item and the
  full verification context. Its matrix uses the same votes for jury scoring and pooled alpha.
- `test_review_quality.py` compares a registered selection with a bundle before calibration and a report afterwards.
  The command test sets MARA_HOME to a temporary workspace and reads JSON from standard output.

## Registered reviews and scanner controls

- tests/test_calibration_run.py registers temporary live samples before exercising the endpoint and credential checks.
- tests/test_supply_chain.py checks process options through subprocess.run and exercises prlimit on Linux.
- tests/test_tool_evidence.py keeps incomplete alerts in results and checks corroborating_results separately.

## Exchange reservations and recovery

- `test_operations.py` seats a fake panel and interrupts `ballot_round.run` before the first ballot. It runs
  a fresh pipeline with the same checkpoint and checks the calls that reached the panel.
- It substitutes `mlbom.verify_signature` for a synthetic signed deployment and tests hashes and baseline drift on disk.

## Release gate and exchange reservations

- `test_release_safety.py` uses a mock HTTP transport, temporary recovery journals, synthetic approval evidence and a timed child.
  Its clock and process tests require POSIX. The fake panel supplies a quote with counterevidence.

## Protected recovery and release approval

tests/test_assurance.py exercises journal.account, recovery.close_job, safe_input, attestation and release_evidence.
It substitutes the Trivy cache record for the agreement check. Run the suite with and without the security extra to cover both dependency paths.

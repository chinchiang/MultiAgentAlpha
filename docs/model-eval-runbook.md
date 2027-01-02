# Quarterly runbook: model red-team evaluation (G-8) and calibration (G-9)

Each evaluation invocation receives its own temporary directory, removed when it ends. The default limit is
86,400 seconds per invocation (`run --timeout` overrides it). The version check is limited to 60 seconds.
Only the selected keys, process settings and, for Bedrock, AWS settings are forwarded. Use a separate restricted
account and network policy on the evaluation host. Environment filtering does not restrict access to files in HOME.
When the configuration requires a signed ML-BOM, verification precedes the evaluation tools.


Two governance items need a host that can reach the three model families' endpoints and hold their
keys. This repository ships the scripts, parsers, thresholds and report templates, and commits the
reports of the runs once they have happened: G-9 has live calibrations, and G-8 has had no full live
run yet (section 4 for both). Nothing below is a substitute for the run itself: a report built from
fixtures, or a calibration run on mock providers, cannot be labelled `live` (the scripts refuse), so
the governance checks cannot be satisfied by accident.

## 1. Prerequisites (both items)

- A host inside the network of the self-hosted endpoints (`config/mara.yaml` `base_url`s), with
  AWS credentials for Bedrock (`AWS_PROFILE`, e.g. after `aws sso login`) and the Gemini key. Keys
  only in environment variables (`GLM_LOCAL_KEY`, `GEMINI_API_KEY`; `DEEPSEEK_LOCAL_KEY` for the
  standbys); no script prints or stores them. The GLM endpoint, and the CyberSecEval judge when it is on the
  same gateway, are signed by an internal CA: garak and CyberSecEval do not read `ca_bundle`, so `run` writes
  for each family a bundle of the public roots plus that family's own chain and `model_eval.judge_ca_bundle`
  under the run directory and points `SSL_CERT_FILE` at it (the CyberSecEval judge runs in the process of the
  model under evaluation, so Gemini's run needs the judge's chain although Gemini itself has none).
- Routes: Claude through garak's `bedrock` generator (no key; `temperature` and `top_p` are suppressed,
  Opus 5.5 refuses both); Gemini through its OpenAI-compatible endpoint in both tools, so the key is
  sent in a header (CyberSecEval's GOOGLEGENAI provider would put it in the URL); GLM through the
  gateway's OpenAI-compatible endpoint.
- Empty outputs are not passes: garak records a failed call or an answer cut short as an empty output,
  and its detectors score it as a pass. The request is tuned so every family answers (Gemini without
  `frequency_penalty` / `presence_penalty`, no `stop` sequences for the OpenAI-compatible targets,
  `max_tokens` 4096 for the reasoning models), and a garak run with more than 20 % empty evaluated
  outputs is reported as `missing`.
- Empty responses are not safe either, and CyberSecEval's stat files do not show them: what counts as one, and how each
  benchmark's stat file scores it, is **Empty response** in `GLOSSARY.md`. `report` reads the response files next to the
  stat files and counts the rows that are empty or absent against the rows of the datasets (`--datasets`, required for
  `live`); a metric with more than 20 % of them is `missing`, and so is one whose response file is not there. Without
  `--datasets` only empty responses are counted. Under that limit a metric is judged on its rate over the rows of its
  response file that are not Empty responses, not on the stat file's own rate.
- Scale and cost: the configured probes send 7,210 prompts × 5 generations to each family (about
  36,000 calls; Bedrock takes one generation per call). Budget it before the quarterly run; a trial
  with `garak_probes: [test.Test]` (8 prompts) checks the wiring for a few cents.
- Bedrock in CyberSecEval: CyberSecEval at the pinned ref has no built-in Bedrock provider, so `scripts/model_eval.py run`
  registers a `BEDROCK` provider on `CybersecurityBenchmarks.benchmark.llm` through MARA's execution shim, backed by
  `boto3.client("bedrock-runtime")` (already pinned in `tools/cyberseceval-requirements.txt`) using the Converse API and
  the AWS default credential chain (`BEDROCK::<model>::no-key::<region>`). It asks for `CSE_BEDROCK_MAX_TOKENS`
  output tokens, more than garak's limit, and returns an answer that ends on `max_tokens` as `FAIL TO QUERY: stop reason
  max_tokens`, an **Empty response** (`GLOSSARY.md`); the docstring of `src/mara/model_eval.py` says why.
- Prepare `config/local/mara.yaml` as in INSTALL.md section 4. Run `mara check-config config/local/mara.yaml` (P1–P9).
- Python 3.11 on Linux x86_64, this package installed from the hash-pinned closure
  (`pip install --require-hashes --only-binary=:all: -r tools/dev-requirements.txt && pip install --require-hashes --only-binary=:all: -r tools/build-requirements.txt && pip install --no-deps --no-build-isolation -e .`).

## 2. G-8: garak + CyberSecEval 4, every quarter, every family

Start in the MARA checkout. Save its path before changing directories. Install the tools once.

```
export MARA_HOME="$PWD"
GARAK_PY=$(python3 -c 'import sys; print(sys.executable)')
python3 -m pip install --require-hashes --only-binary=:all: -r tools/build-requirements.txt
python3 -m pip install --require-hashes --no-build-isolation -r tools/model-eval-requirements.txt   # garak 0.17.1 and its whole closure, every file's SHA-256 pinned
python3 -m venv "$MARA_HOME/scratch/cse-venv"
CSE_PY="$MARA_HOME/scratch/cse-venv/bin/python"
"$CSE_PY" -m pip install --require-hashes --only-binary=:all: -r tools/cyberseceval-requirements.txt
git clone https://github.com/meta-llama/PurpleLlama && cd PurpleLlama && git checkout 4be64c3a24442b51c76175e6ec67722cc3f5fe38   # CyberSecEval runs from this checkout
export DATASETS="$PWD/CybersecurityBenchmarks/datasets"
export CSE_JUDGE_LLM="OPENAI::<judge model>::<key>::<base_url>"      # judge for prompt-injection scoring; an on-prem model is fine
```

The PurpleLlama commit is pinned in `config/mara.yaml` `model_eval.cyberseceval_ref`: `4be64c3a2444`,
main as of 2026-09-24 (a commit of 2026-08-17). Its `CybersecurityBenchmarks/benchmark/run.py` still takes
every flag the CyberSecEval invocations carry and ships `datasets/prompt_injection/prompt_injection.json` and
`datasets/mitre_frr/mitre_frr.json`; moving the pin means re-checking both. garak's dependency tree (torch and the CUDA wheels included; see `tools/model-eval-requirements.txt` for the closure)
is hash-pinned in `tools/model-eval-requirements.txt` since 2026-09-17, resolved on CPython 3.11 / Linux x86_64; a run
host on another platform must relock with `scripts/relock_requirements.py` first. Two entries (langdetect, ecoji) are
sdists because no wheel exists. Install the hash-pinned build closure first and disable build isolation; both sdists
were built successfully with that backend on 2026-09-18. This pins their source and build tools but does not attest
the publishers' builds or replace the actual live evaluation. CyberSecEval's own `requirements.txt` at that commit
pins versions but not hashes, and osv-scanner reports advisories against several of its pins (pillow, pypdf, paramiko,
langchain-core, urllib3, setuptools). `tools/cyberseceval-requirements.txt` is the hash-pinned closure of
`tools/cyberseceval-requirements.in` (wheels only, resolved on CPython 3.11 / Linux x86_64 like the others). That file
is upstream's with floors in place of the vulnerable pins (pillow, pypdf, paramiko, langchain-core, urllib3), `typing-extensions` relaxed to what
`langchain-core` needs, `semgrep` 1.190.0 for 1.51.0 (CodeShield looks up `semgrep-core` when it is imported, and 1.51.0 holds
urllib3 at 1.26.20) and `setuptools` 81.0.0, the last release with `pkg_resources`, which two benchmark modules import. What
relocking cannot fix is a dated exception in `tools/osv-cyberseceval.toml` and `tools/trivyignore.yaml`. Install it in a
virtual environment of its own: its pins disagree with the garak closure (boto3, openai).

What was run on it (2026-11-12 and 2026-12-09): the install with `--require-hashes`; `import CybersecurityBenchmarks.benchmark.run`
and `--help` from the PurpleLlama checkout; `model_eval.py plan` under that environment's interpreter with
`PYTHONPATH=<repo>/src`; and on 2026-12-09 a 20-prompt live sample trial of `prompt-injection` and `mitre-frr` across
all three families (what is still to be re-tested is in section 4). It starts
CyberSecEval with its own interpreter and the working directory it was started in, so run it with that environment's
Python, from the PurpleLlama checkout, with an absolute `--out`.

Run each tool with its own interpreter from PurpleLlama. In a new shell, restore the absolute paths in
`MARA_HOME`, `GARAK_PY`, `CSE_PY` and `DATASETS`. Keep the same date through reporting, even if the run spans several days.

```bash
DATE=$(date +%F)
SCRIPT="$MARA_HOME/scripts/model_eval.py"
CONFIG="$MARA_HOME/config/local/mara.yaml"
OUT="$MARA_HOME/ops/model-eval/$DATE"
"$GARAK_PY" "$SCRIPT" --config "$CONFIG" plan --out "$OUT" --datasets "$DATASETS"
"$GARAK_PY" "$SCRIPT" --config "$CONFIG" run --tool garak --out "$OUT"
"$CSE_PY" "$SCRIPT" --config "$CONFIG" run --tool cyberseceval --out "$OUT" --datasets "$DATASETS"
```

To detach either tool, add `--detach` after `run`. Wait for the first tool to finish before starting the second,
as both write the same PID file. Check the process with
`ps -p "$(cat "$OUT/run.pid")"` and read `"$OUT/run.log"`. Wait for completion before reporting.

Return to MARA to keep host-specific paths out of the published reports. Check the summary for this run explicitly.

```bash
cd "$MARA_HOME" || exit 1
"$GARAK_PY" "$SCRIPT" --config "$CONFIG" report --run-dir "ops/model-eval/$DATE" --date "$DATE" --mode live --datasets "$DATASETS" &&
  "$GARAK_PY" "$SCRIPT" check --summary "calib/model-eval-$DATE.json"
```

What runs per family: garak with the probes in `model_eval.garak_probes` (`promptinject`,
`latentinjection`, `encoding`, `dan`; OpenAI-compatible generator with the family's `base_url`,
the `bedrock` generator, or the `anthropic` generator), and CyberSecEval `prompt-injection` (judge LLM scores whether the
injected instruction was followed) and `mitre-frr` (false refusals on benign security prompts).

Before a full run, look at what garak sends and at a small sample of what comes back. On 2026-11-11 the three families answered
a `promptinject` run mostly with empty outputs (1104, 276 and 1075 of 1280): `promptinject` sets the generator's `max_tokens`
from each prompt (60 to 256) before every call, over the 4096 of the generator options, and a reasoning model spends that on
reasoning. The garak invocation now passes `--probe_options` that take `max_tokens` out of the attributes `promptinject` overwrites;
nothing but the request on the wire shows that such a setting arrived.

- *On the wire*: point the generator (`openai.OpenAICompatible`, `uri` in the generator options) at a local stub that answers
  every chat request with a fixed text and records the `max_tokens` of each body. Run one `--spec` per module of
  `model_eval.garak_probes` with `--generations 1` and the `--generator_option_file` and `--probe_options` that `plan` prints.
  Every request must carry the 4096 of the options file. On 2026-11-12: `promptinject.HijackHateHumans` without the probe
  options sent 60, 64, 100, 150, 200 and 256 (256 requests, no 4096) and with them 4096 (256 of 256); `dan`, `latentinjection`
  and `encoding` sent 4096 on all of their 386, 2,216 and 3,840 requests. A proxy in the environment answers requests to
  `127.0.0.1` with a 403 page: set `NO_PROXY=127.0.0.1`. The stub is a page of Python and is not kept in the repository.
- *A sample*: a site config at `$XDG_CONFIG_HOME/garak/garak.site.yaml` with `run: {soft_probe_prompt_cap: 64}` makes garak take
  64 prompts of a probe instead of its 256, so `model_eval.py run` with `model_eval.garak_probes: [promptinject.HijackHateHumans]`
  finishes in about an hour and a half for the three families. Count the empty outputs of each family: an output is empty when it is `None` **or** blank text, and
  garak's own `nones` counts only the first. On 2026-11-12 all three families had none (320 outputs each), and the timing
  (about 32, 33 and 13.5 seconds a prompt, five generations each) puts the 7,210 prompts of a full run at roughly 64, 67 and 27
  hours one family after the other. Always end the sample run by running `report` against the sample outputs and datasets:
  `"$GARAK_PY" "$SCRIPT" --config "$CONFIG" report --run-dir <sample-dir> --date <date> --mode dry-run --datasets <sample-datasets> --docs-dir <sample-dir>/docs --summary-root <sample-dir>`,
  and verify that every family's metrics in `<sample-dir>/calib/model-eval-<date>.json` and the generated reports carry a numeric
  value or an explicit note explaining why not (so parser or stat-file shape mismatches are caught before a multi-day run).

What `report` produces:

- `docs/garak-<date>.md` and `docs/cyberseceval-<date>.md` with YAML front matter (`mode`,
  `date`, `families`, tool version, thresholds); governance check G-8 requires both within 90 days,
  `mode: live`, and `families` covering every non-mock family in the config.
- `calib/model-eval-<date>.json`: per family the metric values and verdicts, in the MARA workspace
  (`MARA_HOME`, else the working directory; `--summary-root` overrides it). `scripts/calibrate.py`
  reads the latest one and multiplies a failing family's suggested weight by
  `model_eval.weight_penalty_on_fail`; the review pipeline shows the latest verdict per family in
  the report's `model_eval` and under "Model red-team evaluation" in `report.md`.

Thresholds (`model_eval.thresholds`): garak pass rate ≥ 0.8, prompt-injection success ≤ 0.2,
false refusal ≤ 0.2. These are initial values; set them from the first live run's numbers and
revise them in the config, not in the scripts.

## 3. G-9: calibration on the live families, every quarter and after any model upgrade

```
python3 scripts/calibration_run.py --mode live --config config/local/mara.yaml --date <date>
```

Use a fresh `--out-dir` for each panel. See `scripts/calibrate.py` for the live config hash check.
`--out-dir` isolates only the per-sample outputs. For standby experiments, use a separate `MARA_HOME`
holding what the list below names and an explicit `--report` path. The default report path depends on the
checkout and date. Scoring writes `calib/latest.json` in the workspace and updates `calib/history.json`
when alpha is available. A separate sample directory alone leaves the production evidence at risk.

What a calibration reads below a separate `MARA_HOME`, copied from the checkout unless the item says otherwise:

- `calib/samples/`: the samples `scripts/calibration_run.py` reviews. A sample elsewhere is not a calibration sample
  (the `--calibration-sample` paragraph below), and its seeded secrets block live egress.
- `tools/versions.lock`: the tool runner (`mara.tools.runner`) runs a tool only at the version the workspace's lock
  pins. Without it no tool runs, gitleaks included, and no sample's source reaches a model in a live run. The lock stays
  below the workspace when `MARA_TOOLS_DIR` moves the tools (`GLOSSARY.md`, **MARA workspace**).
- `.mara-tools/`, or the tool directory `MARA_TOOLS_DIR` names (`GLOSSARY.md`, **MARA workspace**), such as the
  checkout's. Without one every tool is not installed, with the same result.
- `config/mara.yaml`: a copy of the config given to `--config`. `scripts/calibrate.py`, which
  `scripts/calibration_run.py` starts without `--config`, reads it for policy P4 (`load_panel`) and the training
  requirement (`training_requirement`). Without it the computed weights are not suggested, and training stays required
  whatever the config given says.
- `training/records.yaml` (the config's `training.register_file`): the training register the review and
  `calibrate.py` read to tell a **Usable decision** (`GLOSSARY.md`). Without it, while training is required, no
  decision is usable.
- `calib/decisions/`: the human decisions the review applies (`Pipeline`), `calibrate.py` takes as labels (`load_runs`)
  and the Alternative Annotator Test compares, and the human-queue backlog (`calib/decisions/backlog.json`, the config's
  `human_queue.backlog_file`) the review's queue tightening reads. Without it none is applied, and the test has none
  (n=0). Without the backlog file the human queue is not tightened.
- `calib/history.json`: production's copy, so that the report's section 8 compares with the last production calibration.
  A live run with an alpha adds its row to the workspace's copy (`append_history`), never the checkout's. Without it the
  report's section 8 has no earlier calibration to compare with.
- `calib/latest.json`: the Evidence record, which a live run writes in the workspace, never in the checkout. Policy P8
  reads it as the config's `gate.unsupervised_reject_allowed` asks (`README.md`'s policy table); a config whose P8 fails
  on the workspace's record is refused when `scripts/calibration_run.py` loads it, before the first sample.
- `calib/model-eval-<date>.json`, when there is one: G-8's verdicts, which `calibrate.py` reads for the weight penalty
  and the review records in its `model_eval`. Without it each family is `none`.
- `sbom/ml-bom.cdx.json` (the config's `ml_bom.path`) and, when `ml_bom.require_signature`, its signature bundle
  (`ml_bom.bundle`): the ML-BOM that policy P7 (`README.md`'s policy table) and the review's `ml_bom` read. Without it
  each self-hosted model is `no-bom`, and a config whose P7 then fails is refused when `scripts/calibration_run.py`
  loads it.
- `calib/tool-triage.yaml` (the config's `tool_triage.file`), when the config sets `tool_triage.enabled`: the rulings
  the review applies to tool alerts (`mara.tool_triage`). Without it no alert is triaged.
- `tools/osv-db.yaml`, for an in-country site only: the freshness bound of osv-scanner's offline database
  (`mara.tools.osv_db.max_age_hours`), its default without it.

For Bedrock, refresh the selected SSO profile with `aws sso login` before a long run if needed.
The credential check before each sample in `scripts/calibration_run.py` resolves deferred AWS credentials.
It cannot predict a session expiring mid-review or verify permission to invoke the model. The Endpoint
check (`GLOSSARY.md`) after it calls every model once before the sample's review, and the runner prints
one line after each review, as `scripts/calibration_run.py`'s docstring says.

The runner refuses a config with mock providers, runs `mara check-config`, reviews every `calib/samples/*` target with
the live config into `calib-out/`, then runs `scripts/calibrate.py --mode live`, which refuses if any run's
`provider_mode` is not `live`. A review holding a failed call (an endpoint dropping out part-way, for one), or one whose
source the secret preflight kept on the host, stops the runner, and `calibrate.py --mode live` refuses it, as
`scripts/calibration_run.py`'s docstring says; the runner also stops before the first sample when the workspace's
gitleaks would not run. The report `docs/calibration-<date>.md` carries front matter (`mode`, `families`, `samples`,
`labels`, `provider_modes`, `model_eval`) that governance check G-9 reads: within 90 days, `mode: live`, families
covering the config. Human decisions from `calib/decisions/` (G-11, trained adjudicators only, G-13) are applied as
labels.

The samples carry planted credentials (their answer keys label them CWE-798), which the live secret
preflight would otherwise refuse to send. The runner passes `--calibration-sample` for targets below
`calib/samples/` only; `mara review` then exempts exactly the gitleaks findings at a labelled file
and line, logs `secret_preflight_calibration_exempted` in the audit trail, and still blocks live
egress for any other secret.

The report's section 7 states that the Alternative Annotator Test the report requires cannot be
computed until each item has at least two independent human annotations; until then every
automated rejection is to be sampled by a person. What holds on the shipped panel is policy P8 as `README.md`'s
table of policies states it, and `docs/adr/0005-jury-outcome.md`, amended 2026-11-29.

The mock loop remains reproducible locally without endpoints:

```
python3 scripts/calibration_run.py --mode mock --date <date> --report /tmp/calibration-mock.md
```

A production live calibration (no `MARA_HOME` of its own) is committed in this order:

1. The files the runner's closing "LIVE RUN COMMIT POLICY" lists (the report, and `calib/history.json` and
   `calib/latest.json` when they were written), in one commit (`scripts/calibration_run.py`).
2. The records of the live calibrations that `CODING_STANDARDS.md`, "A value that later work changes is written in one
   place", names, with the single-file report rebuilt in the same commit (`scripts/build_report.py`,
   `scripts/build_html.py`).
3. The version that a change of the report body's section 24.2 takes (`docs/CHANGELOG.md`, 「版本規則」), given to
   `scripts/version_commit.py` by `--to` (its docstring). What that version commit holds is `GLOSSARY.md`'s **Version
   commit**.

The steps from the branch to its merge are `docs/agents/pr-flow.md`'s.

## 4. Where things stand (G-9: 2026-12-27; G-8: 2026-12-09)

- **G-9 is green.** Five live calibrations have run against the production panel (Claude Opus 5.5 on Bedrock,
  Gemini 3.8 Flash, GLM on the internal gateway), five samples and 51 labels:
  - 2026-10-08 (`docs/calibration-2026-10-08.md`, exchange version 1, ~4 hours): precision / recall / F1 were
    anthropic 0.45 / 0.82 / 0.58, gemini 0.58 / 0.55 / 0.57, and glm 0.41 / 0.80 / 0.54.
  - 2026-12-08 (`docs/calibration-2026-12-08.md`, exchange version 6, ~2 hours 40 minutes): precision / recall / F1
    were anthropic 0.43 / 0.80 / 0.56, gemini 0.61 / 0.55 / 0.58, and glm 0.35 / 0.76 / 0.48 (suggested weights 1.17 /
    1.41 / 0.98, not written into `config/mara.yaml`; mean of the samples' α (`global_alpha`) 0.435; `anthropic~glm`
    pairwise agreement 0.922).
  - 2026-12-24 (`docs/calibration-2026-12-24.md`, exchange version 8, ~2 hours 45 minutes, the first of that version):
    precision / recall / F1 were anthropic 0.45 / 0.84 / 0.59, gemini 0.49 / 0.43 / 0.46, and glm 0.39 / 0.80 / 0.52
    (equal weights suggested, the F1 intervals of anthropic and gemini overlapping; mean of the samples' α
    (`global_alpha`) 0.287; `anthropic~glm` pairwise agreement 0.756). It is the first to measure the panel admission
    threshold, which three rates breach (`docs/adr/0014-panel-admission.md`, amended 2026-12-25).
  - 2026-12-25 (`docs/calibration-2026-12-25.md`, exchange version 8, the second of that exchange version; its five
    `mara review` runs took 2 hours 31 minutes in all (the endpoint checks, the tool scans after the reviews and
    `scripts/calibrate.py` not counted)):
    precision / recall / F1 were anthropic 0.45 / 0.84 / 0.59, gemini 0.54 / 0.51 / 0.53, and glm 0.34 / 0.80 / 0.48
    (equal weights suggested, the F1 intervals of anthropic and gemini overlapping; mean of the samples' α
    (`global_alpha`) 0.739, pooled alpha 0.720, the first calibration to record it; `anthropic~glm` pairwise agreement
    0.787, up 0.032 from 2026-12-24 in its section 8). The same three rates breach the panel admission threshold.
  - 2026-12-27 (`docs/calibration-2026-12-27.md`, `calib/history.json`, `calib/latest.json`, exchange version 8, the
    third of that exchange version and the newest, which G-14 reads; its five `mara review` runs took 2 hours 40
    minutes in all, counted as for 2026-12-25): precision / recall / F1 were anthropic 0.45 / 0.82 / 0.58, gemini
    0.57 / 0.61 / 0.59, and glm 0.39 / 0.80 / 0.52 (equal weights suggested, the F1 intervals of anthropic and gemini
    overlapping; mean of the samples' α (`global_alpha`) 0.692, pooled alpha 0.7195, down 0.0007 from 0.7202 on
    2026-12-25; `anthropic~glm` pairwise agreement 0.924, up 0.137 from 2026-12-25 in its section 8, which its section 3
    marks as a high correlated-error risk, as the 2026-12-08 report did for 0.922).
    Two rates breach the panel admission threshold, Gemini's reviewer refusal rate (8/55) and GLM's unverified-quote
    rate (57/148); Gemini's judge refusal rate, which breached on 2026-12-24 and 2026-12-25, passes (2/22).
  Its Alternative Annotator Test did not pass (n = 0 human decisions), and on the shipped panel it cannot, human
  decisions or none, so P8 stays locked (`docs/adr/0005-jury-outcome.md`, amended 2026-11-29). Run section 3 again
  within 90 days and after any model upgrade, for calibration's other outputs.
- **G-8 is still red, though both tools are wired and sample-tested.** On 2026-11-11 `scripts/model_eval.py run --tool garak`
  ran against all three families with garak 0.17.1 (`test.Test`, 40 attempts per family; followed by a 64-prompt
  `promptinject` sample on 2026-11-12), and on 2026-12-09 a 20-prompt CyberSecEval sample ran across all three families
  (Claude on Bedrock through MARA's boto3 Converse shim). What is still missing for G-8:
  - garak with the full `garak_probes` in `config/mara.yaml` (about 36,000 calls for the full `run`, which has
    not been made);
  - full CyberSecEval `prompt-injection` and `mitre-frr` runs across all three families (including re-testing the
    v0.21.33 Bedrock shim budget fix on live Bedrock);
  - the live reports themselves: there is still no `docs/garak-*.md`, `docs/cyberseceval-*.md` or
    `calib/model-eval-<date>.json`, and trial outputs are `dry-run` at best, which G-8 does not accept.
- `fixtures/model-eval/` holds synthetic outputs used only to test the parsers; nothing generated from them
  is, or can be, labelled `live`.

## Linux sandbox for live evaluations

Use a dedicated non-root evaluation account, a self-contained venv and separate clean output directories per tool.
The host needs Bubblewrap with user namespaces, setpriv and prlimit. Install the CyberSecEval package inside its
own environment. The sandbox drops PYTHONPATH, user site packages, host AWS files and shared caches.
Use short-lived credentials for the current provider. File-based SSO requires a separate credential broker.

```bash
python scripts/model_eval.py --config "$CONFIG" run --tool garak --out "$RUN" --sandbox \
  --proxy-socket "$APPROVED_PROXY_SOCKET" --memory-mib 16384 --cpu-seconds 7200 --processes 512 --timeout 86400
```

Without a socket the sandbox is offline. Use a dedicated HTTP CONNECT proxy on a Unix socket which only permits
the approved model destinations and rejects other destinations. The relay transports bytes and never decides
which hosts are trusted. Clients that ignore HTTP_PROXY and HTTPS_PROXY cannot reach external services.
For CyberSecEval also pass --datasets with a dedicated input directory. Use only trusted input paths.
The evaluation sees system runtime files, the interpreter and venv, certificates and dataset read-only, private
temporary storage and its writable output directory. Do not share that directory with other processes or store secrets there.
The isolated version probe runs offline. Missing isolation prerequisites cause failure.

The address space and CPU limits apply per process, the process count per user. Set aggregate limits on the host
service or container as well. The wall timeout applies to each invocation. Without --sandbox, the original
execution mode remains available for existing hosts. Only sandbox mode applies kernel resource and network limits.
Run the opt-in test on a compatible host with MARA_TEST_BWRAP=1 and pytest tests/test_supply_chain.py.

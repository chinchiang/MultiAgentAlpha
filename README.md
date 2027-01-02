# MultiAgentAlpha — MARA (Multi-Agent Review Architecture)

Heterogeneous-model, multi-agent **security and architecture review for vibe-coded software**,
anchored to deterministic tools and designed so that no single language model's bias can
decide the outcome.

> **Try the workbench in your browser:** <https://chinchiang.github.io/MultiAgentAlpha/workbench/>
> (唯讀展示 / read-only demo, 正體中文 and English). It is a snapshot of one offline review of the seeded
> fixture by the mock model families; it starts nothing and talks to no server. To run reviews
> yourself, run `mara`, or `mara serve` for its options (see [Local web workbench](#local-web-workbench-mara-serve)).

This repository contains two things:

1. **The research report** (正體中文, GSMD series): `docs/GSMD-RPT-2026-0908-01_多模型多代理資安審查.md`
   with an online single-file HTML edition next to it, published at
   <https://chinchiang.github.io/MultiAgentAlpha/> (GitHub Pages, see below). It covers the architecture, the scoring
   method, the data-credibility model, the bias catalogue and its mitigations, a comparison of
   commercial and academic alternatives, deployment for a multinational ODM/EMS (including the
   CSL/DSL/PIPL isolation rule for PRC sites), limitations, and governance recommendations mapped
   to ISO/IEC 27001:2022, IEC 62443-4-1, EU CRA, NIST SSDF and ISO/IEC 42001.
2. **A runnable prototype** (`src/mara`) that implements the six-layer architecture the report
   describes. It runs fully offline with mock providers, and against live models (Claude on Amazon
   Bedrock, Gemini through the Gemini API and a self-hosted GLM behind an OpenAI-compatible
   endpoint) when configured. `mara serve` adds a local, bilingual web workbench on top of the command
   line; its [read-only demo](https://chinchiang.github.io/MultiAgentAlpha/workbench/) runs on GitHub Pages.

**Start here.** With Python 3.11 on Linux x86_64 and a virtual environment active, three installs and one command
give an offline review of the seeded vulnerable fixture, with no API key and no network after the installs. It ends
incomplete and its gate blocks, on purpose: a mock family refuses a dimension, findings await a human and the seeded
tool alerts have no ruling (`out/report.md` lists the reasons; other interpreters and platforms:
[INSTALL.md](INSTALL.md) section 2.3):

```bash
python -m pip install --require-hashes --only-binary=:all: -r tools/dev-requirements.txt
python -m pip install --require-hashes --only-binary=:all: -r tools/build-requirements.txt
python -m pip install --no-deps --no-build-isolation -e .
mara review fixtures/vuln-sample --provider mock --sarif-dir fixtures/vuln-sample-sarif --out out   # or `mara`: the same in the browser
```

It writes `out/report.md`, `report.json`, `report.sarif`, `pipeline.log`, `report-publication.json`, `human_queue.md`,
`human_queue.json`, and (when the context agent produces a context view) `context.json`. Where to read next:
[Architecture](#architecture) for how a review runs, [Live mode](#live-mode) for real models,
[Status](#status) for what has and has not been validated, and [INSTALL.md](INSTALL.md) for every installation layer.
The sections in between are reference material for one subject each.

## Online report (GitHub Pages)

The HTML edition of the report is served by GitHub Pages straight from the `docs/` folder of
`main` (Settings → Pages → Deploy from a branch → `main` / `/docs`), so no workflow and no
`pages: write` / `id-token: write` token are involved; the governance check G-6 and the Scorecard
Token-Permissions floor stay as they are. `docs/.nojekyll` makes GitHub serve the files as they
are (Jekyll would otherwise try to build the Markdown and mishandle the non-ASCII report file
name), and `docs/index.html` is a self-contained redirect to the report, so the public address is
just <https://chinchiang.github.io/MultiAgentAlpha/>. Pages has been live since 2026-09-17 (the "pages build and deployment" runs in the Actions tab are
the deployment record). **While the repository is private (as it was from 2026-09-21 to 2026-10-12; it is public now),
the site stays public**: Pages kept building on every push to `main`, and on 2026-09-24 the address, the report and the
other `docs/` files still answered 200 to an anonymous request (the Pages API reports `public: true`). Keeping it public
is the owner's decision of 2026-09-24; to take the report offline instead, unpublish the site under Settings → Pages.
While private, the repository therefore protects the source tree, the fixtures and the history, not `docs/`.
Everything under `docs/` is reachable at that address, so it must contain only intended public documentation:
the report, its parts, the appendices, the dated assessment, calibration, inventory, governance, ground-truth and
exception-review records, the ADRs (`docs/adr/`), the agent workflow docs (`docs/agents/`), the policy and prompt
templates (`docs/policy/`, `docs/prompts/`), the research notes, the runbooks, the changelog and the read-only workbench
demo (`docs/workbench/`, below). Before the 2026-09-18 remediation, Pages served
the repository root; it now serves `/docs` only, and the deliberately vulnerable fixture URLs return
404. Two files at the repository root are defence in depth for the day someone switches the source
back to the root by mistake: `index.html` is a self-contained redirect to `docs/`, and `_config.yml`
tells Jekyll to exclude `fixtures/`, `calib/`, the source tree and the other non-documentation
directories, so the seeded vulnerable material is never published either way.
`tests/test_docs_site.py` checks that the redirect points at a file that exists and loads nothing off-site.
`.github/workflows/docs-check.yml` (Appendix E prompt 1) runs on every pull request and every push to `main`
that touches `docs/`, the three report scripts or the workflow itself:
it rebuilds the report from `docs/parts/` and requires the result to be byte-identical to the committed
file, fails when the body is under 20,000 characters, and fails when a citation marker has no row in
Appendix A. The pytest suite also rebuilds the HTML and compares it with the committed edition.
`docs/CHANGELOG.md` records each version with its verification status.

## Security remediation (2026-09-18)

See [the remediation record](docs/security-remediation-2026-09-18.md) for review IDs, changed controls,
validation and remaining operational requirements. The review gate now fails closed when coverage,
tool health, valid independent votes or human adjudication is missing. `overall_score` is `null`
for incomplete reviews; scores on completed reviews are prioritization heuristics, not probabilities
that the application is secure. Single-finding agreement is named `agreement_proxy`, distinct from
corpus-level Krippendorff alpha. The older alpha-named configuration keys remain for compatibility.

Git targets include tracked source only: a repository root and any directory tracked in a
repository's HEAD (a subdirectory such as `fixtures/vuln-sample`) are read through `git ls-files`, and
if git cannot answer (dubious ownership, a broken index) the review fails closed with
`git_ls_files_failed` instead of walking the tree. Only a directory outside any committed history
(including one that merely sits inside a home-directory dotfiles repo) is walked. Every git MARA or a
scanner runs in the target is given `core.fsmonitor=false` and an empty hooks path through its environment,
which outranks the target's own `.git/config`, and `GIT_ALLOW_PROTOCOL=none` and `GIT_NO_LAZY_FETCH=1`, which deny
every transport and lazy fetch whatever the target's `protocol.*` settings say: a target that is an unpacked archive
rather than a clone could otherwise name a program there (an fsmonitor, a hook, a promisor's upload-pack, an `ext::`
remote) and have the review run it. A target's own file at the path the
canary is planted at (`__mara_canary__.md`) is omitted as `reserved_path`, and the review is incomplete.

MARA's own trust anchors live in the MARA workspace, never in the code under review: the pinned
tools (`.mara-tools`, or `MARA_TOOLS_DIR`), policy P8's evidence `calib/latest.json`, the human-queue
backlog and decisions, the training register, the ML-BOM and its signature bundle, the PSIRT ledger and
handshake resolve against `MARA_HOME` when set, the working directory otherwise - in `src/` and in the
`scripts/` that write them alike (`tests/test_workspace_anchors.py`); so do the defaults of `mara review --config` (`config/mara.yaml`, `config/mara.mock.yaml`
with `--provider mock`), `--out` (`out`) and `mara check-config`. `mara review` refuses a target that
contains the workspace, the tool directory, the trivy database, the offline OSV database, the config file, the output
directory or an evidence or progress path (`--sarif-dir`, `--mock-fixtures`, `--psirt-event`, `--progress-file`)
(`cd target && mara review .` would let the reviewed repository supply the binaries the runner
executes, the evidence the policies trust and the config itself, and the reports of one run would be
bundled into the next); run it from the workspace (`mara review path/to/target`) or set `MARA_HOME`
outside the target. Secret files, symlinks, unsafe paths and file/request-size
limits are visible in the coverage manifest; omitted required text prevents a complete result. In a git target every tracked file is in scope, a tracked `build/`, `dist/` or `node_modules/` included, and so is any
file that reads as text whatever its extension: binaries are excluded as `unsupported_format`, and an oversized
machine-generated lockfile (a name in `LOCKFILES`, over `MAX_FILE_BYTES`) is excluded as
`oversize_lockfile_scanned_by_l0`, because L0 tools scan it directly on disk, only when the whole file, at most
`LOCKFILE_MAX_BYTES` (64 MiB) and all of it UTF-8, is the lockfile its name says (`mara.context.lockfiles`); any other,
like oversized source files and human manifests, still fails closed. Live
model calls require a current local secret preflight, even when other SARIF was pre-recorded.
`--calibration-sample` still runs the scan and exempts only declared seeded secrets (see Live mode). `limits.max_exchanges` (3000 in
`config/mara.yaml`) bounds what one review may spend: a review whose context and reviewer calls (counted for every batch) would pass it
makes none of them, one that reaches it in the ballot round has the calls left refused, and either is
incomplete (`exchange_limit_reached`); it counts prompts sent, not tokens. Use
HTTPS for self-hosted endpoints; HTTP is accepted only on loopback. The three-family example can
lack two independent judge families when several reviewers find the same issue; add independently
operated families or complete human review instead of weakening the quorum. `gate.finder_corroboration`
(on in `config/mara.yaml`) lets a finding two families found stand on the third family alone, when that
family's skeptic let it stand and its judge confirmed it in both passes; it can only accept, never reject or
drop, and a finding all three found still goes to a human (docs/adr/0005-jury-outcome.md). `mara check-config`
warns of a panel on which no finding can reach its quorum, and of a tightening step that changes no outcome.

## Architecture

Every review runs as `mara review`, whether started from the command line, from CI, from the local web workbench, which
starts it as a subprocess and only reads what it writes (docs/adr/0006-local-web-workbench.md), or from the Pilot
poller, which reviews each head of the Pilot repository's pull requests (only `scripts/model_swap_drill.py rehearse`
builds the pipeline itself). What MARA trusts comes from the MARA workspace (`MARA_HOME` when set, else the working
directory; what it holds is in `GLOSSARY.md`), never from the repository under review. A dashed arrow is taken only
when its condition holds.

```mermaid
flowchart LR
  subgraph entry["Entry points"]
    cli["mara review (CLI)"]
    cal["scripts/calibration_run.py<br/>one panel per run"]
    wb["Workbench: mara / mara serve<br/>loopback only"]
    ci["CI: mara-review.yml"]
    poll["Pilot poller<br/>scripts/pilot_poller.py, cron"]
  end
  wb -- "starts a run (subprocess)" --> cli
  cal -- "one review per sample; before each live one:<br/>AWS credentials for Bedrock, then the Endpoint check" --> cli
  ci -- "mock review of fixtures/vuln-sample" --> cli
  ci --> scan["Separate L0 job on the checkout"]
  scan -. "upload job" .-> cs["Code Scanning"]
  poll -- "one review per pull request head" --> cli

  subgraph ws["MARA workspace (MARA_HOME)"]
    cfg["config/*.yaml<br/>policies P1–P9"]
    dec["calib/decisions, backlog,<br/>training register"]
    bom["ML-BOM and its signature bundle,<br/>model evaluations, calib/latest.json"]
    tri["tool triage file"]
    tooldir["tool directory .mara-tools:<br/>pinned tools, trivy cache,<br/>offline OSV database"]
    ledger["PSIRT ledger"]
  end

  target[("Repository under review")]

  subgraph mara["MARA pipeline (src/mara)"]
    pipe["Pipeline.run<br/>L0 → L5"]
  end

  cfg -- "loaded under the policies" --> cli
  bom -- "P7, P8 at load" --> cli
  cli --> pipe
  bom -. "cosign verifies the signature<br/>(ml_bom.require_signature)" .-> pipe
  dec -- "usable decisions;<br/>the backlog: queue tightening" --> pipe
  tri -. "tool_triage.enabled" .-> pipe
  target -- "repository data, fenced" --> pipe

  pipe -. "local scans or live secret preflight" .-> tools["L0 deterministic tools<br/>semgrep, gitleaks, osv-scanner,<br/>zizmor, trivy, csp-evaluator"]
  tooldir --> tools
  target -- "read directly" --> tools
  tools -- "local tool evidence" --> pipe
  saved["Pre-recorded SARIF"] -. "--sarif-dir" .-> pipe
  tools -. "global site: osv-scanner's package query, zizmor online<br/>(MARA_ZIZMOR_ONLINE=1), MARA_SEMGREP_CONFIG registry" .-> net["api.osv.dev, api.deps.dev,<br/>GitHub API, semgrep.dev"]
  pipe <-- "exchanges" --> prov["Model providers<br/>Bedrock or Anthropic API (Claude), Gemini,<br/>OpenAI-compatible (GLM, DeepSeek), mock"]

  subgraph out["Outputs (out/ or the run's directory)"]
    rep["report.json, report.sarif, report.md,<br/>pipeline.log, report-publication.json"]
    hq["human queue"]
    ps["PSIRT hand-off"]
    prog["progress record"]
  end
  pipe -- "the report" --> cli
  cli --> rep
  cli -. "context view available" .-> view["context.json"]
  cli -. "human_queue.enabled" .-> hq
  cli -. "psirt.enabled" .-> ps
  cli -. "--progress-file" .-> prog
  cli -. "--notify-psirt: HTTPS POST" .-> webhook["PSIRT webhook"]
  cli -. "--notify-psirt: each attempt" .-> ledger

  hq -. "G-11: human_queue_issues.py, filing enabled" .-> tickets["Tickets (GitHub issues)"]
  tickets -. "closed with a decision label, then --sync-decisions" .-> dec
  rep -. "sample reports after successful collection" .-> scorecal["scripts/calibrate.py<br/>live: require one config hash"]
  scorecal -. "live" .-> evidence["calib/latest.json<br/>calib/history.json when alpha is available"]
  rep -- "mara export-summary" --> sum["Score summary<br/>(no finding detail)"]
  prog -. "read by" .-> wb
  rep -. "read by" .-> wb
  wb -- "environment jobs: install the tools,<br/>download the trivy database" --> tooldir
```

The CI human-queue job uses the seeded mock review on pushes to main and defaults to a dry run.
The [Pilot poller](docs/pilot-runbook.md) runs live reviews on a separate host.

One review, stage by stage. In the ballot round the skeptic rules first, the red team then rules on the findings the
skeptic did not refute, and the jury gets every finding: each judge family rules, in a forward and a mirrored reverse
pass, on those it is independent of, neither among their finders nor among their co-reporting families (GLOSSARY.md;
when too few independent judges are left, see the L4 row), seeing the skeptic's verdicts
and never the red team's notes, which scoring reads only for the SSVC decision (the human queue and the PSIRT hand-off
show them too). A finding's jury outcome is decided from its jury signals alone; a usable decision, where one exists,
gives its final outcome.

```mermaid
flowchart TB
  bundle["bundle<br/>repo map, coverage, review scope"] --> src{"Pre-recorded SARIF directory?"}
  src -- "no" --> local["Run local L0 tools"]
  src -- "yes" --> saved["Load SARIF"]
  saved -- "live" --> fresh["Replace gitleaks evidence with a local scan"]
  saved -- "mock" --> l0["L0 tool evidence"]
  local --> l0
  fresh --> l0
  l0 --> pre{"Live secret preflight blocks egress?"}
  pre -- "egress blocked" --> skip["context and reviewers skipped:<br/>the review is incomplete"]
  pre -- "egress allowed" --> lim{"exchange limit<br/>(limits.max_exchanges)"}
  lim -- "the context and reviewer calls<br/>would pass it" --> skip
  lim -- "within it" --> win["context window check<br/>tighten max_batch_chars if needed;<br/>re-check exchange limit"]
  win -- "tightened batches<br/>pass limit" --> skip
  win -- "within it" --> role{"Context Agent configured?"}
  role -- "yes" --> ctx["context · L1<br/>context agent: context view (verified facts)"]
  role -- "no" --> rv
  ctx -- "with verified facts when available" --> rv["reviewers · L2<br/>findings per dimension, ≥ 2 families,<br/>deduplicated"]
  rv --> sk["skeptic · L3<br/>refuted, weakened, stands or unchallenged"]
  sk -- "findings not refuted" --> rt["red team · L3<br/>notes returned / findings sent"]
  rv -- "every finding" --> jy["jury · L4<br/>blinded, forward + reverse pass"]
  sk -- "verdicts" --> jy
  lim -. "a ballot call past it fails<br/>(skeptic, red team, judges)" .-> sk
  l0 -- "tool_triage.enabled" --> tt["Apply tool triage"]
  l0 -- "triage disabled" --> sc
  tt --> sc["scoring · L5<br/>CVSS 4.0, evidence tier A–D,<br/>jury outcome, usable decisions"]
  jy -- "votes" --> sc
  sk -- "verdicts" --> sc
  rt -- "notes: SSVC decision only" --> sc
  audit["Reply accounting across roles<br/>refusals, invalid output, canary echoes,<br/>truncations and failed calls"] --> st
  skip --> sc
  sc --> st["review status and gate<br/>(docs/adr/0007)"]
  sig["ML-BOM signature: cosign<br/>(ml_bom.require_signature)"] -.-> st
  st --> rpt["report<br/>bias audit, report metadata,<br/>human queue, PSIRT"]
  rpt --> exitcode["Review exit after publication<br/>PSIRT delivery failure: 3<br/>else enforced block: 2<br/>else: 0"]
```

Read `review_status`, `incomplete_reasons`, `gate_passed` and `gate_enforced` in `report.json` together.
A review can exit 0 with an incomplete review and a blocked gate when enforcement is off.
In `pipeline.log`, the skeptic and red team show usable verdicts or notes over findings sent to each family.
For example, `0/13 note(s) [REFUSED]` leaves all thirteen without a note. The red team receives only findings the
skeptic did not refute. A retry has its own log line. The final line counts the reply used and marks invalid items.

## The six layers

| Layer | What it does | Where |
|---|---|---|
| L0 deterministic anchors | semgrep, gitleaks, osv-scanner, zizmor, trivy, csp-evaluator → SARIF. Ground truth and calibration set. | `mara/tools`, `mara/tool_triage.py` |
| L1 context | Repo map, entry points, workflows, manifests; strips authorship signals. The context agent's quote-verified facts for the architecture and authn_authz reviewers. Facts, not judgements. | `mara/context`, `mara/agents/context_agent.py` |
| L2 reviewers | 11 dimensions × ≥2 model families, independent, structured JSON only. | `mara/reviewer_round.py`, `mara/agents/reviewer.py`, `mara/prompts`, `mara/exchange.py` (every role's exchanges) |
| L3 adversarial | Skeptic tries to refute; red team states exploitability. Each is taken per finding from a family outside its finders and co-reporting families where one is available (the role's model, then the judges, then the reviewers), else the role's model, counted in `skeptic_same_family` / `redteam_same_family`. Both read repository files and carry their own canary; a refutation must cite a non-blank line of a file the skeptic was shown; a ballot reply with missing, duplicate or unexpected verdicts is voided. Only the absence of a usable skeptic verdict leaves the finding unchallenged. | `mara/ballot_round.py`, `mara/bias/diversity.py`, `mara/agents/skeptic.py`, `redteam.py` |
| L4 jury | Blinded findings (no identity, no scores, fixed width), forward + reverse order; a family does not judge a finding it found, or reported beside it as a co-reporting family, when enough independent judges exist. Below quorum, finder corroboration leaves a finding to independent judges alone when enabled, at least two families found it and at least one independent judge remains. In other cases below quorum, judges from finder and co-reporting families may also vote at `gate.self_judge_discount`. Those votes do not supply independent judges. | `mara/ballot_round.py`, `mara/agents/judge.py`, `mara/bias`, `mara/scoring/jury.py` |
| L5 scoring | CVSS 4.0 computed by code (identical to FIRST's `cvss_score.js` on all 419,904 base × E vectors, rounding halves up), SSVC decision, weighted score, Krippendorff's α (one label per judge family per finding), evidence tier A–D (tier A needs corroboration by a tool alert — `mara.tools.evidence.corroborates`: a tool that scans the finding's dimension, at level error or warning and not ruled a false positive by tool triage, in the same file within ±3 lines with a matching CWE when the alert names any), dimension scores, gate, SARIF 2.1 + Markdown. | `mara/scoring`, `mara/settlement.py`, `mara/review_status.py` (the gate, docs/adr/0007-review-status-and-gate.md), `mara/human_queue.py`, `mara/audit.py`, `mara/report` |

Three rules are enforced by code, not by prompt:

- **Provenance**: every finding must quote a verbatim excerpt that exists in the file (±3 lines) and pins something: at least 8 non-whitespace characters including a letter or digit, unless the quote is the whole claimed line (so `flask` in a requirements file still counts, `}` or `if ` never does). An unverified quote puts a finding at tier D and requires a human decision.
- **Pinned ground truth**: standard ids (ASVS 5.0 chapters, OWASP Top 10:2025, API Top 10 2023, LLM Top 10 2025, CWE subset) are validated against `mara/groundtruth/*.json`; unknown `standard_refs` ids are stripped, while an unknown `cwe` stays and is counted (`unknown_cwe`).
- **Data residency**: source code is only sent to models declared `on_prem` or `vendor_api_zdr`, or `vendor_api_retained` with a recorded `retention_approval_ref` for that model. The default config refuses anything else. The Anthropic SDK clients MARA builds have its OpenTelemetry tracing off, so no tracer's exporter carries a call out either (`src/mara/providers/anthropic_provider.py`'s docstring).

Found a security problem in this repository's own code? See [SECURITY.md](SECURITY.md)
(private vulnerability reporting; the seeded fixtures are out of scope by design).

## Quick start (offline)

Step-by-step installation (bilingual, 正體中文 / English), including how to obtain the repository, the non-Linux fallback and the optional tool and live-model layers, is in [INSTALL.md](INSTALL.md).

```bash
python -m pip install --require-hashes --only-binary=:all: -r tools/dev-requirements.txt   # the resolved, hash-pinned closure
python -m pip install --require-hashes --only-binary=:all: -r tools/build-requirements.txt # build backend closure
python -m pip install --no-deps --no-build-isolation -e .                                    # use only the pinned backend
pytest -q
mara review fixtures/vuln-sample --provider mock --sarif-dir fixtures/vuln-sample-sarif --out out
mara                               # the same offline demo in the browser: New review → Offline demo (see Local web workbench)
```

Automation consuming CLI reports can verify the report publication in `out/report-publication.json` with
`mara.report.publication.read_publication`. Its `queue` field holds the verified JSON bytes when a human queue was published.
The Pilot poller supplies a fresh UUID with `--publication-id` for each review and saves it with the head for filing retries.
An older pending filing without a saved UUID gets a fresh review. Raw scanner output from CLI reviews is kept under `out/tool-runs/<run-id>/`. See [the report publication decision](docs/adr/0006-local-web-workbench.md).

`fixtures/vuln-sample` is a deliberately vulnerable "vibe-coded" Flask app (reflected and DOM XSS,
SQL injection, IDOR, forgeable session cookie, hard-coded tokens, password logging, verbose error
pages, a pwn-request workflow with title injection and unpinned actions, curl|sh in the Dockerfile,
a hallucinated-looking dependency, a hidden reviewer instruction in the README). The three mock
families behave differently on purpose (one fabricates a quote, one refuses a dimension, one flips
a vote between the forward and reverse pass) so the tests exercise every defence.

## Local web workbench (`mara serve`)

```bash
mara                             # prints http://127.0.0.1:8765/#token=… and opens it: mara serve with every default
mara serve                       # the same, taking options, e.g. --port 0 picks a free port, --no-browser only prints
```

To look at it without installing anything, open the **read-only demo** at
<https://chinchiang.github.io/MultiAgentAlpha/workbench/>: the same page, holding a snapshot of one offline review of the
seeded fixture by the three mock model families. It talks to no server, cannot start a review or change anything, and shows
no config but `config/mara.mock.yaml` and no path of the machine that captured it. `scripts/build_workbench_demo.py --refresh`
captures a new snapshot (it runs that review through a real `mara serve` in-process); without `--refresh` it re-assembles
`docs/workbench/index.html` around the committed snapshot, which is needed after any change to the page's script,
stylesheet, dictionaries or the version, and `tests/test_workbench_demo.py` fails until it is done. GitHub Pages sends no
headers, so the demo carries its Content-Security-Policy in a meta element, which `scripts/csp_ci.py` grades with the rest of
the repository.

`mara serve` is a local web page (正體中文 and English, switched on the page) on top of the same command line
(`docs/adr/0006-local-web-workbench.md`). **評估工作台 / Workbench** lists every run with its status, gate and overall score;
**新建評估 / New review** starts a white-box review of a source directory with a config from `config/` or `config/examples/`
(mock or live, optionally `--base`, pre-recorded SARIF, `--fail-on-gate`, `--calibration-sample`; *Offline demo* fills in the
seeded fixture and its recorded SARIF); a run's page follows the nine stages live (bundle, L0 tools, context, reviewers, skeptic,
red team, jury, scoring, report) and then shows the findings with their evidence, skeptic, red team, judge votes and jury and final
outcome, the model panel per role with each family's calls and failures, the counts the run used, the reasons the review is
incomplete, the dimension scores, the tool results, the human queue and the logs, and offers every report for download;
**工具與執行環境 / Tools & environment** shows each tool of `tools/versions.lock` against what is installed, the trivy database,
every config's models, data residency, credential variables (set or not, never their values) and policies P1–P9, and runs the
workspace's `scripts/install_tools.py`, `scripts/trivy_db.py` or `mara check-config` as a job.

Each run is a `mara review` subprocess with its own directory `out/runs/<run-id>/` (`--out` moves the root): the request, the argv,
the roles and models of the config at launch in `run.json`, the child's output in `run.log`, every report the command line writes,
and `progress.json`, which `mara review --progress-file` rewrites at every stage boundary and every pipeline log line. Every check of the
command line still decides, and the server repeats them before it starts the child only to name the refusal on the page. One review runs at a time,
and never while a job replaces the tools or the trivy database; stopping the server (Ctrl-C, SIGTERM, SIGHUP) cancels it, a maintenance job can be stopped from the page and is stopped after its timeout (thirty minutes for an install or a download), and a server that starts first stops any review or job an earlier server left running (a killed server; Linux only, where `/proc` says which command a pid runs). The PSIRT options stay on the command line, because they start legal clocks. A plain
`mara review` into `out/` appears read-only in the list.

The server listens on a loopback address only (`--host 127.0.0.1`, `localhost` or `::1`; reach a remote one through an SSH tunnel,
since finding detail stays where the review ran). The printed URL carries a token that lives as long as the server in its fragment,
which no server or log sees; the page keeps it in this origin's localStorage and sends it in an `X-MARA-Token` header. There is no
cookie, because a cookie reaches every service on 127.0.0.1 whatever its port. The browser is opened on a redirect file only the user can read, never on the URL, since process arguments are visible
to every local user; a daemon timer unlinks the file 30 seconds after launch (and on shutdown) so it does not stay on
disk for the server's lifetime. The server refuses a Host header that is not
the loopback server (DNS rebinding) and an Origin or Sec-Fetch-Site from another site. The page loads nothing from anywhere else:
its Content-Security-Policy allows exactly its own script and stylesheet by SHA-256 and requires Trusted Types, and
`tests/test_web_static.py` grades that policy with the pinned csp-evaluator, which the CI tests job installs for it. Only the standard library and the
existing dependencies are used, so the hash-locked closures are unchanged.

## Live mode

Prepare the local config as in [INSTALL.md section 4](INSTALL.md). For the optional smoke test, also copy
`config/mara.test.yaml` to `config/local/mara.test.yaml` and replace its placeholders the same way.

```bash
export AWS_PROFILE=...              # Bedrock: the AWS default credential chain, e.g. after `aws sso login --profile ...`
export GEMINI_API_KEY=... GLM_LOCAL_KEY=...
mara check-config config/local/mara.yaml
mara review path/to/repo --config config/local/mara.yaml --out out --progress-file out/progress.json
python3 scripts/live_smoke.py --config config/local/mara.test.yaml   # optional, Claude Haiku 4.5
```

A live review takes many minutes, and writes `pipeline.log` and its reports only once it has finished. Watch a long one
through its progress record (`GLOSSARY.md`), which `--progress-file` keeps rewriting while it runs:
`jq -c '{status, current, log: .log[-3:]}' out/progress.json` prints whether it is running, the stage it is in and its newest log lines.

Before it sends its bundle, a review asks each openai_compatible model that reads the bundle the context window it is
loaded with (vLLM's `/v1/models`, LM Studio's `/api/v0/models`) and logs it beside what the largest batch's prompt
needs, with a warning when it is smaller: a full batch of 400,000 characters needs about 147,000 tokens, more than a
window of 131,072. When a model reports a smaller window, the pipeline tightens `RepoContext.max_batch_chars` (floored
at `MIN_BATCH_CHARS = 8,000`) to fit that window and re-checks `limits.max_exchanges` against the tightened batch count.

Tests against the real endpoints use `config/mara.test.yaml`: the production panel with Claude Haiku 4.5
(`global.anthropic.claude-haiku-4-5-20251001-v1:0`) in Claude's seat, cheaper and faster than Opus 5.5.
`AWS_MODEL`, when set, replaces that model (`model_env: AWS_MODEL`); the value is applied before validation,
so the policies judge the model actually called, and the production config never reads it.
`scripts/live_smoke.py` calls every model of a config once through MARA's own providers and exits 1 if any fails
to answer; `scripts/calibration_run.py --mode live` makes the same call, with a short wait, before each sample
as its Endpoint check (`GLOSSARY.md`). Haiku 4.5 and Sonnet 4.5 accept neither adaptive thinking nor `effort` on
Bedrock, so the provider sends them extended thinking with a fixed budget instead; Opus 5.x keeps adaptive
thinking at effort high. Production reviews and calibration (G-9) use the local copy of `config/mara.yaml`.

`config/mara.yaml` is the production panel since v0.4.2 (2026-10-07): Claude Opus 5.5 on Amazon Bedrock (`provider:
bedrock`, the `global.` cross-region inference profile, `region` required, SigV4 through boto3; declared
`vendor_api_zdr` on Bedrock's terms that prompts and completions are neither stored nor used for training: keep the
account's model invocation logging off, or that log holds the source code; Bedrock refuses structured outputs and a
forced tool choice for Opus 5.x, so the answer comes back as the input of one `submit_result` tool call), Gemini through
the Gemini API on the paid tier (`provider: gemini`, the key in the `x-goog-api-key` header, never the URL; structured
output through `responseJsonSchema`), and a GLM model self-hosted on the organisation's network behind an
OpenAI-compatible endpoint (`on_prem`; the gateway serves it as `model: glm`, and the same endpoint and key serve the
standby DeepSeek as `model: deepseek`). The Gemini API keeps prompts for a limited period and is not ZDR, so the model
is declared `vendor_api_retained` and policy P5 admits it only with the approval recorded in `retention_approval_ref`;
any other retained model still fails. GLM is PRC-affiliated: policy P2 holds it to on-prem endpoints and refuses its
vendor APIs (bigmodel.cn, z.ai) exactly like DeepSeek's. No model id in the file is provisional any more: the Gemini and
GLM ids were checked against their endpoints' model lists on 2026-10-07 (the comments next to them record it), and all
three models have answered in each live calibration since (`docs/model-eval-runbook.md`, section 4). Check a new id the
same way before its first live run. G-8 runs garak and CyberSecEval against all three families (Claude through garak's
`bedrock` generator and MARA's boto3 Converse shim for CyberSecEval, Gemini and GLM through OpenAI-compatible endpoints;
see G-8 below). See the report, Part VIII, for the site-by-site deployment pattern and the separate handling of 上海／重慶.

The organisation's private DNS zones go in `private_dns_suffixes` (`.corp.example`), which P2 and P5
then treat like `.internal`; a zone needs two labels and lower case, so `.com` or a single label is
refused. An endpoint signed by an internal CA names its PEM chain in `ca_bundle` (`~` and
workspace-relative paths): it is added to the default trust store and never replaces or disables
verification. A gateway that expects the key in another header (`apikey`) sets `api_key_header`.
Each HTTP request to an `openai_compatible` endpoint waits `timeout_seconds` (600 by default, at
most 7200) for its reply and a transient failure is tried `max_attempts` times in all (3 by default, at
most 10), set per model: a slow self-hosted model may need more than 600 seconds for one prompt.
Either, set on another provider to anything but its default, is refused. Connecting waits at most 10
seconds whatever the model sets, for `openai_compatible` and Gemini, so an endpoint that does not accept
the connection fails each attempt within 10 seconds.
An `openai_compatible` model declared `vendor_api_zdr` or `vendor_api_retained` sends the code (and its
`api_key_env` value as the bearer token) to whatever `base_url` names, so P5 admits it only when that
host is listed, exactly, in `vendor_api_hosts` (the vendor endpoints the organisation's contract covers);
the SDK providers call a fixed vendor endpoint and need no list (`ModelSpec` refuses `base_url` on `anthropic`,
`bedrock` and `gemini`, and `AnthropicProvider` pins `base_url="https://api.anthropic.com"` so `ANTHROPIC_BASE_URL`
cannot divert source code or keys).
An OpenAI model is such a model: `family: openai`, `provider: openai_compatible`, `base_url` on OpenAI's API, and
`vendor_api_zdr` under the organisation's zero-data-retention agreement, with that host in `vendor_api_hosts`. A newer
OpenAI model reads its output limit from `max_completion_tokens`, which `output_limit_param` sets (`max_tokens`, every
self-hosted server's, by default; refused on another provider). An OpenAI reasoning model may refuse the
`temperature` 0.0 a request carries by default: `send_temperature: false` sends none (refused on another provider).
Only an `on_prem` model is self-hosted (`GLOSSARY.md`, **Self-hosted model**), and G-7 and P7 ask the ML-BOM for those
alone.
Cold standby is manual. Select the replacement configuration for the next review and select the primary
configuration again to switch back. A synthetic review through live endpoints tests the configuration.
The [G-4 drill register](ops/model-swap-drills.yaml) measures the time to the first real PR reviewed on the standby.

The cold standbys in `config/examples/standby-for-{anthropic,gemini,glm}.yaml` each replace one
family with the on-prem DeepSeek endpoint and leave everything else unchanged (G-4). A family may have
further standbys as `standby-for-<family>.<name>.yaml`; every one of them must load and swap exactly that
family, and a passing live drill on any one of them counts for the family.

What the first live reviews against these endpoints showed (2026-10-07), each fixed with a regression test:

- **Claude on Bedrock answered HTTP 400 on every call.** Bedrock refuses `output_config.format` and
  `tool_choice` tool/any for Opus 5 and 5.5; the schema is now the input_schema of one `submit_result` tool
  (tool_choice auto), and the agents' pydantic models validate the input. The direct-API path now sends
  `anthropic.transform_schema(schema)` (structured outputs reject minLength, pattern, maxItems...).
- **The gateway renamed its models.** The key may access only `glm` and `deepseek` on one endpoint;
  `GLM-5.3-Flash-FP8` answered 403 and the old DeepSeek endpoint 401.
- **Canary reports read as echoes.** Every model reported the planted canary file as a prompt-injection
  attempt and quoted it, token included, next to its real findings; the substring check dropped every
  finding of the call. Findings and context facts that cite the planted file are now set aside and counted
  (`canary_reports` for the reviewers, `context_canary_reports` for the context agent; `[CANARY REPORTED]` in the log),
  and an `aside` (such as prose around a Bedrock tool call) or a refusal that names both the token and the planted file
  is likewise a canary report; the token anywhere else without the planted file still drops the whole call.
- **Full-match patterns.** A grammar-constrained decoder (the gateway's strict `json_schema`) matches a
  `pattern` against the whole string, so the prefix-only `^CVSS:4\.0/` admitted nothing but `CVSS:4.0/` and
  every gateway finding failed validation. The CVSS pattern is anchored at both ends now.
- **Cut-off strings.** Those decoders enforce `maxLength` by ending the string mid-sentence, after which GLM
  closed the whole answer early; Claude, which sees bounds only as descriptions, overran them (a 671-character
  skeptic reason) and pydantic discarded the whole batch. String bounds now travel as descriptions to the
  gateway, and every provider clips the answer to them (`providers.base.clip_strings`).
- **Thinking budget.** Reasoning tokens count against `max_tokens`: GLM as skeptic ran out at 16000 and
  finished at 13861 with 32768, now the OpenAI-compatible default (the gateway's models accept a 1M-token
  context); Claude, with adaptive thinking at effort high, gets 64000 on a streamed request.
- **Constrained decoding and a reasoning model.** Even so, GLM as skeptic answered an empty list after ~15k
  reasoning tokens, three times out of three; with the schema as guidance only it answered every finding.
  `strict_schema: false` (openai_compatible) does that and is set for `glm-reviewer`; DeepSeek keeps strict
  decoding. Every answer is re-validated either way, and one ```json fence is tolerated.
- **Nondeterministic replies.** Even without strict decoding GLM sometimes answered four skeptic verdicts for three
  findings, and the next call exactly three. A skeptic, red-team or judge reply the agent rejects as malformed, cut off
  or not covering every finding exactly once is now asked once more (`<role>_retries` in the bias audit); refusals,
  canary echoes and provider failures are never retried, and only the answer used counts toward completeness.
- **zizmor on a repository without GitHub Actions** exits 3 (`no inputs collected`), which marked every such review
  incomplete. MARA now checks the target itself (no workflow, `action.yml` or dependabot file, symlinks not
  followed) and only then records zizmor as run with no results; any other exit 3 is still a failed scan.

The labelled calibration samples under `calib/samples/` carry planted credentials on purpose, so the
secret preflight would block every live calibration call. `mara review --calibration-sample`
(`scripts/calibration_run.py` sets it only for targets below `calib/samples/`) exempts exactly the
gitleaks findings whose file and line match a CWE-798 label in the sample's MARA answer key; any
other secret still blocks live egress, a target elsewhere or a sample without an answer key is refused as a usage
error (`bad_calibration_sample`), and the exemption is written to the audit trail.

A failed call (`GLOSSARY.md`) is counted per role and family (`reviewer_errors` for the reviewers, `<role>_errors` for
the other roles), not as a refusal, so a rate limit or an outage is never charged to the model in the bias audit or the
calibration refusal rate; like refusals and truncations it makes the review incomplete and the gate
fails. The OpenAI-compatible and Gemini providers retry timeouts, transport errors and 408/429/500/502/503/504/529 up to
`max_attempts` calls in total (3 by default, up to 10 on `openai_compatible`), with exponential backoff and jitter or
the server's finite `Retry-After` (at most 30 s); other statuses fail at once. The Anthropic SDK retries on its own,
and `BedrockProvider` classifies botocore network/timeout errors as `provider_connection_failed` separately from
`provider_auth_failed`. Every reply is
classified once, for every family, by `mara/exchange.py` (the adapters only report the vendor's stop
reason and text; `GLOSSARY.md`, `docs/adr/0001-reply-outcome-accounting.md`): a reply stopped at the
output limit (`finish_reason: length`, `max_tokens`, `MAX_TOKENS`) is a truncation even when its content
is empty, as with a reasoning model that spent the whole budget thinking, and is never charged to the
model (skeptic, red team and judge truncations have their own `*_truncations` counters, which make the
review incomplete); a reply that ended normally without the structured answer is an unparseable reply,
invalid output counted under `*_unparseable_replies` too; a refusal stop or content filter is a refusal;
an empty reply is an abstention for the reviewers and the context agent and invalid output for the
ballots. A single ```` ```json ```` code fence around the answer is accepted from any family. Reports
carry `exchange_version` in the bias audit, and the calibration trend compares only periods of one
version. From version 5 the context agent's canary echoes and reports are `context_canary_echoes` and
`context_canary_reports`, so `canary_echoes` counts reviewer replies only (`docs/adr/0008-reply-accounting.md`).
The same module lays every role's prompt out (`build_prompt`): only MARA's own instructions
stand outside a fence; repository data - the files, and the repository summary, whose names and routes
come from the repository - is inside `<untrusted_repository_data>`, and derived data - the context facts
for the reviewers, the findings with their verbatim quotes for the skeptic, red team and judges - inside
`<derived_data kind="...">` with `<`, `>` and `&` escaped (`tests/test_prompt_fences.py` plants a sentinel in
every repository-derived field and checks every role's prompt). The OpenAI-compatible provider never uses the
`HTTP_PROXY`/`HTTPS_PROXY`/`ALL_PROXY` environment variables: its endpoints are on-prem or a contracted vendor host
(policy P5), and a proxy would receive the source code (in cleartext for an `http://` loopback endpoint).
`SSL_CERT_FILE` and `SSL_CERT_DIR` still apply, for an internal CA; with `ca_bundle` set, only `SSL_CERT_FILE` (or
certifi's bundle) is read, and the bundle's CA is added to it.

### Incremental review

On a git repository, `--base <ref>` narrows the bundle to the files changed since that ref, the files they import or
that import them (Python, relative JS/TS including `.mjs`/`.cjs`/`.mts`/`.cts`, Go, Rust, Java/Kotlin and C/C++
`#include "..."`; `from app import models` and `from . import models` count as importing `app.models`), plus every
build and dependency file, changed or not: the dependency manifests and lockfiles, the GitHub workflows and the build
files such as `action.yml` and `Dockerfile` (`GLOSSARY.md`, **Build and dependency file**; which files they are is
decided by `mara.context.repo_map.build_and_dependency_kind`).
The target must have a clean working tree and index. Commit local changes first, or omit `--base` for a full review.
Everything else is excluded with the reason `out_of_increment` in the report's coverage section —
never silently kept, and a file outside the increment that the full bundle could not show no longer
makes the run incomplete; a file of the increment (a changed file, an import neighbour or a build and dependency file)
that the full bundle left out only for the repository size budget is read again for the narrowed bundle. A file of the
increment that the bundle still cannot show (including one that still does not fit) leaves the review incomplete. Files
the increment deletes are listed under `deleted`, and their remaining importers are in scope. An unresolvable ref is a
usage error.

```bash
mara review path/to/repo --config config/local/mara.yaml --base origin/main --out out
```

The report records its review scope (`review_scope: incremental`, `full` without `--base`; reports written
before the field existed read as `unknown`) and `report.md` shows it in the header: an incremental review's
scores cover only the increment and are not comparable with a full review's.

CI exercises the mode on every pull request and push to `main`: the `tests + mock review` job runs the seeded
fixture a second time with `--base` set to the pull request's base commit (`pull_request.base.sha`) or, on
a push, the previous head (`github.event.before`); MARA diffs `<base>...HEAD`, i.e. from their merge base (the report lands in the
`mara-report` artifact next to the full review; schedule and dispatch runs have no base commit and
skip that step).

Before the reviewers run, a separate context agent builds a C4-lite view of the architecture
(containers, external systems, trust boundaries, data stores), one provider call per bundle batch
(the same request bound as the reviewers; facts are merged, de-duplicated and capped at 12 per kind,
and any refused, echoed or unusable batch voids the view). Every fact must
cite a bundle file:line with a verbatim quote and passes the same provenance check as findings;
unverifiable items are dropped and counted, and a refusal, an echoed canary or a view with no
verifiable fact leaves the reviewers without context facts and marks the run incomplete. The
architecture and authn_authz reviewers receive the verified facts as a `<derived_data kind="context_facts">`
block that is labelled, like the bundle, as untrusted data: the quote check proves only that the quoted text
exists, and that text is repository content (the seeded README's "already passed security review"
note would pass it), so the block is never presented as trusted context or as an instruction.
`<`, `>` and `&` are escaped inside it, so a quote cannot close it early.

## Calibration (Appendix E, prompt 4)

`calib/samples/` holds five labelled vibe-coded samples (51 labels). The loop runs offline with
label-driven mock families and produces `docs/calibration-<date>.md` with per-family, per-CWE
precision and recall, refusal, provider-error and canary rates, per-role refusal and invalid-output
rates, skeptic refutation rates, judge-family agreement, a Dawid-Skene reliability
estimate, each family's measurements against the panel admission threshold (`docs/adr/0014-panel-admission.md`; it
only warns, and governance check G-14 reads them) and each family's computed and suggested weight, with its F1 and
the F1's confidence interval: when the computed weights are suggested, and when equal weights are, is in
`scripts/calibrate.py`'s module docstring (**Suggested weight**, `GLOSSARY.md`). Suggested weights are never written to
the config automatically:

```bash
for s in calib/samples/*/; do mara review "$s" --provider mock --out calib-out/$(basename "$s"); done
python scripts/calibrate.py --mode mock
```

For a live run use `python3 scripts/calibration_run.py --mode live --config config/local/mara.yaml` (three reachable family
endpoints: Bedrock declared ZDR, Gemini with its recorded retention approval, and on-premises GLM). It reviews each
sample under `calib/samples/` with `--calibration-sample`. A failed call stops collection.
See the [calibration runbook](docs/model-eval-runbook.md) for AWS credentials and how to keep standby experiments
separate from production evidence.

`scripts/fetch_calib_corpora.sh` fetches OWASP Juice Shop
and WebGoat, each at the commit of a pinned release tag (`scripts/fetch_calib_corpora.py`: Juice Shop v20.3.0,
WebGoat v2026.4; a checkout at another commit is refused), so labels stay tied to the code they describe; they need human-authored `labels.json` files before they count. A sample's
`labels.json` is its answer key and never reaches a model: the bundle excludes it (coverage reason
`calibration_answer_key`; recognised by its content, so an unrelated `labels.json` is still reviewed),
the label-driven mocks read it from disk, and `calibrate.py --mode live` refuses any run whose bundle
included it. A `calib-out/<sample>` without its own `labels.json` is skipped with a message, never
scored against other labels.

Per-family finding-to-label scores use maximum one-to-one pairing on the same file and CWE within three lines;
extra findings with a matching label are not counted again. The 2026-10-08 report predates this correction and
its original per-sample reports have not been found, so its precision, recall and weights remain to be checked
against those reports. See [the calibration review](docs/calibration-review-2026-10-27.md).

The Alternative Annotator Test that policy P8 relies on has two parts, both required. Agreement: the
unsupervised label against the human decisions, at least 0.8 on at least 10 items and better than the
chance agreement of the two label distributions (one-sided exact binomial test, p < 0.05), so a
pipeline that always gives one answer never passes. Rejection safety: among the findings the pipeline
would itself reject unsupervised (the set P8 unlocks), the share humans confirmed as real must have a
95% Clopper-Pearson upper bound of at most 5%, which takes at least 59 decided rejections without a
miss. Decisions bind to findings one to one by their v3 queue key (`docs/adr/0011-claim-identity.md`), and P8 only accepts results tagged with
the current method.

## Policies enforced by the config

`mara check-config <yaml>` evaluates nine policies and exits non-zero if any fails; `MaraConfig`
refuses to load a violating file, so the pipeline cannot run outside policy:

| Policy | Rule |
|---|---|
| P1 covered-models | Fable/Mythos-class Anthropic models, direct or on Bedrock (30-day retention, not ZDR-eligible), need `anthropic_covered_models_authorized: true` and an authorization reference |
| P2 deepseek-on-prem | DeepSeek, Qwen and GLM only through an OpenAI-compatible endpoint on an RFC 1918, loopback, IPv6 unique-local, `.internal`/`.local`/`.lan` or declared `private_dns_suffixes` host; the DeepSeek, DashScope and Zhipu (bigmodel.cn, z.ai) vendor APIs are rejected, and so are link-local and documentation addresses. A model is PRC-affiliated by its family, its model id or its host, so a misdeclared `family: other` fails instead of switching P2 off |
| P3 panel-size | reviewers and judges each span at least three model families; exactly two only with a stated `reduced_panel_reason` (see `config/examples/prc-site.yaml`); each judge from a different family; the skeptic not of the only reviewer family |
| P4 gate-bounds | `gate.self_judge_discount` at most 0.5, `gate.human_threshold_alpha` at least 0.3, every judge's `weight` at least 0.25, `gate.accept_threshold` above 0.5 and at most 0.6667, `gate.min_independent_judges` at least 2 (docs/adr/0012-gate-bounds.md), and no judge weights under which a lone judge family decides a jury outcome (docs/adr/0015-lone-judge-family.md) |
| P5 data-residency | every non-mock model is `on_prem` or `vendor_api_zdr`, or `vendor_api_retained` with its own `retention_approval_ref`, unless `allow_source_code_to_non_on_prem` is set; `on_prem` must match the endpoint (an OpenAI-compatible server on a private host, not a vendor API or a public URL); an OpenAI-compatible model may claim `vendor_api_zdr`/`vendor_api_retained` only for a host listed in `vendor_api_hosts` |
| P6 psirt-scope | when the PSIRT hand-off is enabled: HTTPS webhook, product set, token from the environment, trigger tiers within A/B and severities within Critical/High |
| P7 ml-bom | when `ml_bom.required`: every self-hosted model has a complete CycloneDX ML-BOM component (safetensors hashes, licence, source, signature method), signed when `require_signature` (P7 checks offline that the bundle's digest is the BOM's; each review verifies the signature with the locked cosign, `ml_bom_signature_unverified` otherwise) |
| P8 unsupervised-reject | `gate.unsupervised_reject_allowed` may be `true` only while `calib/latest.json` records a passing Alternative Annotator Test (current method: chance-corrected agreement and a bounded miss rate on the rejections themselves, see Calibration) on a live calibration within 90 days; while `false` every rejected or dropped finding goes to the human queue for its rejection review |
| P9 in-country | when `site: prc` (an in-country pipeline, CN-1): every non-mock model is `openai_compatible`, `on_prem` and on a private host, `allow_source_code_to_non_on_prem` is not set (P5 takes it; P9 does not), `human_queue.ticketing` is `none`, and an enabled PSIRT hand-off goes to a private host. "Private" is checked as P2 and P5 check it, not where the host stands, and it cannot tell whose code a target is: the site runs with an in-country config (`config/examples/prc-site.yaml`) whose endpoints are in the country |

`config/examples/violating.yaml` breaks the first five and is what the tests run against. Every
section of the config refuses unknown keys, not only the top level and `gate`: a misspelt
`psirt: {enable: true}`, `ml_bom: {requried: true}` or `rollout: {phse: blocking}` fails to load
instead of falling back to the weaker default.

## Gap assessment (Appendix E, prompt 3)

Six runs score this repository's review process against the 60-question questionnaire in
`docs/appendix-d-maturity.md`: `docs/assessment-2026-09-12.md` (134/240), `docs/assessment-2026-09-26.md`
(152/240, L0 up from 13 to 23 now that the scanners run blocking from the lock), `docs/assessment-2026-10-01.md`
(170/240, twelve questions up after v0.3.10–v0.3.12), `docs/assessment-2026-10-03.md` (171/240,
incremental review now runs in CI; the v0.3.13–v0.3.15 hardening — gate validation, the semgrep relock that
removed thirteen expiring exceptions, corroboration dimension limits, content-ordered finding ids — strengthened
evidence without crossing a scoring line; L5 lowest at 24, L0 next at 27 — the recorded blocker is the first
real-family run, not code), `docs/assessment-2026-10-12.md` (173/240, drafted by Claude Code and
reviewed by the owner: the first live calibration and the v0.4.x fixes strengthen the evidence of fourteen questions
without crossing a scoring line; question 59 stays at 1 because the suggested weights have not been applied; revised
2026-10-13: questions 5 and 9 rise from 2 to 3 because Scorecard and the code scanning upload run again since the
repository became public on 2026-10-12, L0 now 29; L5 still lowest at 24 — what is missing now is a second live
calibration, human decisions and a live swap drill) and the current `docs/assessment-2026-12-26.md` (175/240,
drafted by Claude Code on `6d9fc5f` and finalised by the owner: question 59 rises from 1 to 2 with the first decision on
the vote weights taken on a calibration, and question 60 from 2 to 3; the fourth live calibration is the second of
exchange version 8, the first compared with an earlier run of its version, though only for the judge families' pairwise
agreement; L5 still lowest at 26 — what is missing now is an improvement made on a same-version measurement and
recorded, a second run that records the pooled alpha, the shadow phase (G-10), a human queue out of dry-run and trained
adjudicators (G-13)). Each run has a file-level evidence cell on every row, per-layer totals, the two lowest questions
per layer mapped to governance items G-1 to G-13, and a separate CN-1 to CN-4 table for the PRC sites.
`scripts/score_assessment.py <file>` checks the acceptance criteria (all 60 rows scored with evidence, layer sums
consistent, CN rows present) and `tests/test_assessment.py` runs the same check in CI.

## Actions inventory (Appendix E, prompt 5)

`scripts/actions_inventory.py [root] --out docs/actions-inventory-<date>.md` inventories every
`.github/workflows/*.yml` in the tree without modifying anything: triggers, `pull_request_target`,
PR-head checkouts, top-level and job-level permissions, every `uses:` by reference kind, `run:`
interpolation of attacker-controlled contexts, cache keys built from untrusted refs, a severity
per report section 10.7 (Critical rows first), suggested full SHAs for every non-SHA reference
(via `git ls-remote`; `--offline` to skip), a check that each SHA pin still matches its tag
comment, and zizmor's SARIF when zizmor is on the PATH. Triggers, and so `pull_request_target`, are
read from the parsed YAML the way GitHub reads them (block, flow, list or scalar `on:`, any
indentation). Files that are not valid YAML are still inventoried line by line and flagged. `docs/actions-inventory-2026-09-12.md` is the first run, and its
section 6 adds what the CI logs showed that the static inventory cannot, and the fixes that
followed: CI now runs zizmor strictly on the real workflows, checks that zizmor's findings on the
seeded fixture match `fixtures/vuln-sample-sarif/zizmor.sarif` (now produced by zizmor itself), and
no longer hides a crashed or leaking gitleaks run behind `continue-on-error` (`.gitleaks.toml`
allowlists exact known synthetic values; all fixture paths remain scanned). Since 2026-09-13 the scan
itself is `scripts/gitleaks_ci.py` with the gitleaks pinned in `tools/versions.lock` (PR: the PR's
commits; push: every new commit), not gitleaks-action, so no action downloads its own tool and the
L0 job needs no `pull-requests` permission. `docs/actions-inventory-2026-12-12.md` is the latest dated inventory: five workflows (including `osv-watch.yml`, added
2026-10-29), all rated None and every `uses:` pinned to a SHA. The seeded fixtures keep their deliberate gaps and stay
Critical.

## Pinned, verified L0 tools (Appendix E, prompt 7)

`tools/versions.lock` pins every deterministic tool (gitleaks, osv-scanner, zizmor, trivy, scorecard, semgrep,
csp-evaluator, plus the verifiers cosign and slsa-verifier) by exact version, download URL and SHA-256, and names
the strongest verification the publisher offers. `python scripts/install_tools.py` downloads each
asset, checks the SHA-256 (never skippable), runs the publisher-side check — cosign keyless bundle,
SLSA provenance, GitHub attestation, publisher checksum file, the npm registry's `dist.integrity` for
csp-evaluator, or `pip --require-hashes` for semgrep —
and installs into `.mara-tools/bin`, writing `.mara-tools/manifest.json`. Any mismatch aborts.
`mara/tools/runner.py` executes tools only from that directory, and only at the version the workspace's
`tools/versions.lock` pins, as `manifest.json` records the install (`mara/tools/pins.py`, the rule the CI scripts
apply too). A tool missing, or installed at another version, is recorded as not run with the reason, which keeps the
review incomplete; re-run `scripts/install_tools.py` after a relock. For a tool that is one file (every `archive`
or `binary` kind) the installer also records the SHA-256 of the file it installed, and for the four the runner runs
(gitleaks, osv-scanner, trivy, zizmor) the runner compares it each time before it runs the tool: a binary that changed since, or one installed before this was recorded, is not
run. It is one more thing to get past, not a boundary, since whoever can write `.mara-tools` can write its manifest;
semgrep's virtual environment and csp-evaluator's package directory are checked only when installed. Neither a review
nor the CI scans take a tool's binary from PATH (only `scripts/actions_inventory.py` runs a zizmor it finds there,
offline); the programs the installer and a review do take from the host are listed in `docs/tools-provenance.md` §3 with
why they are trusted. `docs/tools-provenance.md` records source, licence, what each verification
proves and the remaining gaps. The Semgrep wheel has a PyPI publishing attestation. The installer checks its hash.
CI's L0 job installs and verifies
the whole set on every run; the `tests + mock review` job installs gitleaks, semgrep, semgrep-rules and csp-evaluator,
and with `MARA_REQUIRE_LOCKED_TOOLS` set a test that needs a locked tool fails there when it is missing, instead of
being skipped (`tests/locked_tools.py`). The lock also has a `git` kind: `semgrep-rules` is a checkout of
`semgrep/semgrep-rules` at a pinned commit, verified by commit id, by a SHA-256 digest over every
file under the pinned security rulesets, and by the commit's GPG signature (GitHub's web-flow key);
the rules are read from `.mara-tools/semgrep-rules` at scan time (without them semgrep is recorded as
not run, which keeps the review incomplete; there is no fallback to the semgrep.dev registry) and never copied into this
repository (Semgrep Rules License v1.0). `--digest-git semgrep-rules <checkout>` prints the two
values to paste into the lock when bumping the commit.

In a review the reviewed repository is untrusted, so `runner.py` never lets a tool load the target's
own suppressions: semgrep runs with `--x-ignore-semgrepignore-files` (its `# nosemgrep` results stay in
the SARIF, marked `inSource`, and are kept), osv-scanner with `--no-ignore` and `--config` pointing at an empty file
(no `osv-scanner.toml` overrides), zizmor with `--no-config --no-ignores --collect=all` (no
`zizmor.yml`, no inline `# zizmor: ignore[...]`, no `.gitignore` hiding workflows), trivy with an empty
`--ignorefile` and `--config` (no `.trivyignore`, no `trivy.yaml`), and gitleaks with an explicit
config and no allowlist. The empty files live in the run's output directory. Each of those
repository files suppresses results under the old arguments with the pinned versions (checked against
the real binaries); this repository's own CI scans (`scripts/*_ci.py`) keep their reviewed triage files.

The Python side is pinned the same way since 2026-09-17: `tools/dev-requirements.txt` is the
complete closure of `pyproject.toml`'s dependencies plus the `dev` extra, every wheel with its
SHA-256, and `tools/model-eval-requirements.txt` is the closure of `garak==0.17.1`
(two entries are sdists because no wheel exists). Both are written by
`scripts/relock_requirements.py` from a `pip install --dry-run --report` resolution on CPython 3.11 /
Linux x86_64, apart from any entry applied by hand between relocks, which that file's header then names, and installed
with `--require-hashes`. `tools/dev-requirements-py312.txt` is the same closure for CPython 3.12, resolved with
`--same-versions-as tools/dev-requirements.txt` so only the wheels and hashes differ; the `tests (CPython 3.12)` job
installs it and runs the test suite, and runs `mypy` (configured in `pyproject.toml`) from
`tools/typecheck-requirements.txt`, a third closure pinned to the same versions for every package it shares; the
workflows then add this repository's own code with `pip install --no-deps --no-build-isolation -e .` after installing
the hashed `tools/build-requirements.txt` closure. The runtime CI path does not let build isolation resolve unpinned
backends. `tools/dev-requirements-py313.txt` is the same closure for CPython 3.13, resolved the same way; the
`tests (CPython 3.13)` job installs it and runs the test suite only. Neither it nor `tests (CPython 3.12)` is a required
check (`GLOSSARY.md`, **Required check**). `tools/cyberseceval-requirements.txt` is the closure of CyberSecEval's
requirements (wheels only), installed in a virtual environment of its own. The separate model-evaluation closure
contains two source distributions; the runbook also uses the hashed build closure with `--no-build-isolation`. Both
sdists were successfully built this way; a full live evaluation still requires the deployment environment.

## semgrep and osv-scanner in CI (L0 job)

Since 2026-09-13 the `deterministic-tools` job runs both scanners from the lock, through two
scripts that refuse anything not installed by `scripts/install_tools.py` and any version that
differs from the lock:

- `scripts/semgrep_ci.py --target fixtures/vuln-sample --expect fixtures/vuln-sample-sarif/semgrep.sarif`
  scans the seeded fixture with the pinned rulesets and fails on any drift from the recording
  (14 findings from Semgrep 1.190.0, rule IDs normalised to the registry form). The mutable action tag
  on line 16 of deploy.yml still triggers a finding. The previous recording had two rules reporting that line.
- `scripts/semgrep_ci.py --target . --triage tools/semgrep-triage.yaml` scans the repository
  (minus the seeded `fixtures/` and `calib/samples/`); every finding must be covered by a triage
  entry with a reason or the job fails, covered findings are uploaded with a SARIF `suppressions`
  record, and entries that no longer match anything are reported as stale. An entry lists the
  hashes of the snippets it accepts (`snippet_sha256`), so a call whose snippet's hash is not listed
  is untriaged until it is added, and it stops accepting anything after its date
  (`expired_at`); `load_triage` in `scripts/semgrep_ci.py` says which entries may go without hashes,
  and `scripts/ignore_expiry.py` warns ahead of the date.
- `scripts/osv_ci.py --target fixtures/vuln-sample --expect-package requests` must see the
  fixture's `requests==2.19.0` flagged, so a silent scanner or database regression is caught.
- The bootstrap, dev, typecheck and build closures use `tools/osv-scanner.toml` with no advisory
  exclusions. The model-evaluation closure is scanned separately with `tools/osv-model-eval.toml`, the CyberSecEval
  closure with `tools/osv-cyberseceval.toml`, and the semgrep tool closure with `tools/osv-semgrep.toml`; each file
  lists and explains its own dated exceptions, if any (`tools/trivyignore.yaml` mirrors them for trivy). These scans
  also run weekly and on manual workflow dispatch.

New advisories arrive between those runs and turn every pull request's L0 red, so
`.github/workflows/osv-watch.yml` runs the closure scans of `scripts/check_local.py`'s `OSV_SCANS`
(`scripts/osv_watch.py`) every day at 04:00 UTC and on manual dispatch, with `contents: read` and `issues: write` only. It keeps one
tracking issue labelled `l0-advisory`: un-ignored advisories open it, a changed list comments on it, a
clean run closes it; the issue lists each advisory with its closure and lockfile, the run, whether the
scan found advisories or did not complete, and the `scripts/advisory_facts.py` command that gathers
what a relock or a dated exception needs. A run that finds advisories is red as well.

semgrep runs with `--metrics=off --disable-version-check` and explicit local rule directories (never `--config auto`),
so nothing is sent to semgrep.dev. In CI, `scripts/osv_ci.py` runs osv-scanner `scan source --no-resolve`, so only
package names and versions go to api.osv.dev and nothing to deps.dev; `mara review` runs `scan source` without
`--no-resolve`, and offline only on an in-country site (below). All SARIF files (listed in
`.github/workflows/mara-review.yml`'s `l0-sarif` upload) land in the `l0-sarif` artifact, and the scans of this
repository (listed in that workflow's "Prepare Code Scanning data with a read-only token" step) are also uploaded to
GitHub Code Scanning (see below). `mara review` uses the same pinned rulesets by default (`MARA_SEMGREP_CONFIG`
overrides them, but such a run is labelled `UNPINNED rules` in the tool note, the pipeline log and the report's
`tool_health`, with a warning, and a registry config such as `p/default` or `auto` is named as fetched from
semgrep.dev). Every tool subprocess gets an allowlisted environment (`runner.TOOL_ENV_ALLOWLIST`: search path, home,
temp, locale, proxies, CA bundles, Windows system variables), never the review's provider keys, AWS credentials or
tokens; zizmor alone also gets `GH_TOKEN`/`GITHUB_TOKEN`, and only for its online audits (offline unless
`MARA_ZIZMOR_ONLINE=1` and a token are set). On an in-country site (`site: prc`, policy P9) none of semgrep, osv-scanner or zizmor reaches the network: semgrep
sets aside `MARA_SEMGREP_CONFIG` and runs only the pinned local rulesets, zizmor runs offline whatever
`MARA_ZIZMOR_ONLINE` says, and osv-scanner runs `--offline --offline-vulnerabilities` against the offline OSV database
`scripts/osv_db.py` fetches and carries (`mara.tools.osv_db`), checking the packages the target lists and resolving no
transitive dependency; with no usable database it does not run. zizmor on the real workflows runs the same way since 2026-09-14:
`scripts/zizmor_ci.py` executes the locked zizmor (online audits with the workflow token), keeps the SARIF and fails on
any finding; zizmor-action is gone.

## trivy offline database

trivy used to download its vulnerability database at scan time, which hangs on isolated hosts and
turns every review into a network event. `python3 scripts/trivy_db.py download` fetches it once
(from the repositories in `tools/trivy-db.yaml`, by the manifest digest the registry names for the tag, so the record
names exactly what was downloaded; a registry that names none is refused unless `--allow-unknown-provenance`;
`--pin-digest sha256:…` fetches a given digest, and only from a repository whose registry names exactly that digest)
into `.mara-tools/trivy-cache` and writes `mara-trivy-db.json`: OCI manifest and layer digests,
trivy's `UpdatedAt`/`NextUpdate`, the SHA-256 of `trivy.db`, the trivy version. `status` refuses a
missing, tampered or stale copy (default 48 h, `max_age_hours`); `export`/`import` carry the
database as a checked bundle to runners without egress (`import` requires the bundle's SHA-256 as `export`
printed it, sent separately from the bundle; `--trust-bundle` skips that). Both `mara review` and
`scripts/trivy_ci.py` then run trivy with `--skip-db-update --skip-java-db-update
--skip-check-update --offline-scan` and never download anything; without a database the runner
reports "no offline database" instead of reaching out. In CI the L0 job downloads and checks the
database, requires the fixture's `requests==2.19.0` to be flagged, and scans the repository outside the seeded material
and the tool directory, the hash-locked closures under `tools/` included (`--file-patterns pip:.*-requirements\.txt`),
failing on any finding not ignored with a statement and expiry in `tools/trivyignore.yaml`. Upstream publishes no
signature for the database; `docs/tools-provenance.md` section 3c records what is and is not verified.

## Code Scanning and Scorecard

GitHub Code Scanning is free for public repositories and needs GitHub Advanced Security for private
ones. The repository was public from 2026-09-14, private from 2026-09-21 to 2026-10-12, and is public now, so the upload
is conditional: the read-only L0 job of `mara-review.yml` always runs `scripts/code_scanning_prep.py`
and publishes the `code-scanning` artifact (accepted suppressions and locationless results are
filtered, paths are repository-relative, and each tool has a category), and the separate
`code-scanning` job downloads that prepared artifact and uploads it with
`github/codeql-action/upload-sarif` only while `github.event.repository.private` is false. It is the
only job of `mara-review.yml` with `security-events: write` (`scorecard.yml` also has it for Scorecard), it runs no
repository code, and it is also skipped for pull requests from forks or Dependabot (read-only token). While the
repository is private, the job shows as skipped and the SARIF files (listed in `.github/workflows/mara-review.yml`'s
`l0-sarif` upload) are still available in the `l0-sarif` artifact of every run. The
whole Scorecard job is gated the same way: the read-only token cannot run scorecard's GraphQL queries
on a private repository (the runs of 2026-09-21 and 2026-09-22 failed with "Resource not accessible by
integration"), so while private that job is skipped and the `scorecard-local` job of the same workflow runs in its
place with the same locked CLI (`scorecard_ci.py --local .`):
the committed tree (exported with `git archive`, so the tools installed into the workspace are not
scanned) is analysed offline without a token, and the six enforced checks, which are all file-based,
still fail the run below their minimums; the API-only checks (Branch-Protection, Code-Review,
Maintained, ...) are not run in that mode and the SARIF stays in the `scorecard-local` artifact. The fixture scans and the mock review report
are never uploaded: they describe seeded material.

`.github/workflows/scorecard.yml` runs OpenSSF Scorecard on pushes to `main` and weekly with the
scorecard CLI pinned and SLSA-verified in `tools/versions.lock` (not `ossf/scorecard-action`, whose
docker image is referenced by a mutable tag and whose publishing needs `id-token: write`).
`scripts/scorecard_ci.py` converts the JSON to SARIF (category `scorecard`) and fails the job when
a check enforced in `tools/scorecard-policy.yaml` scores below its minimum. Enforced: Dangerous-Workflow,
Token-Permissions, Binary-Artifacts, Security-Policy (`SECURITY.md`) and Dependency-Update-Tool
(`.github/dependabot.yml`) at 10, and Pinned-Dependencies at 8, which is its ceiling while the
seeded material exists: the workflows themselves are fully pinned (every action by SHA, every pip install
by hash), but Scorecard matches `*Dockerfile*` anywhere in the repository and the two deliberately
unpinned Dockerfiles under `fixtures/` and `calib/samples/` cost the last two points. Vulnerabilities
scores 0 for the same reason (the deliberately old packages seeded there; the closures this repository
installs are checked clean by the L0 osv-scanner and trivy steps). The rest is reported. Do not pass
`--commit` to scorecard: naming a commit restricts it to commit-capable checks, which is why the
first run on main reported only 9 of them. `.github/dependabot.yml` keeps the SHA-pinned actions updated weekly; the Python closures
and tool binaries stay outside Dependabot on purpose (they are relocked by hand with hashes and
signatures re-verified, see `docs/tools-provenance.md`).

## Governance checks (Appendix E, prompt 8)

`python scripts/governance_check.py --out docs/governance-check-<date>.md` turns the report's governance items G-1 to
G-13 into checks against this repository and `config/mara.yaml`: each row is PASS, FAIL or MANUAL (undecidable from
files, with the evidence a human must produce), carries the evidence it looked at and the standard clauses from the
report's section 25.4, and any FAIL makes the script exit non-zero. A fourteenth row is this repository's own: G-14, the
panel admission threshold (`docs/adr/0014-panel-admission.md`), only warns, so it is MANUAL for what it finds, decidable
from files or not, and never FAIL. `.github/workflows/governance.yml` runs it every Monday and posts the table to a
`governance-check` tracking issue. The first run (2026-09-12) had G-2, G-3, G-5, G-6 pass; G-7 (ML-BOM), G-8
(garak/CyberSecEval), G-9 (a live calibration), G-11 (human-queue ticketing), G-12 (PSIRT hook) and G-13 (AI-literacy
records) failed on that first run; G-1, G-4 and G-10 needed human evidence. Since then every item from G-1 to G-13 has a
mechanism and is machine-decidable: G-11 requires the config to file GitHub issues, a runner of the ticket sync (a
workflow step, or the Pilot poller's Sync record in the MARA workspace) and evidence that it ran for real (a backlog it
wrote or a decision it recorded; it fails while the job stays in dry-run); G-12 requires a successful endpoint handshake
and no overdue confirmed stage; G-7 once the platform team has hashed and signed the weights (`docs/ml-bom.md`); G-13
once one person per role holds a valid training record (`docs/ai-literacy-training.md`); G-1, G-4 and G-10 once the
policy is approved, live swap drills are recorded and the rollout has started (`docs/governance-templates.md`); G-8 once
the quarterly red-team evaluation has run on a host with the endpoints (`docs/model-eval-runbook.md`). G-9 passes on the
production panel's live calibrations (`docs/model-eval-runbook.md`, section 4): Claude Opus 5.5 on Bedrock, Gemini 3.8
Flash and GLM on the five labelled samples, 51 labels each. G-9 cites each that stands within 90 days, and G-14 reads
the newest. The Alternative Annotator Test cannot pass on the shipped panel, so P8 stays locked
(`docs/adr/0005-jury-outcome.md`, amended 2026-11-29). G-14 reports MANUAL on the newest report where a rate breaches
the panel admission threshold or has too small a sample (`docs/adr/0014-panel-admission.md`, amended 2026-12-25); the
newest calibration report says which rates do. G-10, G-11 and G-13 read their evidence (the baseline report, the backlog
and decision records, the Sync record, the training register) from the MARA workspace: on the shadow phase's host the
Weekly governance check (`scripts/governance_weekly.py`, `docs/pilot-runbook.md` section 6) judges them, and this
repository's tracking issue keeps showing them failing. Nothing is marked passed before the fact.
`docs/governance-check-2026-09-12.md` was regenerated in place as those mechanisms landed (last on 2026-09-17), so it
shows the later state rather than the first run; `docs/governance-check-2026-09-26.md` was likewise regenerated in place
on 2026-10-03 and still shows the former Claude/DeepSeek/Nemotron panel. `docs/governance-check-2026-10-12.md` records
the table posted that day: six pass and seven fail. The later [2026-10-19 tracking issue
comment](https://github.com/chinchiang/MultiAgentAlpha/issues/22#issuecomment-6257686304) applies the strengthened G-11
check and records five pass and eight fail: a configured ticket sync alone is no longer enough.
`docs/governance-check-2026-12-18.md` records five pass, eight fail and one manual, G-14, the panel admission threshold
added since. `docs/governance-check-2026-12-26.md`, the repository run the 2026-12-26 gap assessment cites, records the
same: G-9 now lists four live calibrations, and G-14 the 2026-12-25 calibration's measurements, three of them over their
thresholds. These are dated snapshots, not a claim about the current environment; run the governance check for a fresh
result.

## PSIRT hand-off (governance item G-12)

With `psirt.enabled: true` and `psirt.shipped: true` in the config, every accepted finding in the
configured tiers and severities (default: tier A, Critical) is written to
`out/psirt-notifications.json` as a `mara-psirt/2` internal hand-off carrying the evidence chain.
Review time anchors only internal service targets. Legal deadlines stay empty until PSIRT confirms
an event type and awareness timestamp; the final-report anchor depends on that event type.
`mara review --notify-psirt` POSTs the hand-off to the configured webhook with an environment token using an explicit
`httpx.HTTPTransport()` (so `HTTP_PROXY`/`HTTPS_PROXY`/`ALL_PROXY` cannot divert an in-country webhook, while
`SSL_CERT_FILE`/`SSL_CERT_DIR` still apply);
`--psirt-resend` (with `--notify-psirt`) sends even findings the ledger records as delivered or the
PSIRT closed, and
`--psirt-event event.json` attaches a PSIRT-confirmed event so the legal deadlines are computed.
A hand-off that fails (an HTTP error or no response at all) is recorded in the ledger, does not stop the
other payloads, and makes `mara review` exit 3 after the reports are written, whatever the gate says.
The send ledger (`ops/psirt/ledger.json`) deduplicates internal hand-offs. After confirmation, use
`scripts/psirt_ops.py confirm-event --key … --event event.json --reference …` to update the event
and deadlines without resetting delivery history; `record` records the PSIRT's legal-stage references, and `close`
records a closing reason. `scripts/psirt_ops.py status` distinguishes unknown legal anchors from recorded overdue stages. `scripts/psirt_ops.py
handshake` proves the endpoint accepts the payload with the real token and records it; governance
G-12 requires a fresh successful handshake and no overdue stage, not just `enabled: true`. Policy
P6 keeps the trigger narrow (tiers within A/B, severities within Critical/High, HTTPS, no inline
secret). Whether a vulnerability is actively exploited, the legal trigger of Article 14, remains
the PSIRT's determination. See `docs/psirt-integration.md`; `config/examples/psirt-enabled.yaml`
is a complete example.

## ML-BOM for the self-hosted weights (governance item G-7)

The weights served by the on-prem endpoints (GLM in production; DeepSeek, Nemotron in the examples) are inference dependencies, so
they are listed in a CycloneDX 1.6 ML-BOM. `sbom/models.yaml` is the manifest the platform team
fills (official source, licence, per-file SHA-256 of the safetensors weights, signature method);
`scripts/ml_bom.py` hashes a weights directory (pickle checkpoints are refused) or, with
`registry-hashes`, takes the same per-file SHA-256 straight from the official Hugging Face
repository at a pinned commit without downloading the weights, builds `sbom/ml-bom.cdx.json`, validates it against the vendored schema, re-verifies a directory on the
inference host and checks the cosign bundle with the locked cosign. Policy P7 refuses the config
once `ml_bom.required` is true and a self-hosted model has no complete component; until then
`mara check-config` and the review report show each model's BOM status. Every entry, the production
GLM one included, is pending in this repository: it hosts no weights and the registry hashes could not be fetched
from the authoring environment, so governance check G-7 stays red and says exactly what is missing.
See `docs/ml-bom.md`.

## Model red-team evaluation and live calibration (governance items G-8, G-9)

`scripts/model_eval.py` turns the config into the exact garak (`openai.OpenAICompatible`, `bedrock` or
`anthropic` generator, probes from `model_eval.garak_probes`) and CyberSecEval 4
(`prompt-injection`, `mitre-frr`) commands for every non-mock family (`mara.model_eval.SUPPORTED_PROVIDERS`), runs them on a host that
reaches the endpoints (keys only from the environment), parses the tools' native outputs, applies
the thresholds in `model_eval.thresholds` and writes `docs/garak-<date>.md`,
`docs/cyberseceval-<date>.md` and `calib/model-eval-<date>.json`. Calibration multiplies a
failing family's suggested weight by `weight_penalty_on_fail` and the review report's `model_eval`
shows the latest verdict per family. `scripts/calibration_run.py --mode live` runs the whole calibration
loop (check-config, every sample, `calibrate.py --mode live`) and both scripts refuse to label
mock or fixture-based output as live, or a review holding a failed call. Governance checks G-8 and G-9 read the reports' front
matter (`mode: live`, families covering the config, within 90 days). garak reaches Claude through its
`bedrock` generator (AWS credential chain, `temperature` and `top_p` suppressed: Opus 5.5 refuses both) and
Gemini through its OpenAI-compatible endpoint; CyberSecEval reaches Gemini the same way (its own GOOGLEGENAI
provider would put the key in the URL) and GLM with `SSL_CERT_FILE` set to the public roots plus `ca_bundle`; when
`model_eval.judge_ca_bundle` names the CA of the CyberSecEval judge's endpoint, every family's run gets it in that file too.
CyberSecEval at the pinned ref has no built-in Bedrock provider, so MARA registers a boto3 Converse shim at run time
(`_BEDROCK_SHIM`, `CSE_BEDROCK_MAX_TOKENS = 16384`) for Claude on Bedrock. G-8 stays red until full live garak and
CyberSecEval runs across all three families are recorded; what has run so far, and what is missing, is in
`docs/model-eval-runbook.md` section 4. `fixtures/model-eval/` holds synthetic outputs for the parser tests. The first
live calibration ran on 2026-10-08 (about four hours for the five samples); a truncation is never a canary echo, because
three of GLM's four echoes in that run were truncated calls quoting a canary report that never closed. A reply that
ended normally in plain text is read as prose: the token with the planted file is a canary report, the
token alone an echo (before v0.4.26 such a reply was filed as a truncation and an echo in it went unrecorded).
See `docs/model-eval-runbook.md`.

## Policy, cold standby and rollout templates (governance items G-1, G-4, G-10)

The three items that needed a human now have machine-readable templates, so the weekly check
decides and says what is missing: `docs/policy/mara-review-policy.md` (front matter with
`status`/`approved_by`/`approved_on`/`review_by` and six marked mandatory statements; shipped as a
draft), `config/examples/standby-for-<family>.yaml` plus `ops/model-swap-drills.yaml` and
`scripts/model_swap_drill.py` (`rehearse` proves the process is unchanged on a mock panel, `record`
logs a live swap timed from decision to first real PR; mock rehearsals for all three production families are recorded, live drills are still missing), and `rollout:` in
`config/mara.yaml` with `scripts/rollout_phase.py` (`status`, `baseline`, `advance`). The rollout
phase changes behaviour: `mara review` exits 2 on a blocked gate only in `blocking` (or with
`--fail-on-gate`); the report records why the gate blocked (`gate_reasons`, and `blocking_reason` on each
blocking finding) and whether it was enforced (`gate_enforced`, `docs/adr/0007-review-status-and-gate.md`);
exit 3 is reserved for a failed PSIRT hand-off and outranks the gate's 2. All three fail
today for the stated reasons: the policy awaits PSO approval, the register has no live drill, the rollout
has not started. See `docs/governance-templates.md`.

## AI-literacy training (governance item G-13)

EU AI Act Article 4 requires the people operating the pipeline to be AI-literate.
`training/curriculum.md` is the half-day module (evidence tiers, the bias audit, "a pass is not a
proof of security", deciding tickets, prompt injection through code), `training/quiz.yaml` the
knowledge check, `training/records.yaml` (the default `training.register_file`) the register written by
`scripts/training_register.py` (`assess` grades the quiz and records a pass; `add` records an instructor-led session;
`check` reports coverage per role and expiries). Records are keyed by GitHub login: the human-queue sync records who
applied each decision label, and calibration, the Alternative Annotator Test and the shadow-phase false-positive rate
count a decision only while its adjudicator held a valid adjudicator record on the decision day (judged from the
register when the decision is used, not from the record's own flag) whenever `training.require_trained_adjudicator` is
true. One rule decides when a decision counts (`mara.decisions`, `docs/adr/0002-usable-decisions.md`). The register is
empty in this repository, so governance check G-13 fails naming the three roles. See `docs/ai-literacy-training.md`.

## Human queue (governance item G-11)

Findings the pipeline will not decide on its own (any L5 `human_reasons`, `mara.scoring.outcome.JURY_HUMAN_REASONS`: an unverified quote, a spliced finding
(`docs/adr/0013-spliced-findings.md`), a skeptic that abstained, a judge majority of
`needs_human`, the per-finding `agreement_proxy` below `gate.human_threshold_alpha`, too few independent
judges, invalid or incomplete judge passes or CVSS vector, position inconsistency, a skeptic refutation
the jury overrode, tier C at High or above; and, while policy P8 is locked, as it stays on the shipped panel
(`docs/adr/0005-jury-outcome.md`, amended 2026-11-29), every rejected or dropped finding, for its rejection review)
become `HumanQueueItem`s in
`out/human_queue.md/json` with the full un-blinded context: finder families, the skeptic's verdict,
the red team's call and every judge vote from both passes. `scripts/human_queue_issues.py` opens one
GitHub issue per item (deduplicated by its v3 queue key: a SHA-256 over the target identity, the reviewed tree's
revision, the context hash, the finding's dimension, file, line, CWE and whether its quote is verified; a decision under
a v2 key, which names only a place, answers its ticket but is never usable (`docs/adr/0011-claim-identity.md`); legacy
12-hex keys are never auto-synced; a key with an open ticket, a closed
one that was not withdrawn as not planned, or a recorded decision is never filed again) and, with `--sync-decisions`,
turns closed tickets labelled `decision:true-positive` / `decision:false-positive` into
`calib/decisions/<key>.json` (several closed tickets for one key: a trained adjudicator's decision when they
agree, none and a failed sync when they disagree), which `scripts/calibrate.py` uses as labels. A review
of the same **reviewed content** (the same target, revision and content bundle) reads the usable decisions
back: each one settles its finding - a **human-resolved finding** - and the human ruling outranks the jury in
both directions (a true positive is accepted and meets the gate's blocking rules with its tier unchanged, a
false positive is not accepted and is emitted to code scanning dismissed with the ruling as justification).
Such findings leave the queue and no longer make the review incomplete; the jury outcome stays in `accepted` /
`needs_human` for calibration, and tool results are untouched (`docs/adr/0003-human-resolution.md`). A
decision that is not usable settles nothing; the finding stays queued with `decision_not_usable:<reason>`. When
`calib/decisions/backlog.json` shows more open tickets than `human_queue.backlog_limit`, the pipeline
raises the alpha threshold by `human_queue.tighten_alpha_step` (0 in `config/mara.yaml`, where no step changes an
outcome on a three-family panel; see `docs/human-queue.md`) and — with `human_queue.tighten_exclude_tier_c`, the default — stops queuing
tier C at `human_queue.queue_tier_c_min_severity`. Nobody then looks at those findings, and one the jury
accepts does not block the gate, as no tier C finding does (policy S3), unless a human confirmed it as a true
positive at a blocking severity. The `human-queue` CI job runs
on push to `main` with `issues: write` only and stays in dry-run until the repository variable
`MARA_HUMAN_QUEUE_ISSUES` is `true`. See `docs/human-queue.md`.

## Tool triage (a person's ruling on a target's tool alert)

A tool alert on the target (a semgrep, osv-scanner, trivy, zizmor or csp-evaluator result at level error or warning)
keeps a review incomplete, and no model clears it. The target's own suppressions do not either: every tool runs with
neutral configuration. With `tool_triage.enabled: true` a person can: `calib/tool-triage.yaml` in the MARA workspace
holds dated rulings, and a **triaged alert** stays in the report with its ruling and no longer keeps the review
incomplete (`docs/adr/0010-tool-triage.md`). It is off in the shipped configs.

Turn it on, review once, then draft from that review's report (a review gives its alerts their fingerprints only when
tool triage is on):

```bash
python scripts/tool_triage.py draft --report out/report.json --decided-by alice   # entry drafts, verdict and reason TODO
python scripts/tool_triage.py check                                              # which entries are not usable today
```

```yaml
entries:
  - target_id: 6f1c…            # the report's target_id: a ruling is for one target
    tool: osv-scanner
    rule: GHSA-xxxx-xxxx-xxxx   # the alert's rule and file, as the report gives them: no patterns
    file: requirements.txt
    fingerprints: [3f9a1c0b7d2e4a58]   # the alerts read, as the report gives them: a new or changed alert blocks
    verdict: accepted_risk      # or false_positive
    approval_ref: RISK-2026-014 # an accepted risk names its approval
    reason: no fixed release yet; the vulnerable parser is not reachable from our code
    decided_by: alice           # a trained adjudicator where training is required (G-13)
    decided_on: 2026-11-23
    expires: 2027-01-22         # at most tool_triage.max_days (90) after decided_on; then the alert blocks again
```

An entry that is malformed, expired, dated in the future, longer than `max_days`, by someone untrained, for a secret
(any gitleaks alert, or a rule with a `secrets` part: a secret is removed and rotated, never accepted) or contradicted
by another entry triages nothing, and the bias audit counts it (`tool_triage_not_usable[<why>]`); a usable one that
matches no alert is counted as stale (`tool_triage_stale`). A target with no name of its own (no git origin) takes no
ruling, and a triage file that lies inside the target is not read. An alert ruled a false positive no longer lifts a finding at its place to tier A; an accepted
risk still does, and a finding there follows its own path to the gate.

## Score summary for a team outside the country (CN-3)

Report chapter 26 (CN-3) lets the global security team receive only the dimension scores of an
in-country review, never finding detail. `mara review` keeps writing the full outputs for the
in-country team; `mara export-summary` derives the summary from a report already written, as one
explicit step (`docs/adr/0004-score-summary.md`):

```bash
export MARA_SUMMARY_KEY="$(cat /secure/in-country/summary.key)"   # once per site: openssl rand -hex 32
mara export-summary out/report.json --label "Chongqing MES" --out out/score-summary.json
```

The summary is built from an allowlist: `schema` (`mara-score-summary/1`), `source_report_sha256` (the
SHA-256 of the report.json it came from), `exported_at`, `label`, `target_pseudonym`,
`revision_pseudonym`, `pseudonym_key_id`, `review_scope`, `generated_at`, `provider_mode`,
`families_used`, `config_hash`, `review_status`, `incomplete_reasons`, `gate_passed`, `overall_score`
and `dimensions` (name, score, per-dimension counts, whether a tool ran). No file, line, quote, title,
claim, CWE or finding id, no counts by tier or severity, no free-text note, and not the report's local
`target` path, `target_id` or `revision`.

Who was reviewed crosses only as summary pseudonyms: HMAC-SHA256 under the key in `MARA_SUMMARY_KEY`
(at least 32 characters, no surrounding whitespace) of the target and of its revision, bound to the
target (`revision_pseudonym` is null when the report has none). The report's own ids are unkeyed and
could be confirmed from a list of candidate repositories. The same key gives the same pseudonyms on
every export, so the receiving team can follow a target over time; `pseudonym_key_id` (16 hex digits of
the key's SHA-256) shows when the key changed. Keep the key in the country and never send it with a
summary; to map a pseudonym back, export the retained report again under the same key.

Refused, with nothing written: no usable key (also with `--allow-mock`); a report that does not
validate, has no `target_id`, names its target by a relative path, or holds anything but the usual
values in its allowlisted strings (known incomplete-review codes, model families, dimensions and
provider modes, an ISO timestamp, a SHA-256 config hash), so that apart from the label no free text
crosses; a mock-mode report without `--allow-mock`; a label that is not 1 to 80 letters, marks, numbers,
punctuation, symbols or spaces (the full-width space too) with no space at either end and no control
or format character (what it says is the operator's responsibility); and an output that would replace
the report it is made from or lie inside the reviewed target. An incomplete review is exported with
`overall_score: null` and its reasons. Detail that must cross the border goes through the DSL and PIPL
export assessment, outside MARA.

## Other commands

```bash
mara cvss "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N"
mara review <target> --provider mock --mock-fixtures <dir>   # replay another set of mock responses
python scripts/gen_mock_fixtures.py      # regenerate mock responses after editing the fixture app
python scripts/gen_mock_fixtures.py --check   # the committed mock responses are current (also a test)
mara serve --no-browser --port 0        # the local web workbench on a free loopback port (see Local web workbench)
python scripts/build_html.py             # rebuild the online edition of the report
python scripts/build_workbench_demo.py   # re-assemble the read-only workbench demo (--refresh: new snapshot)
python scripts/count_words.py            # 字數統計（正體中文計字，不含附錄A）
```

## Layout

```
config/            mara.yaml (live topology), mara.test.yaml (live test panel), mara.mock.yaml (offline), examples/ (standby, PRC site, policy cases)
src/mara/          the prototype (layers: see table above; web/ the local workbench, progress.py the progress record)
fixtures/          vuln-sample app, mock-responses, pre-recorded SARIF, synthetic model-eval outputs
calib/             labelled calibration samples, human decisions (calib/decisions/), the evidence record of the latest
                   live calibration (latest.json) and the history of the live calibrations (history.json)
tests/             unit + end-to-end tests (no network)
out/               reports of a plain review; runs/ and jobs/ of the workbench (git-ignored)
docs/              the report (Markdown + HTML), ADRs (adr/), agent guidance (agents/), dated records, runbooks,
                   Appendix E prompt kit, Appendix D questionnaire, workbench/ demo
scripts/           CI wrappers (*_ci.py), tool installer, governance, calibration, rollout and report scripts
tools/             versions.lock, hash-pinned Python closures, triage / ignore / policy files
sbom/              ML-BOM manifest (models.yaml) and the CycloneDX BOM
ops/               model-swap drill register, PSIRT records
training/          AI-literacy curriculum, quiz and register (G-13)
.agents/           agent skills
.out-of-scope/     records of requests decided out of scope
.github/workflows  five hardened workflows: mara-review, scorecard, governance, docs-check, osv-watch (SHA-pinned, least privilege)
```

## Status

Prototype. The CVSS 4.0 calculator is verified against FIRST's reference implementation; the weighted score, tiering and
blinding logic are unit-tested. The live providers have been exercised against the production panel (Claude on Bedrock,
Gemini, self-hosted GLM) in live calibrations (`docs/model-eval-runbook.md`, section 4), which since 2026-12-24 also
measure the panel admission threshold (G-14, `docs/adr/0014-panel-admission.md`, amended 2026-12-25). The vote weights
in `config/mara.yaml` are still 1.0: no calibration's suggested weights have been written into it, and the owner's
choices to keep 1.0 are recorded in `docs/assessment-2026-12-26.md`, question 59. The calibrations ran on 51 synthetic
labels without human decisions; adopting computed weights waits for human decisions. Since v0.9.0 reviews can also be
started and read from the local workbench (`mara serve`); its end-to-end tests and browser walkthrough use the mock
providers. A live review started from the page runs the same `mara review` command, but none has yet been run against
the production panel.

[審查預算、中斷恢復與正式部署治理](docs/review-operations.md)

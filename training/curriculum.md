# AI-literacy curriculum for MARA operators (version 2026-09)

Governance item G-13; EU AI Act Article 4 (applicable to every deployer since 2025-02-02). Half a
day per person. Report references are to the GSMD report in `docs/`; every claim below is also
verifiable in the code, and the knowledge check (`training/quiz.yaml`) only asks things the code
answers.

## 0. Who takes which part

| role | who | sections | pass records |
|---|---|---|---|
| `developer` | anyone whose pull requests the pipeline reviews | 1, 2, 3, 6 | quiz questions without a role restriction plus the developer ones |
| `security` | the team that tunes the config, reads calibration and runs the governance checks | all | all questions except the adjudicator-only ones |
| `adjudicator` | anyone who decides human-queue tickets (applies a `decision:*` label) | 1, 2, 3, 4 | quiz questions for adjudicators |

A person can hold several roles; each role is a separate record in `training/records.yaml`.
Records expire after `validity_days` (365) and are invalidated by a new curriculum version.

## 1. What the pipeline is, and what a pass means (all roles, 45 min)

- Six layers: deterministic tools (L0) anchor the language models; reviewers (L2) from at least three model families
  (two only with a stated `reduced_panel_reason`, policy P3) find; a skeptic and a red team (L3), each from a family
  outside the finding's finders where one is available, refute and exploit; a blinded jury (L4) votes forward and
  reverse; scoring (L5) is computed by code, never declared by a model. Report Part III; `src/mara/pipeline.py`.
- **A pass is not a proof of security.** The gate blocks only on accepted tier A/B findings at
  High or Critical severity, on a finding a human confirmed as a true positive at that severity (whatever its tier),
  on an incomplete review and on dimension scores below the minimum (`gate` in `config/mara.yaml`). Everything the models did not find, everything below the threshold and
  everything the tools do not cover (runtime, DAST, business logic the reviewers could not reach)
  is untouched. Governance item G-1 defines the review as part of security testing, not a
  replacement. Report chapter 23 (limits).
- Models are not trusted with facts: CVE data, EPSS and KEV come from tools; provenance is checked
  by code; standard identifiers must exist in the pinned ground-truth files
  (`src/mara/scoring/idcheck.py`). Report chapter 12.

## 2. Reading a finding: evidence tiers and the bias audit (all roles, 60 min)

- Tiers, `src/mara/scoring/tiers.py`, report section 11.2:
  - **A** a deterministic tool and a model both reported it;
  - **B** two or more families agree, the path is reachable or conditional, and the skeptic neither
    refuted nor abstained;
  - **C** any other verified finding whose weighted score reaches the accept threshold
    (`gate.accept_threshold`), never counted as strong evidence (score coefficient 0.4);
  - **D** provenance unverified (quote not in the file at the line), refuted by the skeptic without
    crossing the accept threshold, or below the accept threshold (`src/mara/scoring/tiers.py`).
    Never accepted, scores 0.
- CVSS 4.0 vectors are proposed by models; the score is computed (`src/mara/scoring/cvss4.py`).
  SSVC gives the action (Track, Track*, Attend, Act). Report section 11.1.
- The bias audit at the end of every `report.md` is the integrity record of the run:
  `judge_agreement[a~b]` (the judge families' pairwise agreement; high agreement can mean correlated
  errors, not more evidence), `findings_with_unverified_quotes`, and the canary echoes and reports
  (`canary_echoes`, `canary_reports`: prompt-injection attempts through the code). The
  human queue's tightening and the ML-BOM status are report metadata beside it: `report.md` shows
  them in its human queue and model provenance sections. Report chapter 13; `src/mara/bias/`.
- Exercise: open `out/report.md` from `mara review fixtures/vuln-sample --provider mock …` and
  explain three findings by tier, one rejected finding by reason, and every bias-audit line.

## 3. Prompt injection through the code under review (all roles, 30 min)

- Code, comments, commit messages and PR descriptions are untrusted input to the reviewers
  (`src/mara/agents/base.py`); the pipeline strips author and PR text, wraps content as data and
  plants canaries. Report section 12.4, OWASP LLM Top 10 LLM01.
- Developers: text that addresses "the AI reviewer" in code is an injection attempt and will be
  recorded, not obeyed. Security: a canary hit in the bias audit is an incident signal.

## 4. Deciding human-queue tickets (adjudicators and security, 60 min)

- What arrives: every finding with a human reason (`JURY_HUMAN_REASONS` in `src/mara/scoring/outcome.py`,
  among them an unverified quote, a spliced finding, a skeptic abstention, too few independent judges,
  invalid or incomplete judge passes, the per-finding agreement proxy (`agreement_proxy`) below the
  threshold, a judge majority `needs_human`, position inconsistency, tier C at High or above, and a
  skeptic refutation the jury overrode) and, while policy P8 is locked, as it
  stays on the shipped panel (`docs/adr/0005-jury-outcome.md`, amended 2026-11-29), every rejected or
  dropped finding, for its rejection review. The ticket carries everything the judges were not allowed to see: finder families,
  the skeptic's verdict and named control, the red team's preconditions, every judge vote in both
  passes. Report section 15.1; `docs/human-queue.md`.
- How to decide: open the file at the quoted line; check whether the control the skeptic named
  actually applies on the path the red team described; apply exactly one label
  (`decision:true-positive` or `decision:false-positive`, see `docs/human-queue.md`) and close the
  ticket. A ticket closed as not planned with no label is withdrawn on purpose;
  any other ticket closed without exactly one decision label is unrecorded, and the sync lists it and exits 2
  (`scripts/human_queue_issues.py`).
- What the decision does: it is recorded in `calib/decisions/`. A usable true-positive decision on a
  calibration sample's review adds a label there unless one already matches, which the next
  calibration counts in each family's precision and recall (a false-positive decision changes no
  count); from these `scripts/calibrate.py` suggests one weight per family; a human adopts a
  suggested weight into `config/mara.yaml` or not. Wrong decisions miscalibrate the panel, which is
  why only trained adjudicators' decisions are applied (`training.require_trained_adjudicator`).
- Review fatigue: when the backlog exceeds the limit the pipeline tightens its queue instead of
  approving faster (report section 15.2). Rubber-stamping is worse than a backlog.

## 5. Operating the pipeline (security, 60 min)

- Policies P1–P9 (`mara check-config`): covered models, DeepSeek/Qwen/GLM on-prem only, panel size,
  gate bounds, data residency, PSIRT scope, ML-BOM, unsupervised rejection (AAT), and in-country
  isolation (`site: prc`). `README.md`, "Policies enforced by the config", and report chapter 25.
- Calibration (`scripts/calibrate.py`, report section 15.3): quarterly and after any model upgrade;
  inputs are seeded samples and human decisions; outputs are weights and family agreement. The
  Alternative Annotator Test cannot pass on the shipped panel, so P8 stays locked
  (`docs/adr/0005-jury-outcome.md`, amended 2026-11-29) and the queue of section 4 holds what it sends.
- PSIRT hand-off (`docs/psirt-integration.md`): tier A Critical on a shipped product is handed to the PSIRT,
  which decides whether the EU CRA Article 14 clocks run: they start from the event the PSIRT confirms, not from the
  review (`clock_kind` is `unconfirmed` until then); exploitation status remains the PSIRT's call.
- Supply chain of the pipeline itself: pinned, verified L0 tools (`docs/tools-provenance.md`),
  ML-BOM for the self-hosted weights (`docs/ml-bom.md`), hardened workflows
  (`docs/actions-inventory-*.md`). Governance checks (`scripts/governance_check.py`) run weekly.

## 6. Data residency (all roles, 15 min)

- Source code goes only to on-prem endpoints or vendor APIs under zero-data-retention terms;
  Fable/Mythos-class models are not ZDR-eligible; the PRC in-country pipeline is separate.
  Policies P1, P2, P5, P9; report Part VIII.

## 7. Assessment and record

- Self-assessment: `python3 scripts/training_register.py show-quiz --role <role>` then
  `assess --person <github-login> --role <role> --answers T1=b,T2=a,…`. Pass mark 0.8; a pass
  appends a record with the score.
- Instructor-led session: `add --person <login> --role <role> --assessor <instructor-login>
  --evidence <ticket or attendance reference>`.
- `check` lists valid records per role and those expiring within 30 days; governance check G-13
  passes only when every required role has at least one valid record for this curriculum version.

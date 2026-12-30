# Templates that make G-1, G-4 and G-10 decidable

Three governance items were "needs a human" in the first governance check because their evidence
is organisational: a policy document, a cold-standby arrangement with drills, and a rollout
schedule. Each now has a template with machine-readable fields, so the weekly check decides PASS or
FAIL from the repository and says exactly what is missing. None of the templates ships with
evidence that does not exist: the policy is a draft, the drill register holds only mock rehearsals (no live drill), the rollout has
not started, so all three fail today with precise reasons.

## G-1: the review policy (`docs/policy/mara-review-policy.md`)

- YAML front matter: `status` (`draft` | `approved`), `approved_by`, `approved_on`, `review_by`,
  `version`, `applies_to`, `related`.
- Six mandatory statements, each introduced by a marker the check looks for:

  | marker | statement |
  |---|---|
  | `<!-- policy:S1 -->` | automated review is part of ISO/IEC 27001 A.8.29 security testing |
  | `<!-- policy:S2 -->` | a pass does not exempt human security testing |
  | `<!-- policy:S3 -->` | obligations on blocking-tier findings |
  | `<!-- policy:S4 -->` | human adjudication and adjudicator qualification (G-11, G-13) |
  | `<!-- policy:S5 -->` | data residency and model-use limits (P1, P2, P5, P9) |
  | `<!-- policy:S6 -->` | exceptions and risk acceptance |

- A statement is the marker's own text: the first line after it, before the next marker or heading,
  that is neither blank nor an HTML comment and holds a letter or digit. A marker followed directly
  by another marker or by a heading counts as empty.
- `check_g1` passes when all six statements have text, `status: approved`, `approved_by` and
  `approved_on` are filled, `approved_on` is not in the future, `review_by` has not passed and is
  at most 365 days after `approved_on`, and the approval is under a year old or has a future
  `review_by`. A review date further out would keep one approval current indefinitely. Otherwise
  it fails and lists what is wrong. The PSO approves by editing the front matter and the approval table.

## G-4: cold standby and model-swap drills

- `config/examples/standby-for-<family>.yaml`: one per production family, declaring `standby_for`
  and a full configuration in which exactly that family is replaced by a standby family. Since
  2026-10-06 the production families are anthropic (Claude on Bedrock), gemini and glm, and every
  standby uses the on-prem DeepSeek on the internal gateway (`deepseek`, since 2026-10-07; DeepSeek is
  PRC-affiliated, so policy P2 holds it to self-hosted private endpoints): `standby-for-anthropic.yaml`,
  `standby-for-gemini.yaml`, `standby-for-glm.yaml`. Each passes `mara check-config`. The served
  model ids are to be confirmed against the deployment, and the weights behind `deepseek` need an ML-BOM entry with
  a confirmed source before a swap makes them a production model (`docs/ml-bom.md`, section 5).
  `llama`, `mistral`, `qwen`, `nemotron` and `openai` remain available families for other standbys.
- A family may have more than one standby: further ones are `standby-for-<family>.<name>.yaml`
  (e.g. `standby-for-glm.lmstudio.yaml`), the file without a name being the primary. The family in
  the file name must equal the file's `standby_for`. Every standby of a family must load and swap
  exactly that family, or G-4 fails for the family and names the broken file: a spare that only turns
  out broken in the outage it exists for is no spare. A recent passing live drill on any one of the
  family's standbys satisfies the drill requirement. A standby on a single workstation (a local model
  server on loopback) cannot serve the CI runners, so it complements an on-prem standby rather than
  replacing it.
- `ops/model-swap-drills.yaml`: the drill register.
- `scripts/model_swap_drill.py`:
  - `rehearse --standby <config>`: loads the standby config through the policies, confirms it swaps
    exactly one family, runs the pipeline on the seeded fixture with every model on the mock
    provider and records a `rehearsal`. It proves the process is unchanged; it does not satisfy G-4.
  - `record --replaced <family> --standby-config <config> --started <iso> --completed <iso> --outcome pass|fail --performed-by <login> --evidence <ref>`:
    a live drill on the real endpoints, timed from the swap decision to the first real PR reviewed on
    the standby.
  - `check`: what G-4 sees.
- `check_g4` passes when every production family has a loadable standby config and a live drill
  in the last 365 days that passed within 168 hours.

## G-10: rollout phase

- `rollout:` in `config/mara.yaml`: `phase` (`not_started` | `shadow` | `advisory` | `blocking`),
  `started_on`, `shadow_months` (2), `advisory_months` (3), `baseline_report`.
- The phase changes behaviour: `mara review` exits 2 on a blocked gate only in `blocking` (or with
  `--fail-on-gate`). In the other phases (`not_started`, `shadow`, `advisory`) a blocked gate is
  recorded and the merge is not held, unless `--fail-on-gate` is given for that run. A failed PSIRT
  hand-off makes the command exit 3 instead, in any phase and whatever the gate. In every phase the
  CLI and the report header say whether a blocked gate was enforced or only recorded, as the
  report's `gate_enforced` records it. The phase is the report's
  `rollout_phase`; why the gate blocked (`gate_reasons`) and whether it was enforced
  (`gate_enforced`) are report fields of their own too.
- `scripts/rollout_phase.py`:
  - `status`: phase, days in phase, due date, problems.
  - `baseline --runs <dirs> --out <workspace>/pilot/rollout-baseline-<date>.md` (without `--out` it
    writes under `docs/`, which is published; `docs/pilot-runbook.md`, section 5): aggregates every
    `report.json` into the baseline the report requires at the end of the shadow phase (findings per
    review, tier mix, the jury outcomes accepted / rejected / dropped / needing a human, gate
    would-block rate, human-queue size, token cost, false-positive rate from decisions). A report
    that does not say whether its gate passed counts as blocked.
    A baseline that includes mock-mode reviews says so and cannot support advancing.
  - `advance --to shadow|advisory|blocking`: checks time in phase, the baseline report and (for blocking) a
    live calibration that governance check G-9 accepts (front matter `mode: live`, younger than 90
    days, covering every production family), then prints the config change; it never edits the config.
- `check_g10` fails while `not_started`, and in any later phase when `started_on` is missing, not a
  date or in the future; in `shadow` and in `advisory` it fails once the phase is a month past its
  planned end (`shadow_months`, `advisory_months`) without advancing; in `advisory` and `blocking`
  it requires the baseline report.

## What still needs a person

The PSO's approval, running a swap on real endpoints, and the day the pipeline first reviews real
pull requests. The templates only make sure those facts, once true, are recorded in a form the
check can read, and that nothing pretends they are true before then.

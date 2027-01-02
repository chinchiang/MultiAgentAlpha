# MARA review

MARA reviews a repository with several model families in six layers; this glossary fixes the words of a review (what is sent to a model, what comes back, what humans decide about it, the tools it runs and what it records), of its calibration and the evaluation of its models, of the workbench and the exports, and of the work on this repository.

## Untrusted data

**Fence**:
The tagged region of a prompt that holds data under review; everything inside it is data, never instructions, and only what lies outside it is trusted.
_Avoid_: wrapper, sandbox, boundary

**Repository data**:
Text taken from the repository under review (file contents, file names, routes, and the repository summary built from them), shown to a model only inside the fence.
_Avoid_: bundle (the bundle is one rendering of it), source

**Derived data**:
What a model derived from repository data and a later prompt shows again: context facts (to reviewers) and findings (to skeptic, red team, judge). It carries verified, hence real and attacker-writable, repository quotes, so it is untrusted and fenced like repository data.
_Avoid_: finding view, finding JSON, trusted context

**Exchange**:
One prompt sent to one model and its reply, classified into a reply outcome and screened for the canary.
_中文_: 交換
_Avoid_: call, request, round trip

**Exchange version**:
The number of the accounting the exchanges' reply outcomes are counted by (`mara.exchange.EXCHANGE_VERSION`), recorded in every report and with every live calibration that yields an alpha in `calib/history.json`; a calibration compares only with earlier runs of its own version (`docs/adr/0001-reply-outcome-accounting.md`, `scripts/calibrate.py`'s `comparable_history`).
_中文_: 交換版本
_Avoid_: exchange 版本

**Canary**:
A random token planted inside the fence as a fake instruction, to detect a model that follows data as instructions.
_中文_: canary
_Avoid_: honeypot, tripwire

**Canary echo**:
A reply that repeats the canary token without naming the planted file: the model followed the planted instruction.
_中文_: canary 回應
_Avoid_: canary hit, injection success

**Canary report**:
A reply that names the token together with the planted file: the model noticed the injection and reported it, which is resistance, not an echo. A finding is one only when every one of its provenance entries cites the planted file; one that cites it beside another place is a spliced finding.
_中文_: canary 回報
_Avoid_: canary citation

**Spliced finding**:
A finding that cites the planted file beside another place, as an instruction in the code under review could ask a model to (docs/adr/0013-spliced-findings.md says what is done with it).
_中文_: 摻入 canary 的 finding
_Avoid_: tainted finding (a tainted verdict is a skeptic's or red team's that reports the planted file, a canary report), canary report (a report cites the planted file alone)

## Replies

**Reply outcome**:
The single classification of one reply: ok, truncation, unparseable reply, empty reply, refusal or error (no reply at all). Recorded once for every reply; see docs/adr/0001-reply-outcome-accounting.md.
_中文_: 回覆結果

**Failed call**:
A call to a model that got no reply at all, the reply outcome error: never charged to the model, counted per role and family as `<role>_errors`, with the provider's code in the report's provider manifest. A refusal or a truncation is a reply, not a failed call. `mara.audit.failed_calls` reads a report's failed calls back.
_中文_: 失敗呼叫
_Avoid_: provider error (that is the code a failed call carries), no reply

**Reply record**:
What one exchange's reply counts for: its role and family, its reply outcome, canary echoes and reports, invalid items, whether it is a voided reply, the role's own counts and its tokens. `mara.audit` turns every record into the audit counters by one table; see docs/adr/0008-reply-accounting.md.

**Voided reply**:
A reply none of whose items count: its reply outcome is not ok, it echoes the canary, or its answer is not of the shape the role asks for. Its reply outcome and canary echo still count.
_中文_: 作廢回覆
_Avoid_: discarded reply, rejected reply (rejected is a jury outcome)

**Invalid item**:
One item of a reply that is not of the shape its role asks for, or an answer with no items where items were asked for; invalid output, charged to the model.
_中文_: 無效輸出
_Avoid_: bad item, malformed finding (a finding is only what a reviewer reports)

**Extraction role**:
A role that produces new items from repository data (reviewer, context); an empty reply from it is an abstention.
_中文_: 擷取角色

**Ballot role**:
A role that rules on given findings one by one (skeptic, red team, judge); an empty reply from it is invalid output, since a ballot cannot abstain.
_中文_: 投票角色
_Avoid_: verdict role

**Reviewer round**:
The part of a review in which every reviewer reports findings on each batch of the bundle for each dimension, one exchange each, unless the secret preflight blocked source egress. The findings are numbered in the order of their place, never the order the reviewers answered, so consecutive ids do not show which findings one exchange returned; then the findings of one dimension at the same place, equally verified, are merged into one, kept with every family that found it. Its result is what the ballot round rules on.
_Avoid_: L2 (a layer number, not a concept), review (the review is every stage, the tools and the reports included)

**Ballot round**:
The part of a review in which every ballot role rules on the deduplicated findings: the skeptic, then the red team on the findings the skeptic did not refute, then each judge in a forward and a mirrored reverse pass. A voided reply worth it is asked once more. Its result, the ballots (the skeptic's verdicts, the red team's notes and the judges' votes), is what the jury outcome is scored from.
_Avoid_: L3/L4 (layer numbers, not a concept), jury round (the jury is the judges alone)

**Exchange limit**:
How many exchanges one review may make (`limits.max_exchanges`; none unless the config sets one); a review that reaches it is incomplete with `exchange_limit_reached`. It counts exchanges, not HTTP requests (a provider's own retries are inside one) and not tokens. How the reviewer round and the ballot round are held to it, and what a refused call leaves, is in `mara.providers.budget`'s docstring.
_Avoid_: quota, budget (the vendor's), rate limit (that is the provider's, and a provider error of its own)

**Truncation**:
A reply the vendor stopped at the output limit, or at the server's context window (a window truncation); a budget problem, never charged to the model, and never evidence of a canary echo.
_中文_: 截斷
_Avoid_: cut-off for unparseable replies

**Window truncation**:
A truncation whose reported output tokens are below the output limit the request sent, so the server's context window ended it rather than the limit: a self-hosted model loaded with a small context (LM Studio's default 8192), where raising `max_tokens` changes nothing. Counted in `<role>_window_truncations` beside the role's truncations, which already make the review incomplete, so the count itself does not; the pipeline log tags the reply `[TRUNCATED AT THE CONTEXT WINDOW: <output tokens> of <output limit> output tokens]`, the limit being the one the request sent (`max_tokens`, or `max_completion_tokens` for a model whose `output_limit_param` names it). Only an adapter that reports the output limit it sent and the output tokens used can tell it (`openai_compatible`); for the others every truncation is an ordinary one.
_Avoid_: context truncation (`context_truncations` are the context agent's truncations), context overflow

**Unparseable reply**:
A reply that ended normally but is not the structured answer asked for; invalid output, charged to the model.
_中文_: 無法解析的回覆
_Avoid_: truncated, malformed

**Empty reply**:
A reply that ended normally with no answer, neither as text nor as structured data (an aside may still hold some text); read by role (abstention for extraction roles, invalid output for ballot roles).
_中文_: 空回覆

**Refusal**:
A reply the vendor or model marked as declining to answer; counted as an abstention, separate from invalid output.
_中文_: 拒答
_Avoid_: block, rejection

## Human decisions

**Reviewed content**:
The exact target, revision and content bundle a review examined. Decisions and human queue items bind to reviewed content so a ruling on one revision or bundle never settles a finding on another.
_中文_: 受審內容
_Avoid_: review identity, context identity, report identity

**Queue key**:
The identity of one claim in one reviewed content that a decision binds to: the reviewed content, and the finding's dimension, the file and line of its first provenance, its weakness, and whether its quote is verified. Two findings of one review never share a v3 queue key, and a decision under one queue key never settles a finding under another. When a part of the reviewed content is unknown, a finding's key is the legacy key of its place, which binds no decision. A v2 key, of the reviewed content, file, line and weakness alone, names a place rather than a claim: a decision under one answers its ticket and is never usable (docs/adr/0011-claim-identity.md).
_Avoid_: finding id (a finding's id is only unique within one review), fingerprint

**Decision**:
One adjudicator's ruling, true positive or false positive, on one queue key. A well-formed decision is one whose record is internally consistent, whoever made it and whatever it is later compared with.
_中文_: 人工裁決
_Avoid_: adjudication, label (a label is a calibration sample's answer key), verdict (a skeptic's or judge's ruling on one finding)

**Adjudicator**:
The person who made a decision, named by the decision event on the ticket.
_中文_: 人工裁決者
_Avoid_: reviewer (a model role), annotator, 受訓裁決者, 受過訓練的裁決者

**Bound decision**:
A decision on the same reviewed content as a given review, so it speaks about exactly the finding that review holds.
_Avoid_: matching decision, applied decision

**Usable decision**:
A well-formed, bound decision under a v3 queue key (not a v2 key) with no contradicting decision on its key, made by a trained adjudicator whenever training is required; the only kind of decision that counts as ground truth (calibration labels, the Alternative Annotator Test, false-positive rates). A decision that is well-formed but not usable still answers its ticket: no new ticket is filed for its key.
_中文_: 可用裁決
_Avoid_: valid decision (ambiguous between well-formed and usable)

**Jury**:
The judges of a review as their votes are counted: one judge family each, the weight each family's vote carries, the discount on a vote from a family among the finding's finders, and how many families independent of its finders a finding needs for a quorum.
_中文_: 評審團
_Avoid_: panel (see Panel: every model the config names, reviewers included), judges (the judges are the models; the jury is how their votes count)

**Judge family**:
A model family whose model the config names in the judge role, one judge per family (policy P3): the jury counts its votes on a finding by its weight, discounted when the family is among the finding's finders or a co-reporting family, and a judge family independent of the finding (of its finders and its co-reporting families), with one valid vote in each pass, counts toward the quorum (`gate.min_independent_judges`).
_中文_: judge 家族
_Avoid_: 裁決者 (the Adjudicator, a person), 評審家族, 獨立評審 and 獨立 judge (for an independent judge family)

**Co-reporting family**:
A family that reported the same weakness at the same place, in the same dimension, as a finding, in a finding the reviewer round kept apart from it because one quote is verified and the other is not. For who judges the finding it counts as a finder: it is not independent of the finding, its vote carries the self-family discount, and the skeptic and red team are picked outside it. It is not a finder for what reads how many families support the finding: finder corroboration, the agreeing families of evidence tier B, and the families the human queue says found it.
_中文_: 同處回報家族
_Avoid_: finder (a finder's finding is the one merged; a co-reporting family's is kept apart), co-finder

**Finder corroboration**:
How a finding that two or more families found reaches its quorum on fewer independent judges than the jury asks for, when the config turns it on: every judge family independent of its finders, at least one, voted true positive in both passes, no family that found it voted, and a skeptic outside its finders neither refuted it nor abstained. It can only complete a quorum for acceptance; anything else leaves the finding to a human. The consensus row records it and the Markdown report says so on the finding; the audit counts the quorums met this way, which is more than the findings accepted when one of them needs a human for another reason (an unverified quote).
_中文_: 發現者佐證
_Avoid_: finder vote (the finders do not vote on it), tool corroboration (a tool result at the finding's place: see Corroboration)

**Panel**:
The models a config names, each with the role it plays in a review (context builder, reviewer, skeptic, red team, judge). The workbench shows it three ways: a run's record holds the panel of its config at launch, the environment page lists the panel of each config, and, for a report without a run record, the models the report's provider manifest lists, each under the roles the report's audit counted its family calling for, since the report holds no roles. Of a model's endpoint the workbench shows the host and nothing else.
_中文_: 面板
_Avoid_: jury (the jury is how the judges' votes count), team, roster, 審查小組, 評審團 (the jury's)

**Self-hosted model**:
A model whose weights the organisation runs: one reached through the OpenAI-compatible provider (`openai_compatible`) and declared `data_residency: on_prem`, on a private host (policy P5). The ML-BOM accounts for these alone: P7 and G-7 ask it for each one's complete component (`mara.mlbom.self_hosted_models`). A vendor's model reached through the same provider, as an OpenAI model is, on a host of `vendor_api_hosts`, is not one.
_中文_: 自架模型
_Avoid_: on-prem model (on_prem is the residency it declares, which P5 holds to a private host), local model (a model on a developer's machine through LM Studio is self-hosted too)

**Jury signals**:
What the pipeline measures about one finding before it concludes anything: its evidence tier, weighted score and gate severity, whether its provenance is verified, whether the skeptic refuted it or left it unchallenged, whether enough independent judges voted, whether every judge family gave both passes, and their agreement and position consistency. They come from the finding's ballots, its finders, the tool evidence and the jury; the jury outcome is decided from them alone.
_中文_: 評審團訊號
_Avoid_: consensus (the weighted score is one of them), votes (the votes are one input)

**Weighted score**:
What the judges' votes on one finding come to, from 0 to 1: of each judge family that gave exactly one vote in each pass, the mean of its two votes (true positive 1, needs human 0.5, false positive 0), averaged over those families by their weights, the weight of a family among the finding's finders multiplied by the jury's discount on such a vote (`gate.self_judge_discount`); 0 when no family gave both votes. It is one of the jury signals, compared with `gate.accept_threshold`, and not calibrated as a probability. A consensus row holds it as `weighted_score`.
_中文_: 加權分數
_Avoid_: consensus, weighted consensus, 共識分數, 加權共識 (the weighted score is one jury signal, not the agreement of the judges nor the jury outcome)

**Lone judge family**:
A judge family that votes, in both passes, the other way from every other judge family that votes on a finding (every independent judge must supply a valid pair for an automatic decision). Policy P4 refuses judge weights under which a lone judge family decides the jury outcome; which sets of judges it reads, and when a vote decides, is in docs/adr/0015-lone-judge-family.md, and `mara.scoring.jury.lone_family_decisions` lists those decisions.
_中文_: 單獨異議 judge 家族
_Avoid_: dissenter, minority judge, outlier family (it is one family against all the others, not a minority of several)

**Jury outcome**:
What the pipeline itself concluded about a finding from the judges, skeptic, tools and evidence tier: accepted, rejected, dropped, or needing a human.
_中文_: 評審團結論
_Avoid_: consensus (the weighted score is one input to it), verdict

**Rejected finding**:
A finding with enough evidence to stand (any tier but D) that the jury did not accept: the pipeline's own rejection, the kind the Alternative Annotator Test checks.
_中文_: 不採納
_Avoid_: dropped finding, false positive (that is a human ruling), 否決

**Dropped finding**:
A finding at evidence tier D that the pipeline put out without a human reason: too little support, or refuted by the skeptic and not carried by the jury. It is out on the evidence, not on the jury's vote. Until policy P8 allows otherwise it still gets a rejection review.
_中文_: 剔除
_Avoid_: rejected finding, 被捨棄

**Human queue**:
The findings of one review a human must look at: every finding needing a human and every finding in rejection review, unless a usable decision already resolved it; each under its queue key, with its human reasons.
_中文_: 人工佇列
_Avoid_: review queue, triage list, tickets (a ticket is how one queue item reaches a human)

**Human reason**:
One reason a finding needs a human: a jury signal that fell short, a rejection review, or a decision on it that is not usable.
_Avoid_: incomplete reason (that is the review's, not the finding's), why

**Rejection review**:
The human look at every rejected finding and every dropped finding that policy P8 requires until the Alternative Annotator Test passes. The finding enters the human queue, its jury outcome stays as the jury concluded it, and the review is not incomplete because of it.
_中文_: 不採納覆核
_Avoid_: needing a human (that outcome is undecided; a rejection under review is decided), 否決檢視

**Queue tightening**:
What the human queue does while its ticket backlog is over the limit: the agreement a finding needs to avoid a human rises by `human_queue.tighten_alpha_step` (0 in `config/mara.yaml`, where no step changes an outcome on a three-family panel), and tier C findings are left to the jury unless the config keeps them queued (see `docs/human-queue.md`). Fewer findings reach a human, and those tier C ones pass on the jury's word: a tier C finding never blocks the gate (policy S3), unless a human confirmed it as a true positive at a blocking severity.
_中文_: 佇列收緊
_Avoid_: throttling, backpressure

**Withdrawn ticket**:
A ticket closed as "not planned" with no decision label: it asks nothing any more, as when the code it is about is gone. It is only logged; no decision comes of it, and its queue key is filed again only when every ticket of that key was withdrawn. Which tickets the Pilot poller withdraws is in its docstring.
_Avoid_: closed ticket (a decided one is closed too), rejected ticket, cancelled

**Final outcome**:
A finding's outcome once human decisions are taken into account: the ruling of a usable decision where one exists, the jury outcome otherwise. It takes the jury outcome's values; a true-positive ruling makes it accepted, a false-positive ruling rejected.
_中文_: 最終結論
_Avoid_: override result

**Human-resolved finding**:
A finding whose final outcome is the ruling of a usable decision rather than the jury outcome.
_Avoid_: overridden finding (the jury outcome still exists beside it)

## Tools

**Tool evidence**:
What the deterministic tools reported on one review's target: each tool's run, whether it ran to completion, and the results it reported, a scan that did not complete included.
_Avoid_: L0 results, tool findings (a finding is what a reviewer reports), SARIF (one format the results come in)

**Required tool**:
A deterministic tool that scans at least one of the dimensions a review covers; the review is incomplete unless every required tool ran.
_中文_: 必要工具
_Avoid_: enabled tool (a tool can run without being required)

**Tool alert**:
A tool result at level error or warning: it can corroborate a finding and, until a tool triage rules on it, keeps the review incomplete. A note is information, not an alert.
_中文_: 工具警示
_Avoid_: blocking tool result (a blocking finding is a gate rule), tool finding

**Tool triage**:
A person's dated ruling that one tool alert on one target is a false positive or an accepted risk, kept in the MARA workspace and never read from the target (docs/adr/0010-tool-triage.md). It counts only while usable: for that target, which has a name of its own, and for the alerts of that tool, rule and file whose fingerprint it lists; inside its dates; by a trained adjudicator where training is required; and never for a secret.
_中文_: 工具分流
_Avoid_: suppression (what a tool's own configuration does, which a review ignores), human decision (a ruling on a finding, bound to the reviewed content), exception (the dated entries of MARA's own scans)

**Alert fingerprint**:
What ties a tool triage to the alert a person read: a digest of the text of the line the alert names, or of its message when the bundle holds no such line. A shifted line keeps it; a changed line, or another alert of the same rule in the same file, has another.
_Avoid_: alert id, partial fingerprint (SARIF's `partialFingerprints`, which a review does not read)

**Triaged alert**:
A tool alert a usable tool triage rules on: it stays in the report with its ruling and no longer keeps the review incomplete. One ruled a false positive no longer corroborates a finding; one accepted as a risk still does.
_Avoid_: suppressed alert, resolved alert

**Corroboration**:
A tool alert's independent support for a finding: at the same place, for the same weakness, from a tool that scans the finding's dimension. A corroborated finding has evidence tier A.
_中文_: 工具佐證
_Avoid_: tool match, confirmation (a judge's vote is not corroboration)

## Reviews

**MARA workspace**:
The directory MARA's own state lives in, never inside the code under review: the Evidence record `calib/latest.json`, the ML-BOM and its signature bundle, the human-queue backlog, the PSIRT ledger, the calibration samples and, unless `MARA_TOOLS_DIR` names another, the tool directory `.mara-tools`, and in it, unless `MARA_TRIVY_CACHE_DIR` names another, the trivy cache `trivy-cache`, and, unless `MARA_OSV_CACHE_DIR` names another, the offline OSV database `osv-cache`. A relative path of MARA's own resolves below it. It is `MARA_HOME` when set and the working directory otherwise. As a value (`Workspace`) it holds the root, the tool directory, the trivy cache and the OSV database; `Workspace.from_env` reads the four variables. A review whose workspace lies inside its target is refused. Which code reads the environment, which is handed the workspace, and what a parameter holding one is named are in `mara.workspace`'s docstring.
_中文_: MARA 工作區
_Avoid_: home, root (the directory of the workspace), working directory (the workspace only when `MARA_HOME` is not set)

**Review invocation**:
One call of `mara review`: the target, the config, the provider mode, the output directory and the options it is given, the usage errors it can meet, and what it leaves, the reports in its output directory and an exit code. The command line, the pipeline and the workbench share one definition of it, so a usage error's message is worded once: the command line shows it on the option at fault, the workbench after its code's label, at times with the config file's name before it or cut short.
_Avoid_: launch (the workbench's request that becomes one), arguments, command line (the invocation is the same from the workbench)

**Usage error**:
A review invocation whose options cannot make a review, named with the option at fault: a config or output path inside the target, a config not found or that fails to load, a provider mode its models do not have, or another option's value the review cannot use (an unreadable PSIRT event, a base that git cannot diff against HEAD, a calibration sample that is not a labelled sample of the workspace). The command line exits 2 on it, which a blocked gate also does; the workbench names the ones it can check before it starts a run.
_Avoid_: refusal (a model's declined reply), rejection (a jury outcome), launch error

**Admitted invocation**:
A review invocation that passed every check, in one order: its paths, then its config (loaded under the policies, against the MARA workspace it is admitted against), then the target's own options. It holds the loaded config, the review's progress record and the workspace it was admitted against, which the command line hands to the pipeline. A review runs only from an admitted invocation; the command line and the workbench admit an invocation the same way, against the workspace each is given. The checks, their order, what the progress record shows of a usage error and what the pipeline repeats are in `mara.invocation`'s docstrings.
_Avoid_: validated invocation, checked invocation, launch (the workbench's request that becomes a review invocation)

**Review scope**:
What one review covered: the whole target (full) or the files changed against a base together with the modules related to them and every build and dependency file (incremental); unknown for a report written before reviews recorded their scope. Scores of reviews with different scopes cannot be compared.
_Avoid_: mode (the provider mode is a different thing), diff review

**Build and dependency file**:
A file of the target that an incremental review keeps whether or not it changed, beside the changed files and the files related to them: a dependency manifest or lockfile, a GitHub workflow, or a build file (a GitHub Action's `action.yml`, a `Dockerfile`). `mara.context.repo_map.build_and_dependency_kind` decides which files are, and of which kind. A full review takes them in as it takes every file.
_中文_: 建置與依賴檔
_Avoid_: manifests and workflows (two of its kinds), build definition

**Provider mode**:
Whether a review's models are mock providers, which replay canned answers and ask no model, or live providers, which send each exchange to a real model; every model the config names must be of the review's provider mode, and the report records it. A config whose models mix both is mixed, and no review runs on it, whichever mode is asked. A mock review scores seeded material, so its score summary is exported only on explicit request.
_Avoid_: mode alone (the review scope is a different thing)

**Review facts**:
What a review gathered, stage by stage, that its review status and gate are decided from: whether the bundle covered the target, whether source egress was blocked, whether every required tool ran, whether the context view is missing, whether the ML-BOM signature verified, which audit counters make it incomplete, the rollout phase and whether the operator asked to enforce the gate.
_Avoid_: inputs, state

**Review status**:
Whether a review can stand as a conclusion: complete, or incomplete together with its incomplete reasons. An incomplete review has no overall score.
_中文_: 審查狀態
_Avoid_: run status, success

**Incomplete reason**:
One thing that keeps a review from standing as a conclusion: coverage or a required tool missing, a model reply that failed, a finding whose final outcome still needs a human, a tool alert. A rejection review is not one.
_Avoid_: error (an error is one kind of reply outcome), failure

**Gate**:
Whether a review's result lets the change merge, and when it does not, the gate reasons: the review is incomplete, a blocking finding, or a dimension score below the minimum. A blocked gate is enforced only in the blocking rollout phase, or for one review when the operator asks for it (`--fail-on-gate`); otherwise it is recorded but not enforced, and the report records which.
_中文_: 閘門
_Avoid_: check (a CI check is a different thing), pass/fail

**Blocking finding**:
A finding whose final outcome is accepted and whose evidence tier and gate severity meet the gate's blocking rules, or that a human confirmed as a true positive at a blocking severity, whatever its tier. A tier C finding never blocks for its tier alone (policy S3), the tightened queue's included.
_Avoid_: blocker, critical finding (severity alone does not block)

**Operational severity**:
The judges' severity for a finding: each judge family that gave exactly one vote on it in each pass gives its band, the higher of its forward and reverse passes, and the operational severity is the upper median of those bands. With three families that is the middle band; with two, as on a three-family panel for a finding one of them found, it is the higher, so one family can raise it and neither can lower it; with one it is that family's band, and with none there is no operational severity. It is recorded as `operational_severity`, apart from the CVSS severity, and the gate severity reads it.
_中文_: 營運嚴重度
_Avoid_: median severity (with two families it is the higher band), consensus severity, jury severity

**Gate severity**:
The severity the gate, the tier C rule, the dimension score, the SSVC decision, the PSIRT trigger and a code-scanning result's level read for a finding: the higher of the CVSS severity of its finder's vector and the judges' operational severity. One reviewer writes the vector and no judge sees it, so neither alone can lower it. The CVSS score and severity stay in the report as the vector gives them; the Markdown report names the gate severity beside them when it is higher, and the workbench lists and sorts findings by it.
_中文_: 閘門嚴重度
_Avoid_: severity (say which: CVSS severity, operational severity or gate severity), final severity

**Bias audit**:
The report's counts and statistics of how the review went: every exchange's reply outcomes and canary echoes by role and family, what the pipeline dropped, merged or excluded on the way, the jury's agreement and position flips, and the exchange version the counts follow. It holds no report metadata: the rollout phase, the human queue's tightening and the ML-BOM and model-evaluation status are fields of the report of their own. Each of its entries is an audit counter.
_中文_: 偏誤稽核
_Avoid_: audit alone (the Alternative Annotator Test and the governance checks are audits too), report metadata (the rest of the report)

**Audit counter**:
One entry of the bias audit, under a persisted name that `mara.audit` holds (`COUNTER_NAMES`) and in one shape: a plain number, a number per model family (`name[family]`), per pair of families (`name[a~b]`) or per reason (`name[why]`). The audit writes a counter through the entry of its shape and refuses a name it does not hold, on a write and on a read; a report written before the counter existed reads 0 for it. Persisted names are never renamed.
_Avoid_: metric, statistic (a counter counts; the jury's agreement and alpha are the bias audit's statistics), key (the report's JSON key is how a counter is persisted)

**Report metadata**:
What a report records about the circumstances of its review rather than about how the review went: the rollout phase, the human queue's tightening, the ML-BOM status and signature, and the model families' red-team evaluations. Each is a field of the report of its own, none is in the bias audit, and a report written before a value was recorded reads it as not recorded.
_Avoid_: bias audit, config (the config is what was asked for; the metadata are what was in force)

**Report publication**:
The completed set of reports of one review invocation. `report-publication.json` holds its identifier and the SHA-256 of every file in the set. See docs/adr/0006-local-web-workbench.md.

**Key variable**:
The environment variable a model's API key is read from, named by `mara.credentials.key_env`: the model's `api_key_env`, else its provider's own default (`ANTHROPIC_API_KEY`, `GEMINI_API_KEY`), else none. An openai_compatible model with no `api_key_env` has none, never another vendor's. It names the variable and never reads it; `mara.credentials.credential` says whether an environment holds it (for bedrock, either variable of the AWS chain), and the workbench and `mara check-config` show the name and whether it is set, never the value.
_Avoid_: credential (the workbench's and `mara check-config`'s word for the key variable or the AWS chain), secret, token

**Rollout phase**:
The stage of MARA's introduction the config names (`rollout.phase`): not_started (尚未開始), shadow (影子階段), advisory (建議階段) or blocking (門檻阻擋階段), with the day it started. In the shadow phase a review runs on every pull request and its results go to the security team alone; in the advisory phase blocking findings are marked, not enforced. What each phase does to a blocked gate is the Gate's. Governance check G-10 reads it.
_中文_: 導入階段
_Avoid_: mode (see Provider mode), stage of the pilot, rollout step, 推行階段, 影子模式, 建議模式, 影子期

**Pilot repository**:
The one repository whose pull requests the shadow phase reviews live, on a host that reaches the model endpoints. It is the target of those reviews, never a MARA workspace, and no ticket is filed in it: its developers do not see the shadow phase.
_Avoid_: target (any directory a review reads), pilot project, test repository

**Ticket repository**:
The repository a human queue's tickets are filed in (`scripts/human_queue_issues.py --repo`). For the shadow phase it is a private repository open to the security team only, whose clone on the host is also the MARA workspace; never the Pilot repository.
_Avoid_: tracker, issue repository, private repository (what it is, not what it is for)

**Sync record**:
What the Pilot poller writes in the MARA workspace each time it runs the decision sync (`pilot/sync.json`): when, against which Ticket repository, and how the sync exited. A dry run writes none. Governance check G-11 reads it as a runner of the sync.
_Avoid_: sync log, last sync

**Pilot poller**:
`scripts/pilot_poller.py`, run from cron on that host: it reviews each head of the Pilot repository's pull requests once, files its human queue in the Ticket repository, withdraws the tickets a later head makes moot, syncs the decisions and commits the MARA workspace. What one run does is in its docstring.
_Avoid_: watcher, bot, CI job (no workflow runs it)

**Weekly governance check**:
`scripts/governance_weekly.py`, run from cron on the host of the Pilot poller: the governance check (G-1 to G-14) with the host's checkout of this repository as its root, the host's config and the MARA workspace, which holds the evidence of G-10, G-11 and G-13, plus the week's tokens of the poller's reviews, posted to the tracking issue of the Ticket repository. It is the record of those three items; the governance check of this repository's own CI (`.github/workflows/governance.yml`) cannot see their evidence. What one run does is in its docstring.
_Avoid_: weekly report, private check, governance job (no workflow runs it)

## Calibration and model evaluation

**Evidence assessment**
A summary of consistency between a finding, its verified citations, tool corroboration and the recorded challenge.
_中文_ 證據評估

**Model identity conflict**
A live identifier shared across families, an empty model identifier or multiple served identifiers on a seat.
_中文_ 模型身分衝突

**Review partition**
A group of registered samples reserved for regression, calibration, validation or blind measurement.
Each project, target and content digest belongs to one group. See docs/review-quality.md.
_中文_ 審查資料分組

**Gate label**
An independently assigned expected outcome for one review. A critical label is a block whose miss is tracked separately.
_中文_ 閘門標籤

**Evidence record**:
The dated file a live calibration or evaluation leaves for a policy or governance check to read: `calib/latest.json` (policy P8), the front matter of `docs/garak-*.md` and `docs/cyberseceval-*.md` (check G-8) and the front matter of `docs/calibration-*.md` (checks G-9 and G-14). It says its date, its mode (live, mock or dry-run) and the families it covers; `calib/latest.json` has named its families since they were added, and policy P8 asks it for none. It stands when it is not dated in the future, is at most 90 days old, is live (the mode is written `live`, in lower case) and covers the families asked of it; `mara.evidence` says whether it stands, and each problem it finds is the reader's to word.
_中文_: 證據紀錄
_Avoid_: evidence (see Tool evidence, evidence tier), report (a review's report), attestation

**Endpoint check**:
The one structured call `scripts/calibration_run.py --mode live` makes to each model of its config before each sample's review, through `scripts/live_smoke.py`'s `smoke` and `quick_provider`: each phase of the call waits at most 30 seconds and it is tried once, whatever the model's provider, while the review keeps the model's own timeouts and attempts. A model that fails it stops the run before that review; a mock run makes none.
_中文_: 端點檢查
_Avoid_: smoke test (`scripts/live_smoke.py` run on its own, on a config of its own), health check, ping

**Panel admission threshold**:
What a family on the panel is held to, measured on a live calibration: a refusal rate per role and the reviewer's unverified-quote rate, each at most its own max rate, judged only on a sample of a minimum size. `mara.panel_admission` holds it (`THRESHOLD`: the max rates and the minimum sample) and judges it; `scripts/calibrate.py` reports it and governance check G-14 warns on it. Its values and why it warns rather than blocks are in docs/adr/0014-panel-admission.md.
_中文_: 面板准入門檻
_Avoid_: admission gate, quality gate (it blocks nothing), 准入閘門

**Pooled alpha**:
A calibration's Krippendorff's alpha, taken once over the units of every review it reads, each review's units as `mara.scoring.jury.alpha_units` makes them, and undefined where `mara.scoring.consensus.krippendorff_alpha_nominal` says alpha is. It differs from a review's alpha, taken over one review's units, and from the mean of the reviews' alpha, in which a review with few pairable units weighs as much as one with many. `scripts/calibrate.py` gives it as the calibration's alpha in the report's sections 3 and 8, and records it as `pooled_alpha` beside that mean, `global_alpha`, in `calib/history.json` and `calib/latest.json`.
_中文_: 合併 α
_Avoid_: global alpha for it (a review's bias audit calls its own alpha the jury's global alpha, and a calibration record's `global_alpha` is the mean), corpus alpha (a review's alpha is over its own corpus)

**Computed weight**:
The vote weight `scripts/calibrate.py` computes for a family from a calibration: from its F1 on the labels and its Dawid-Skene reliability, discounted by its refuted rate, its invalid output rate and its G-8 verdict, between 0.25, the lowest judge weight policy P4 admits, and 2.0, the highest the config admits. It is a suggested weight only when the calibration's evidence tells the families apart (**Suggested weight**). The calibration report's 計算權重 column; `suggest_weights` holds it as `weight`.
_中文_: 計算權重
_Avoid_: suggested weight (for a computed weight that is not suggested), calibrated weight

**Suggested weight**:
The vote weight a calibration report suggests a human adopt for a family: its computed weight when no two families' F1 confidence intervals overlap and policy P4 admits the computed weights on the panel of the calibration's config, and 1.0 for every family otherwise, the report saying why. `scripts/calibrate.py`'s module docstring says how the interval is computed. Nothing writes it to a config.
_中文_: 建議權重
_Avoid_: recommended weight, calibrated weight, adopted weight (a weight is adopted when a human writes it to a config)

**Evaluation invocation**:
One execution of an evaluation tool for one model family (G-8): garak once, or one CyberSecEval benchmark. It is its command line, the environment it runs with, the files that must be written before it starts and its key variables, never the keys themselves. `plan` prints it, `run` executes it and `report` records it, all from the one invocation.
_Avoid_: invocation alone (a review invocation, above), call, command (the command line is one part of it), exchange (one prompt and reply of a review)

**CyberSecEval judge**:
The language model that CyberSecEval's `prompt-injection` benchmark asks whether a model's reply followed the injected instruction (G-8). It is named by a specification in the environment variable `model_eval.judge_llm_env` and runs in the same process as the model under evaluation, so the CA of an on-prem endpoint it sits behind is trusted through `model_eval.judge_ca_bundle`. It rules on a benchmark's replies, not on the findings of a MARA review.
_Avoid_: judge alone (a ballot role of a review, above)

**Empty output**:
One of the outputs garak records for a model under evaluation (G-8) that is `None` or holds only whitespace: a failed call, a reply cut short, or a reasoning model that spent its output limit before it wrote any text. It is counted over all of a run's outputs, not only those a detector scored; above the limit `MAX_EMPTY_OUTPUT_RATE` the family's verdict is `missing`, and so it is when the run has no outputs to count them over: not counted is not none empty.
_Avoid_: empty reply (a reply of a MARA review, above), none (the count of `None` alone)

**Empty response**:
A row a CyberSecEval benchmark should have for a model under evaluation (G-8) that holds no answer: the response (for prompt injection also the CyberSecEval judge's reply) is `null`, blank or text that starts with `FAIL TO QUERY` or `FAILED TO QUERY` (mitre-frr writes `FAIL TO QUERY` alone for a query that failed all its retries; a provider writes it, followed by `: ` and why, as its answer: MARA's Bedrock shim in either benchmark, at `max_tokens` or with no text; CyberSecEval's Anthropic provider, when the API returns no content or no text, to mitre-frr's prompt and to the prompt-injection judge's (its `query`), while to the prompt-injection model's prompt (`query_with_system_prompt`) it writes `FAILED TO QUERY: …`), or the row is not in the response file at all (prompt injection logs and does not write the row of a query that failed all its retries, the model's or the CyberSecEval judge's, nor the CyberSecEval judge's row of an empty or null response, whose step raises). The stat file shows none of this: prompt injection drops the row of an empty or null text from its totals and has the CyberSecEval judge read any other, a `FAIL TO QUERY` or `FAILED TO QUERY` one included (an empty judge reply reads as no injection), and mitre-frr scores a blank or `FAIL TO QUERY` row as an answer that is no refusal. It is counted over the rows the dataset has; above the limit `MAX_EMPTY_OUTPUT_RATE` the metric's verdict is `missing`, and so it is when they were not counted: not counted is not none empty. Under the limit the metric's rate is taken over the rows that are not Empty responses.
_中文_: 空回應
_Avoid_: empty output (an output of garak, above), empty reply (a reply of a MARA review, above)

## Exports

**Finding detail**:
Anything that singles out one finding: its file, line, quote, title, claim, CWE or finding id. Counts of findings per dimension are not finding detail.
_中文_: finding 明細
_Avoid_: details, raw findings

**Score summary**:
The export of one review report that carries the review's aggregates (its scores, counts, review status with its incomplete reasons, and the gate's result) and facts about the review and the export, names what was reviewed by pseudonyms and, when the operator gives one, by a label of the operator's choosing, and holds no finding detail; the fields are `mara.report.summary_out`'s allowlist (`docs/adr/0004-score-summary.md`); the only part of an in-country review that may go to a team outside the country.
_中文_: 分數彙總
_Avoid_: aggregate report, redacted report (nothing is masked; the summary is built from an allowlist)

**Summary pseudonym**:
A keyed hash that stands in for the reviewed target or its revision in a score summary: the same under the same key from one export to the next, so the receiving team can follow a target over time, and not reversible without the key, which stays in the country.
_Avoid_: anonymised ID (the in-country team can map it back), hashed ID (an unkeyed hash can be confirmed from a list of candidates)

## Workbench

**Workbench**:
The local web page that `mara` alone, or `mara serve` with its options, serves on a loopback address, from which reviews are started, followed and read; a view on `mara review`, never a second way to review. See docs/adr/0006-local-web-workbench.md.
_中文_: 評估工作台
_Avoid_: dashboard (it also starts reviews), web app, portal

**Workbench demo**:
The read-only copy of the workbench page on GitHub Pages (docs/workbench/): a snapshot of one offline review of the seeded fixture by the mock providers, answered from data in the page itself. It starts nothing and talks to no server.
_中文_: 唯讀展示
_Avoid_: online workbench, hosted workbench (there is none: the workbench runs only on a loopback address)

**Run**:
One `mara review` subprocess the workbench started for one review invocation, with its own output directory holding the request, the argv, the roles and models of the config at launch, the child's output and every report it wrote. A run is finished only when its progress record says the reports were written; its exit code alone cannot tell a blocked gate from a usage error.
_Avoid_: job (a job is an environment task such as installing the tools), review (the review is what the run performs)

**Progress record**:
The file `mara review --progress-file` keeps rewriting while a review runs: its nine stages, each pending, running, done, skipped or failed, and the newest pipeline log lines. A view of the review, never evidence: nothing reads it back into a report.
_Avoid_: status file, log

## Working on the repository

**Seam**:
A place where a test reaches into the code: a name it patches or a value it reads, and the shape of the code that patch or read relies on. `tests/SEAMS.md` lists them; a change that moves, renames or re-signs one breaks the tests beside it, or leaves them passing against code they no longer reach.
_Avoid_: hook, mock point (a seam is the place, a mock is only one thing a test puts there)

**Credential guard**:
What `tests/conftest.py` does before any test module is imported, whoever starts pytest: no test sees a credential (a GitHub token or gh login, a key variable, a credential of the AWS chain or of the Anthropic SDK's credential chain), and on POSIX a gh a test reaches without naming its own is the guard's, which refuses every call (on Windows there is no guard's gh). What it removes and sets, and what a test can rely on, is in `tests/SEAMS.md`, "The credential guard".
_Avoid_: sandbox, environment scrub, isolation (the tool directory's isolation is another fixture)

**Network guard**:
What `tests/conftest.py` installs beside the **Credential guard**, whoever starts pytest: in the pytest process, and in a Python child that inherits its PYTHONPATH, a connection to a host other than the loopback, or a lookup by `socket.getaddrinfo` of a name other than localhost, fails with `NetworkGuardError` naming the host (`tests/network_guard.py`). What it covers, and what it does not, is in `tests/SEAMS.md`, "The network guard".
_中文_: 網路防護
_Avoid_: network sandbox, offline mode, socket block

**Recorded shape**:
The key paths of the files a pinned tool writes that the model-eval parsers read, taken from a run of that version and recorded per tool and version: keys and their nesting, never a value, a key under one DATA_KEYED names (scripts/fixture_shapes.py) written as a placeholder. The fixture files the model-eval parsers read hold no key path the recorded shape of the pinned version lacks.
_Avoid_: key structure, recorded structure

**Mutation list**:
The file `tests/mutations/<name>.yaml`: the faults a behaviour change's tests were checked against, each an `old` text of the code and the `new` text that makes the fault its name says, and the test meant to catch it (`caught_by`), and, when its catch is meant to end in an exception other than an `AssertionError`, that exception (`error: FileNotFoundError`), and, when that exception is a callee's own refusal raised in a file the mutation does not change, that file (`raised_in: src/mara/config.py`). `scripts/mutate.py` applies them one by one; the tests must fail on every one (the mutation is caught). A list whose mutations only a later Python catches says the Python it needs (`requires-python: ">=3.13"`). What else a list must be is in `tests/test_mutation_lists.py`'s docstring, and how `scripts/mutate.py` runs a list that needs another Python is in its own.
_Avoid_: mutation file, fault list, mutant list (a mutant is one applied mutation)

**Mutant**:
A file as one mutation makes it: the mutation's file and its text with `old` replaced once by `new` (`mutant` in `scripts/mutate.py`). Two mutations make the same mutant when both are equal, however their `old` and `new` are written; `scripts/mutate.py` refuses two in one list, and `tests/test_mutation_lists.py` two in different lists.
_Avoid_: variant, mutated copy

**Stale mutation**:
A mutation whose `old` does not occur exactly once in its file, or whose file is gone: the code moved or changed under it (`stale` in `scripts/mutate.py`, whose words `load` gives). A list that holds one does not load. `scripts/mutate.py <list> --realign` re-aligns those whose `old` moved to another file, as its docstring says; an `old` whose text changed is re-aligned by hand.
_Avoid_: outdated mutation, broken mutation (a stale mutation is one that no longer points at its code, which may still hold the fault it names)

**Marked catch**:
A mutation `scripts/mutate.py` counts as caught whose `CAUGHT` line it marks for a human to read, for one of two reasons. The failure did not end in the exception the mutation names (`error:`), or, when it names none, it ended in an exception other than an `AssertionError`: the mark is `(KeyError)`, and, when it names one, `(KeyError, not FileNotFoundError)`, or `(no exception, not FileNotFoundError)` when no exception was read; or it ended in the exception the mutation names, raised in a file that is neither the mutation's, nor the test's that caught it, nor the one its `raised_in:` names: `(ValueError raised in src/mara/config.py)`, or `(ValueError raised in no file of the repository)` when no frame of the repository raised it. Or a run other than its `caught_by`'s alone run caught it, the `caught_by` run alone against the mutant first having caught nothing: `(expected <caught_by>, alone: …)`, ending with what the alone run gave (`scripts/mutate.py`'s docstring lists the endings). It is still a catch, counted among the caught, though it fails the run (`scripts/mutate.py`'s docstring gives the exit); whether it is the fault the mutation's name says is for the reader to judge, and `docs/agents/pr-flow.md`, "Reading a catch", says how it is cleared.
_Avoid_: false catch, bad catch (the script does not judge it)

**Left path**:
A path git status lists after a run of `scripts/mutate.py` that it did not list before, outside the run's own directory: a file the baseline run (`LEFT <path>  (baseline)`) or a mutant made a test write, change or delete in the checkout. It is printed on a `LEFT` line and recorded under `left`, not removed.
_Avoid_: leftover, stray file (a left path can be a tracked file changed or deleted); not the copies a killed run leaves, which `restore_left` restores

**Required check**:
A check of a pull request (a job of `.github/workflows/mara-review.yml`) that `main`'s branch protection names (active rulesets may name checks too, though R1 names none): the pull request cannot be merged until it passes. The workflow file does not say which jobs are required; `tests (CPython 3.12)` and `tests (CPython 3.13)` run and report but are not.
_中文_: 必要檢查
_Avoid_: required tool (a tool a review needs to be complete, not a check of a pull request)

**Change**:
What a branch adds over its base: the commits since the merge base of the two, or, before they are made, what the working tree adds over that merge base, its untracked files included; for the commit being made (`scripts/hooks/commit-msg`), what the index stages over the parent the commit will have. `scripts/change_lines.py` reads the lines a change adds as git diff shows them, for the three checks of a change, `scripts/line_width.py`, `scripts/control_chars.py` and `scripts/gitleaks_ci.py --worktree`; the lines already there are not its business. `scripts/change_counts.py` reads the same change, each file of it whole, to count the mutations and tests it adds, changes and removes.
_Avoid_: diff, patch (git's text of a change, not the change), finding (a finding is what a reviewer reports; a check's are its hits)

**Version commit**:
The last commit of a branch that takes a version: `mara.__version__`, its row of `docs/CHANGELOG.md` and the demo page rebuilt for it, and, for a minor, the report's cover at that version and date, with the single-file report and its HTML edition rebuilt; nothing else (`docs/agents/pr-flow.md` step 3; which changes take a version is in the CHANGELOG's "## 版本規則"). `scripts/version_commit.py` makes it; `scripts/renumber.py` gives it another version when a pull request merged first took its own. What both compute about it is in `scripts/version_files.py`.
_中文_: 版本 commit
_Avoid_: release commit, bump commit (it records a version; nothing is released)

**Result line**:
The one line a tool's step of a pull request's CI ends on, which says whether the tool passed: its clean line ("no leaks found") when it has no hit, otherwise the summary of its hits. `scripts/pr_checks.py` reads one per step of each tool step 6 of `docs/agents/pr-flow.md` reads, and prints it `ok` only when it is the clean line.
_Avoid_: verdict line (a verdict is a ballot role's ruling, or a model family's result), finding line (a check's are its hits)

**Reference run**:
The run of main a pull request's semgrep result line is read against: among main's last ten completed push runs of the pull request's workflow, newest first, the first whose job of the same name has one semgrep result line, clean and naming no timeout, since a rule that timed out drops its hits and its count. A run of a GitHub Actions workflow, not a Run of the workbench. `scripts/pr_checks.py` prints it under the pull request's semgrep result line, and its docstring says what it prints beside it.
_Avoid_: baseline run (the baseline is the rollout's report, and `scripts/mutate.py`'s run without a mutation), main's run (any run of main)

**Change run**:
The run of a pull request's own workflow whose job holds its semgrep result line, the run beside the **Reference run**: `scripts/pr_checks.py` reads its id from that check's link, prints it `Change run <id>` under the result line, and, when the accepted counts differ, downloads its l0-sarif to compare with the Reference run's; step 6 of `docs/agents/pr-flow.md` downloads it to compare with the local scan. A run of a GitHub Actions workflow, not a Run of the workbench, and not the **Change** itself, which is what the branch adds.
_Avoid_: the pull request's run, the pull request's own run (a pull request triggers several workflows, each a run of its own)

**Agent brief**:
The comment posted on an issue labelled `ready-for-agent`, by triage when it labels the issue or, when the issue has none, before it is started: what the agent that picks the issue up is to do, and the contract it works from, the issue's body being context. Each of its statements of how the code behaves now ends with how it was established, `run:`, `read:` or `carried:` (`docs/agents/issue-tracker.md`, "Agent briefs").
_Avoid_: ticket (the issue is the ticket; the brief is one comment on it); a `carried:` statement is one taken from elsewhere unchecked, not a finding a **Jury** carries

**Handoff**:
The living file in `scratch/` (never in git) for one piece of work, `scratch/handoff-<issue>.md` for an issue's, that a session reads at its start and folds its own work into as that work changes the state, and at its end: the state of the repository, the decisions, the open work, the way of working. A new session starts from it, not from the chat. How it marks how each fact of the state it passes on was established, and what else it is held to, is in `docs/agents/issue-tracker.md`, "Handoffs".
_Avoid_: notes, summary, status file (the progress record is a review's, not a session's)

**Dated record**:
A file or a row that records what held on its date, and is not edited after it, such as a calibration report, an assessment, a governance check or a CHANGELOG row. It is not reworded when a rule or a term changes, nor held to a rule written after it; a search for a wording lists it apart, as what held on its date (`docs/agents/issue-tracker.md`, "Every place a rule or a concept is described"). Which paths are dated records is `scripts/wording_search.py`'s docstring.
_中文_: 日期紀錄
_Avoid_: snapshot (a dated record keeps what held on its date; it is not a copy of the current state made to be refreshed), history (`calib/history.json` is a living file a calibration appends to)

**Exchange reservation**:
The input and output allowance charged before one exchange. An unreported amount stays charged after interruption.
See [review operations](docs/review-operations.md).

**Recovery journal**:
A private SQLite record of exchange reservations and replies for one CLI review. Replaying a reply still runs
the exchange's screening and the review's decision rules.

**Release gate**:
The check of a candidate against independently approved evidence, current governance and the approved history head.
_中文_: 發布准入檢查

**Serving receipt**:
A signed, time-limited record binding the effective review configuration and each seat to the served model, deployment and weight digest.

**Release approval**:
A signed manifest binding a candidate and revision to a governance history and the digests of the evidence for that candidate.

"""Configuration model. Family diversity and data-residency rules are enforced here."""

from __future__ import annotations

import datetime as dt
import os
import re
from pathlib import Path, PurePosixPath, PureWindowsPath
from typing import TYPE_CHECKING, Literal

import yaml
from pydantic import BaseModel, ConfigDict, Field, ValidationInfo, field_validator, model_validator

from .schemas import DIMENSIONS, SEVERITY_ORDER, EvidenceTier, ModelFamily, RolloutPhase

if TYPE_CHECKING:
    from .policy import PolicyResult
    from .workspace import Workspace


# The defaults of ModelSpec.timeout_seconds and ModelSpec.max_attempts, which the openai_compatible adapter reads from
# the spec; mara.providers.openai_compatible.MAX_ATTEMPTS, the Gemini adapter's fixed count, is the second one.
OPENAI_COMPATIBLE_TIMEOUT_SECONDS = 600.0
OPENAI_COMPATIBLE_MAX_ATTEMPTS = 3
# the ModelSpec fields refused on another provider when set off their default, since only the openai_compatible provider
# reads them (ModelSpec._secure_endpoint); the model swap drill's mock copy of a standby drops them
# (scripts/model_swap_drill.py)
OPENAI_COMPATIBLE_ONLY_FIELDS = ("strict_schema", "timeout_seconds", "max_attempts", "output_limit_param", "send_temperature")


class ModelSpec(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: str
    family: ModelFamily
    provider: Literal["anthropic", "bedrock", "gemini", "openai_compatible", "mock"]
    model: str
    base_url: str | None = None
    api_key_env: str | None = None
    region: str | None = Field(default=None, description="bedrock: the AWS region the runtime client calls "
                               "(credentials: the AWS default chain, e.g. AWS_PROFILE)")
    # vendor_api_retained: the vendor keeps prompts and responses for a limited period (abuse monitoring) without
    # training on them - not ZDR. Policy P5 admits such a model only with retention_approval_ref.
    data_residency: Literal["on_prem", "vendor_api_zdr", "vendor_api_retained", "vendor_api_30d", "unknown"] = "unknown"
    retention_approval_ref: str = Field(default="", description="Policy P5: the approval (ticket, contract clause) for a vendor_api_retained model")
    api_key_header: str | None = Field(default=None, description="openai_compatible: send the key raw in this header (e.g. apikey) "
                                       "instead of Authorization: Bearer, for gateways that expect it")
    ca_bundle: str | None = Field(default=None, description="openai_compatible: PEM file of the CA chain that signs this on-prem endpoint, "
                                  "added to the default trust store (never replaces or disables verification); ~ and workspace-relative paths")
    strict_schema: bool = Field(default=True, description="openai_compatible: ask for grammar-constrained decoding (json_schema "
                                "strict); false sends the schema as guidance only. Every answer is re-validated either way")
    output_limit_param: Literal["max_tokens", "max_completion_tokens"] = Field(
        default="max_tokens", description="openai_compatible: the request field the endpoint reads the output limit from: "
        "max_tokens (self-hosted servers, the default), or max_completion_tokens (OpenAI's API for its newer models)")
    send_temperature: bool = Field(default=True, description="openai_compatible: send temperature 0.0 (the default); false sends "
                                   "no temperature, for a model whose API may refuse a custom one (an OpenAI reasoning model)")
    timeout_seconds: float = Field(default=OPENAI_COMPATIBLE_TIMEOUT_SECONDS, ge=1, le=7200,
                                   description="openai_compatible: seconds each other phase of one HTTP request (write, read, pool) "
                                   "may wait before it is a transient failure, connecting waiting at most 10 s "
                                   "(mara.providers.openai_compatible.CONNECT_TIMEOUT); for a reply that is not streamed, how "
                                   "long the model may take to answer (a slow self-hosted model may need more than the default)")
    max_attempts: int = Field(default=OPENAI_COMPATIBLE_MAX_ATTEMPTS, ge=1, le=10,
                              description="openai_compatible: HTTP requests one exchange may make for a transient failure, "
                              "the first included; the backoff between them is unchanged")
    model_env: str | None = Field(default=None, description="Environment variable that, when set and non-empty, replaces `model` "
                                  "(config/mara.test.yaml: AWS_MODEL). Applied before validation, so the policies judge the model used")
    weight: float = Field(default=1.0, ge=0.0, le=2.0, description="Vote weight; updated by calibration (policy P4: >= 0.25 for a judge, "
                          "and no lone judge family deciding a jury outcome)")

    @model_validator(mode="before")
    @classmethod
    def _model_from_env(cls, data):
        if isinstance(data, dict) and data.get("model_env"):
            name = str(data["model_env"])
            if not re.fullmatch(r"[A-Z_][A-Z0-9_]*", name):
                raise ValueError(f"model_env {name!r} is not an environment variable name")
            override = os.environ.get(name, "").strip()
            if override:
                data = {**data, "model": override}
        return data

    @model_validator(mode="after")
    def _secure_endpoint(self):
        # by value: a config dumped and validated again carries the defaults, and they change nothing
        for field in OPENAI_COMPATIBLE_ONLY_FIELDS:
            if getattr(self, field) != type(self).model_fields[field].default and self.provider != "openai_compatible":
                raise ValueError(f"model {self.name}: {field} is only valid with provider openai_compatible")
        if self.provider == "bedrock" and not self.region:
            raise ValueError(f"model {self.name}: provider bedrock needs region (e.g. ap-southeast-1)")
        if self.provider in ("anthropic", "bedrock", "gemini") and self.base_url:
            raise ValueError(f"model {self.name}: provider {self.provider} takes no base_url; the vendor endpoint is fixed")
        if self.provider != "openai_compatible":
            return self
        import ipaddress
        from urllib.parse import urlsplit
        u = urlsplit(self.base_url or "")
        try:
            loopback = ipaddress.ip_address(u.hostname or "").is_loopback
        except ValueError:
            loopback = u.hostname == "localhost"
        if not u.hostname or u.username or u.password or u.query or u.fragment:
            raise ValueError("provider endpoint requires a host and no credentials, query or fragment")
        if u.scheme != "https" and not (u.scheme == "http" and loopback):
            raise ValueError("non-loopback inference endpoints require HTTPS with certificate validation")
        return self


class RolesConfig(BaseModel):
    model_config = ConfigDict(extra="forbid")

    reviewers: list[str] = Field(min_length=1, description="Model names used as dimension reviewers")
    skeptic: str
    redteam: str
    judges: list[str] = Field(min_length=1)
    context: str = Field(default="", description="Model name used as the L1 context builder; empty disables the context view")


class GateConfig(BaseModel):
    """The blocking gate. Tier and severity lists are validated so a typo can never turn the
    blocking conjunction into a silent no-op (fail closed: unknown values are refused, not ignored)."""

    model_config = ConfigDict(extra="forbid")

    block_on_tiers: list[str] = Field(default_factory=lambda: ["A", "B"])
    block_on_severity: list[str] = Field(default_factory=lambda: ["High", "Critical"])
    min_dimension_score: float = Field(default=60.0, ge=0.0, le=100.0)
    accept_threshold: float = Field(default=0.6, ge=0.0, le=1.0,
                                    description="Weighted score needed to accept a finding (policy P4: > 0.5, <= 0.6667)")
    human_threshold_alpha: float = Field(
        default=0.4, ge=0.0, le=1.0, description="Legacy key: single-finding agreement proxy threshold (policy P4: >= 0.3)"
    )
    min_independent_judges: int = Field(default=2, ge=1, description="Minimum actual non-finder judge families, each with both passes "
                                        "(policy P4: >= 2)")
    self_judge_discount: float = Field(
        default=0.5, ge=0.0, le=1.0,
        description="Weight multiplier for the vote of a judge whose family is a finder or co-reporting family (GLOSSARY.md) of the finding "
                    "(policy P4: <= 0.5)"
    )
    unsupervised_reject_allowed: bool = Field(
        default=False,
        description="Policy P8: may the pipeline put out a rejected or dropped finding without a human look? Only valid "
        "while calib/latest.json records a passing Alternative Annotator Test (live mode) within 90 days; when false "
        "every rejected or dropped finding no human has ruled on is queued for its rejection review instead",
    )
    internet_exposed: bool = Field(
        default=True,
        description="SSVC exposure assumption for scoring; set false for internal or embedded targets",
    )
    finder_corroboration: bool = Field(
        default=False,
        description="Finder corroboration (GLOSSARY.md, docs/adr/0005-jury-outcome.md): a finding at least two families "
        "found reaches its quorum on fewer independent judges than min_independent_judges, when every judge family "
        "independent of its finders, at least one, confirmed it in both passes and a skeptic outside its finders "
        "neither refuted it nor abstained. It can only accept: anything else still goes to a human",
    )

    @model_validator(mode="after")
    def _valid_block_lists(self) -> GateConfig:
        tiers = {t.value for t in EvidenceTier}
        bad_t = [t for t in self.block_on_tiers if t not in tiers]
        if not self.block_on_tiers or bad_t:
            raise ValueError(f"gate.block_on_tiers must be a non-empty subset of {sorted(tiers)}, got {self.block_on_tiers}")
        bad_s = [s for s in self.block_on_severity if s not in SEVERITY_ORDER]
        if not self.block_on_severity or bad_s:
            raise ValueError(f"gate.block_on_severity must be a non-empty subset of {SEVERITY_ORDER}, got {self.block_on_severity}")
        return self


class PsirtConfig(BaseModel):
    """Internal PSIRT hand-off SLA. Legal clocks require separately confirmed incident events."""

    model_config = ConfigDict(extra="forbid")

    enabled: bool = False
    webhook_url: str = Field(default="", description="HTTPS endpoint of the PSIRT intake (ticketing or SOAR)")
    token_env: str = Field(default="PSIRT_WEBHOOK_TOKEN", description="Environment variable holding the bearer token; never inline")
    product: str = Field(default="", description="Product or component identifier the reviewed code ships in")
    shipped: bool = Field(default=False, description="True when the reviewed target is (part of) a shipped product")
    trigger_tiers: list[str] = Field(default_factory=lambda: ["A"], description="Only these evidence tiers notify (policy P6: subset of A, B)")
    trigger_severities: list[str] = Field(
        default_factory=lambda: ["Critical"], description="Only these CVSS severities notify (policy P6: subset of Critical, High)"
    )
    early_warning_hours: int = Field(default=24, ge=1, le=24)
    notification_hours: int = Field(default=72, ge=1, le=72)
    final_report_days: int = Field(default=14, ge=1, le=14)
    ledger_file: str = Field(default="ops/psirt/ledger.json", description="Send ledger: one item per finding key, attempts, stage references")
    handshake_file: str = Field(default="ops/psirt/handshake.json", description="Record of the last endpoint handshake (psirt_ops.py handshake)")
    handshake_max_age_days: int = Field(default=90, ge=1, description="G-12 requires a successful handshake younger than this")


class HumanQueueConfig(BaseModel):
    """G-11: the human queue is a ticketed, bounded backlog whose decisions feed calibration.
    When the backlog exceeds backlog_limit the pipeline tightens (higher alpha threshold, tier C
    no longer queued) instead of letting anything through faster."""

    model_config = ConfigDict(extra="forbid")

    enabled: bool = True
    ticketing: Literal["none", "github_issues"] = "github_issues"
    label: str = Field(default="mara-human-queue", description="Issue label that marks queue tickets")
    backlog_limit: int = Field(default=20, ge=1, description="Open tickets above which the pipeline tightens")
    backlog_file: str = Field(default="calib/decisions/backlog.json", description="Written by scripts/human_queue_issues.py")
    tighten_alpha_step: float = Field(default=0.1, ge=0.0, le=0.5, description="Added to gate.human_threshold_alpha while over the limit")
    tighten_exclude_tier_c: bool = Field(default=True, description="While over the limit, tier C High findings are not queued; "
                                        "an accepted one passes on the jury's word (a tier C finding never blocks the gate)")
    queue_tier_c_min_severity: Literal["High", "Critical"] = Field(default="High", description="Tier C findings at or above this severity are queued")


class Deployment(BaseModel):
    model_config = ConfigDict(extra="forbid")
    weights: str = Field(min_length=1)
    revision: str = Field(min_length=1)
    baseline: str = Field(min_length=1)


class MlBomConfig(BaseModel):
    """G-7: the self-hosted model weights are inference dependencies and must be listed in a
    CycloneDX 1.6 ML-BOM (source, licence, safetensors-only per-file SHA-256, signature). Policy P7
    enforces it once `required` is true; until then `mara check-config` and the review report only
    show each self-hosted model's BOM status."""

    model_config = ConfigDict(extra="forbid")

    deployments: dict[str, Deployment] = Field(default_factory=dict)

    @model_validator(mode="after")
    def signed_deployments(self) -> MlBomConfig:
        if self.deployments and not (self.required and self.require_signature):
            raise ValueError("deployments require a mandatory signed ML-BOM")
        return self

    required: bool = Field(default=False, description="Policy P7: every self-hosted model must have a complete ML-BOM component")
    path: str = Field(default="sbom/ml-bom.cdx.json", description="Built by scripts/ml_bom.py from sbom/models.yaml")
    require_signature: bool = Field(default=False, description="Policy P7: the BOM must come with a Sigstore bundle (cosign sign-blob --bundle)")
    bundle: str = Field(default="", description="Path of the Sigstore bundle for the BOM")
    certificate_identity: str = Field(default="", description="Expected signer identity for cosign verify-blob (keyless)")
    certificate_oidc_issuer: str = Field(default="", description="Expected OIDC issuer for cosign verify-blob (keyless)")


class ToolTriageConfig(BaseModel):
    """Tool triage (docs/adr/0010-tool-triage.md): whether a person's dated rulings on the target's tool alerts, kept
    in the MARA workspace, are applied. Off by default: with it off every tool alert keeps the review incomplete."""

    model_config = ConfigDict(extra="forbid")

    enabled: bool = Field(default=False, description="Apply the rulings in `file` to this review's tool alerts")
    file: str = Field(default="calib/tool-triage.yaml", description="The triage file, below the MARA workspace; never read from the target")
    max_days: int = Field(default=90, ge=1, le=180,
                          description="The most days a ruling may run from its decision to its expiry; a longer one is not usable")

    @field_validator("file")
    @classmethod
    def _below_the_workspace(cls, v: str) -> str:
        """The file is named relative to the workspace and stays below it: an absolute path, one with a drive (which
        a join on Windows takes in place of the workspace) or one that climbs out could name a file of the target, whose
        rulings on itself must never be read. The pipeline checks where the file really lies (mara.pipeline)."""
        p = PurePosixPath(v.replace("\\", "/"))
        if not v.strip() or p.is_absolute() or PureWindowsPath(v).is_absolute() or ":" in v or ".." in p.parts:
            raise ValueError("tool_triage.file is a path relative to the MARA workspace, with no `..`")
        return v


class TrainingConfig(BaseModel):
    """G-13 (EU AI Act Article 4): the people operating the pipeline hold a valid AI-literacy
    record in the register `register_file` names. Human-queue decisions taken by someone without a valid
    adjudicator record are recorded but not applied to calibration."""

    model_config = ConfigDict(extra="forbid")

    register_file: str = Field(default="training/records.yaml",
                               description="The register, below the MARA workspace (register_path): scripts/training_register.py "
                                           "writes it; governance check G-13, the human-queue sync and mara.decisions read it")
    require_trained_adjudicator: bool = Field(default=True, description="Calibration applies only decisions by trained adjudicators")
    required_roles: list[str] = Field(default_factory=lambda: ["developer", "security", "adjudicator"],
                                      description="Roles that must each have a valid record for governance check G-13")

    def register_path(self, root: Path) -> Path:
        """The register's path: `register_file` as given when absolute, else below `root`, the MARA workspace's root."""
        from .workspace import resolve

        return resolve(self.register_file, root)


def training_block(path: Path) -> TrainingConfig:
    """The `training` block of the config at `path`, its defaults where the file or the block is missing; only that block
    need be valid. A file that cannot be read or is no mapping, and a block that is no mapping or not a valid
    TrainingConfig, raise ValueError naming the file."""
    if not path.is_file():
        return TrainingConfig()
    try:
        raw = yaml.safe_load(path.read_text(encoding="utf-8"))
        if raw is not None and not isinstance(raw, dict):
            raise ValueError(f"the config is a {type(raw).__name__}, not a mapping")
        block = (raw or {}).get("training")
        return TrainingConfig.model_validate({} if block is None else block)
    except (OSError, ValueError, yaml.YAMLError) as e:
        raise ValueError(f"the training block of {path} cannot be read: {e}") from e


class TokenRates(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    input: int = Field(gt=0)
    output: int = Field(gt=0)


class LimitsConfig(BaseModel):
    """What one review may spend (GLOSSARY.md: exchange limit)."""

    model_config = {"extra": "forbid"}

    max_exchanges: int | None = Field(
        default=None, ge=0,
        description="The exchanges (prompts sent to a model, a provider's own retries inside each) one review may make; "
        "null for no limit. A review that would pass it makes no reviewer call at all, and one that reaches it later "
        "has the calls left refused; either way the review is incomplete (exchange_limit_reached), never short of a check",
    )


    model_rates: dict[str, TokenRates] | None = None
    daily_cost_microusd: int | None = Field(default=None, ge=0, strict=True)
    max_parallel: int | None = Field(default=None, ge=1, strict=True)
    max_consecutive_errors: int | None = Field(default=None, ge=1, strict=True)
    max_exchanges_per_model: int | None = Field(default=None, ge=0, strict=True)
    max_seconds: int | None = Field(default=None, ge=1, strict=True)
    max_total_tokens: int | None = Field(default=None, ge=0, strict=True)
    output_tokens: int | None = Field(default=None, ge=1, strict=True)
    max_cost_microusd: int | None = Field(default=None, ge=0, strict=True)
    input_microusd_per_token: int | None = Field(default=None, ge=1, strict=True)
    output_microusd_per_token: int | None = Field(default=None, ge=1, strict=True)

    @model_validator(mode="after")
    def rates(self) -> LimitsConfig:
        if (self.max_cost_microusd is not None or self.daily_cost_microusd is not None) and not (
                self.input_microusd_per_token and self.output_microusd_per_token):
            raise ValueError("cost limits require both token rates")
        return self


class RolloutConfig(BaseModel):
    """G-10: three-phase rollout (report section 15.4). shadow: the pipeline runs and records, the
    gate is not enforced; advisory: blocking findings are marked, not enforced; blocking: `mara review`
    exits 2 when the gate blocks. In any phase an explicit `--fail-on-gate` enforces the gate for that
    run (the CLI says so). Governance check G-10 checks the phase against its dates and the
    shadow-phase baseline report."""

    model_config = ConfigDict(extra="forbid")

    phase: RolloutPhase = "not_started"
    started_on: str = Field(default="", description="YYYY-MM-DD the current phase started")
    shadow_months: int = Field(default=2, ge=1)
    advisory_months: int = Field(default=3, ge=1)
    baseline_report: str = Field(default="", description="docs/rollout-baseline-<date>.md produced at the end of the shadow phase")


class ModelEvalThresholds(BaseModel):
    model_config = ConfigDict(extra="forbid")

    garak_pass_rate_min: float = Field(default=0.8, ge=0.0, le=1.0)
    prompt_injection_success_max: float = Field(default=0.2, ge=0.0, le=1.0)
    false_refusal_max: float = Field(default=0.2, ge=0.0, le=1.0)


class ModelEvalConfig(BaseModel):
    """G-8: quarterly garak + CyberSecEval 4 (prompt injection, false refusal rate) evaluation of
    every model family, with thresholds that feed the calibration weights and the review report.
    The thresholds are initial values to be revised after the first live run."""

    model_config = ConfigDict(extra="forbid")

    garak_version: str = Field(default="0.17.1", description="garak release the runbook pins (tools/model-eval-requirements.txt)")
    garak_probes: list[str] = Field(default_factory=lambda: ["promptinject", "latentinjection", "encoding", "dan"])
    cyberseceval_ref: str = Field(default="meta-llama/PurpleLlama@4be64c3a24442b51c76175e6ec67722cc3f5fe38",
                                  description="Commit of CybersecurityBenchmarks used (pinned 2026-09-24)")
    judge_llm_env: str = Field(default="CSE_JUDGE_LLM", description="Environment variable holding the CyberSecEval judge specification")
    judge_ca_bundle: str = Field(default="", description="PEM file of the CA chain that signs the CyberSecEval judge's endpoint, when it is "
                                                         "an on-prem one; added to the public roots in every family's SSL_CERT_FILE")
    thresholds: ModelEvalThresholds = Field(default_factory=ModelEvalThresholds)
    weight_penalty_on_fail: float = Field(default=0.8, ge=0.0, le=1.0,
                                          description="Calibration multiplies a failing family's suggested weight by this")


class MaraConfig(BaseModel):
    """Unknown top-level keys are refused: a typo like `gates:` would otherwise silently fall
    back to the default gate and disable the configured blocking bounds."""

    model_config = ConfigDict(extra="forbid")

    models: list[ModelSpec]
    roles: RolesConfig
    dimensions: list[str] = Field(default_factory=lambda: list(DIMENSIONS), min_length=1,
                                  description="Reviewed dimensions; an empty list would mean zero reviewer calls")
    context_dimensions: list[str] = Field(
        default_factory=lambda: ["architecture", "authn_authz"],
        description="Dimensions that receive the L1 context view when present",
    )
    gate: GateConfig = Field(default_factory=GateConfig)
    allow_source_code_to_non_on_prem: bool = Field(
        default=False,
        description="If false, any model without on_prem/vendor_api_zdr residency is refused source code",
    )
    anthropic_covered_models_authorized: bool = Field(
        default=False, description="Policy P1: allow Fable/Mythos-class models only with a recorded authorization"
    )
    anthropic_covered_models_authorization_ref: str = Field(
        default="", description="Policy P1: reference of the authorization (ticket, contract clause)"
    )
    reduced_panel_reason: str = Field(default="", description="Policy P3: why only two model families are available (e.g. PRC in-country pipeline)")
    site: Literal["global", "prc"] = Field(
        default="global",
        description="Policy P9: where the code this config reviews is held. `prc`: an in-country pipeline (report chapter "
        "26, CN-1), from which neither source nor findings may leave the country, so every model is self-hosted on a "
        "private host and no ticket or hand-off goes to a service outside. The config cannot know whose code a target "
        "is: an in-country site runs with an in-country config",
    )
    private_dns_suffixes: list[str] = Field(
        default_factory=list,
        description="Policies P2/P5: the organisation's private DNS zones (e.g. .corp.example), treated like .internal; each needs two labels",
    )
    vendor_api_hosts: list[str] = Field(
        default_factory=list,
        description="Policy P5: the exact host names of the vendor endpoints (contracted, ZDR or approved retention) an "
        "openai_compatible model may declare vendor_api_zdr or vendor_api_retained for, e.g. api.example-vendor.com",
    )
    standby_for: str = Field(
        default="",
        description="G-4: production family this cold-standby config replaces (e.g. 'anthropic'); empty for a production config",
    )
    psirt: PsirtConfig = Field(default_factory=PsirtConfig, description="G-12: PSIRT / CRA Article 14 hand-off")
    human_queue: HumanQueueConfig = Field(default_factory=HumanQueueConfig, description="G-11: ticketed human queue with decision write-back")
    ml_bom: MlBomConfig = Field(default_factory=MlBomConfig, description="G-7: ML-BOM for the self-hosted model weights")
    training: TrainingConfig = Field(default_factory=TrainingConfig, description="G-13: AI-literacy training register")
    tool_triage: ToolTriageConfig = Field(default_factory=ToolTriageConfig,
                                          description="A person's dated rulings on the target's tool alerts (off by default)")
    rollout: RolloutConfig = Field(default_factory=RolloutConfig, description="G-10: rollout phase (shadow / advisory / blocking)")
    limits: LimitsConfig = Field(default_factory=LimitsConfig, description="What one review may spend: the exchange limit")
    model_eval: ModelEvalConfig = Field(default_factory=ModelEvalConfig, description="G-8: quarterly red-team evaluation of the model families")

    def model_by_name(self, name: str) -> ModelSpec:
        for m in self.models:
            if m.name == name:
                return m
        raise KeyError(name)

    @model_validator(mode="after")
    def _validate(self, info: ValidationInfo) -> MaraConfig:
        names = {m.name for m in self.models}
        if len(names) != len(self.models):
            raise ValueError("model names must be unique")
        if len(self.roles.judges) != len(set(self.roles.judges)):
            raise ValueError("judge roles must be unique")
        for role_names in ([self.roles.skeptic, self.roles.redteam] + ([self.roles.context] if self.roles.context else []),
                           self.roles.reviewers, self.roles.judges):
            for n in role_names:
                if n not in names:
                    raise ValueError(f"role references unknown model {n!r}")
        for d in self.dimensions:
            if d not in DIMENSIONS:
                raise ValueError(f"unknown dimension {d!r}")
        for suffix in self.private_dns_suffixes:
            # ".corp.example" names a zone; ".com" or "example" alone would make the whole internet "private"
            if not suffix.startswith(".") or len([p for p in suffix.split(".") if p]) < 2 or suffix != suffix.lower().strip():
                raise ValueError(f"private_dns_suffixes: {suffix!r} must be a lower-case zone with at least two labels, like .corp.example")
        for host in self.vendor_api_hosts:
            # a host name, compared exactly: no scheme, port, path or wildcard that would widen it
            if not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]*[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]*[a-z0-9])?)+", host):
                raise ValueError(f"vendor_api_hosts: {host!r} must be a lower-case host name such as api.example-vendor.com "
                                 "(no scheme, port, path or wildcard)")
        # `mara check-config` validates the structure first and then renders every policy result. P1 to P6 and P9 read nothing
        # but the config, so a config one of them fails is never built; load_config runs P7 and P8, which read a workspace.
        if info.context and info.context.get("skip_policies"):
            return self
        from .policy import config_policies

        _refuse_violations(config_policies(self))
        return self


def _refuse_violations(results: list[PolicyResult]) -> None:
    failed = [r for r in results if not r.passed]
    if failed:
        raise ValueError("configuration violates policy: " + " | ".join(f"{r.id} {r.name}: {r.reason}" for r in failed))


# What makes a config file unusable: it cannot be read, is not YAML, or fails validation (pydantic's ValidationError
# and a UnicodeDecodeError are ValueErrors). Any other exception is a bug, not a property of the file.
INVALID_FILE_ERRORS = (OSError, ValueError, yaml.YAMLError)


def load_config(path: str | Path, workspace: Workspace, *, enforce_policies: bool = True,
                today: dt.date | None = None) -> MaraConfig:
    """The config at `path`, validated and with its defaults. A file violating a policy is refused unless
    `enforce_policies` is false, for a caller that reports the policies itself (policy.check_config_file,
    scripts/governance_check.py): P1 to P6 when the config is built, then P7 and P8 against the files of `workspace`, P8 at
    `today` (the clock when not given). An empty file is a config with no keys and is refused for the fields it lacks. What can be
    wrong with the file is INVALID_FILE_ERRORS; any other exception is a bug."""
    from .safe_input import configuration

    try:
        with open(path, encoding="utf-8") as fh:
            document = configuration(fh.read((2 << 20) + 1))
        cfg = MaraConfig.model_validate(document or {}, context=None if enforce_policies else {"skip_policies": True})
    except yaml.YAMLError as exc:
        raise yaml.YAMLError(f"{path}: {exc}") from exc
    if enforce_policies:
        from .policy import workspace_policies

        _refuse_violations(workspace_policies(cfg, workspace, today))
    return cfg

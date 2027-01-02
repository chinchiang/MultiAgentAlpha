"""Policy-as-code for the MARA configuration (Appendix E, prompt 6; governance G-2, G-3, G-7, G-12).

Every policy is evaluated on its own, so `mara check-config` and the workbench's environment page can list all
violations at once (evaluate_policies, or check_config_file for a config file). A policy is a function of the parsed
configuration and never reaches the network. P1 to P6 and P9 read nothing else (config_policies), and `MaraConfig`
refuses to build a config one of them fails. P7 reads the ML-BOM and its signature bundle of the workspace it is given,
P8 that workspace's calib/latest.json at the `today` it is given (workspace_policies; the clock when not given), and `load_config`
refuses a config one of them fails. check_config_file reads the config file it is given.
"""

from __future__ import annotations

import datetime as dt
import ipaddress
import json
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import urlparse

from .config import INVALID_FILE_ERRORS, MaraConfig, load_config
from .evidence import Future, Header, NoDate, NotLive, Stale, standing
from .schemas import ModelFamily
from .scoring.jury import Jury, lone_family_decisions
from .workspace import Workspace, resolve

COVERED_MODEL_MARKERS = ("fable", "mythos")
PRIVATE_SUFFIXES = (".internal", ".local", ".lan")
MAX_SELF_JUDGE_DISCOUNT = 0.5
MIN_HUMAN_THRESHOLD_ALPHA = 0.3
# P4's bounds on the settings that decide whether a finding the judges call real is accepted
# (docs/adr/0012-gate-bounds.md): a judge's weight, the accept threshold (above the minimum, at most the maximum) and
# the quorum of independent judges
MIN_JUDGE_WEIGHT = 0.25
MIN_ACCEPT_THRESHOLD = 0.5
MAX_ACCEPT_THRESHOLD = 0.6667  # two of three equally weighted independent judges, as weighted_consensus rounds it, still accept
MIN_INDEPENDENT_JUDGES = 2
MIN_FAMILIES = 3
AAT_EVIDENCE = Path("calib/latest.json")  # below the MARA workspace root (mara.workspace.resolve)
# scripts/calibrate.py::alternative_annotator_test tags its result with this; P8 accepts no other.
# The untagged first version tested agreement against a fixed 0.5 baseline (a constant labeller
# could pass) and never looked at the rejections P8 unlocks, so its "passed" is not evidence.
AAT_METHOD = "chance-corrected-agreement+rejection-miss-bound/v2"


@dataclass(frozen=True)
class PolicyResult:
    id: str
    name: str
    passed: bool
    reason: str


# RFC 1918, loopback and IPv6 unique-local only. ipaddress' is_private also admits link-local
# (169.254/16, fe80::/10), the documentation ranges and other special-purpose blocks, which are
# no evidence of an on-prem inference host.
PRIVATE_NETWORKS = tuple(ipaddress.ip_network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8",
                                                         "::1/128", "fc00::/7"))
# Vendor APIs of the PRC-affiliated families (policy P2): never a destination for source code.
PRC_VENDOR_API_HOSTS = ("deepseek.com", "dashscope.aliyuncs.com", "dashscope-intl.aliyuncs.com", "bigmodel.cn", "z.ai")
PRC_MODEL_MARKERS = ("deepseek", "qwen", "glm")


def _host(url: str) -> str:
    try:
        return (urlparse(url).hostname or "").lower().rstrip(".")
    except ValueError:
        return ""


def _is_vendor_api(host: str) -> bool:
    return any(host == h or host.endswith("." + h) for h in PRC_VENDOR_API_HOSTS)


def _host_is_private(url: str, extra_suffixes: tuple[str, ...] = ()) -> tuple[bool, str]:
    """extra_suffixes: the organisation's private DNS zones from the config (private_dns_suffixes)."""
    host = _host(url)
    if not host:
        return False, "base_url has no host (or cannot be parsed)"
    if _is_vendor_api(host):
        return False, f"host {host} is a DeepSeek/Qwen vendor API"
    if host == "localhost" or host.endswith(PRIVATE_SUFFIXES):
        return True, f"host {host} is a private name"
    if extra_suffixes and host.endswith(tuple(extra_suffixes)):
        return True, f"host {host} is in a private DNS zone the config declares ({', '.join(extra_suffixes)})"
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        return False, f"host {host} is neither RFC 1918, loopback nor a .internal/.local/.lan name"
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped:
        ip = ip.ipv4_mapped  # ::ffff:10.0.0.1 is judged as 10.0.0.1
    if any(ip in net for net in PRIVATE_NETWORKS if net.version == ip.version):
        return True, f"host {host} is RFC 1918, loopback or IPv6 unique-local"
    return False, f"host {host} is not RFC 1918, loopback or IPv6 unique-local (public, link-local and documentation addresses are refused)"


def p1_covered_models(cfg: MaraConfig) -> PolicyResult:
    # Claude on Bedrock counts too: the authorization concerns the model class, not the transport
    covered = [m for m in cfg.models if m.provider in ("anthropic", "bedrock") and any(k in m.model.lower() for k in COVERED_MODEL_MARKERS)]
    if not covered:
        return PolicyResult("P1", "covered-models", True, "no Fable/Mythos-class Anthropic model configured")
    names = ", ".join(f"{m.name}({m.model})" for m in covered)
    if cfg.anthropic_covered_models_authorized and cfg.anthropic_covered_models_authorization_ref.strip():
        return PolicyResult("P1", "covered-models", True, f"{names} allowed under authorization {cfg.anthropic_covered_models_authorization_ref}")
    return PolicyResult(
        "P1", "covered-models", False,
        f"{names} are Covered Models (30-day retention, not ZDR-eligible); set anthropic_covered_models_authorized: true "
        "and anthropic_covered_models_authorization_ref to use them",
    )


PRC_AFFILIATED = (ModelFamily.DEEPSEEK, ModelFamily.QWEN, ModelFamily.GLM)


def _prc_affiliated(m) -> bool:
    """By what the model is, not only by what the config declares: the family, a DeepSeek/Qwen
    model id, or a DeepSeek/Qwen vendor API host. `family: other` must not switch P2 off."""
    return (m.family in PRC_AFFILIATED or any(k in m.model.lower() for k in PRC_MODEL_MARKERS)
            or _is_vendor_api(_host(m.base_url or "")))


def p2_deepseek_on_prem(cfg: MaraConfig) -> PolicyResult:
    """PRC-affiliated families (DeepSeek, and Qwen when used as a cold standby) run only as
    self-hosted weights on private endpoints; never the vendor API. A model that is one of them
    by its id or host but declares another family fails: the family drives the panel-diversity
    and judging rules, so a misdeclared family is itself a violation."""
    problems, notes = [], []
    for m in cfg.models:
        if not _prc_affiliated(m):
            continue
        if m.family not in PRC_AFFILIATED and m.provider != "mock":
            problems.append(f"{m.name}: model {m.model!r} at {_host(m.base_url or '') or 'no host'} is DeepSeek/Qwen "
                            f"but declares family {m.family.value!r}")
            continue
        if m.provider == "mock":
            notes.append(f"{m.name}: mock provider, exempt")
            continue
        if m.provider != "openai_compatible":
            problems.append(f"{m.name}: provider must be openai_compatible (self-hosted), got {m.provider}")
            continue
        ok, why = _host_is_private(m.base_url or "", tuple(cfg.private_dns_suffixes))
        (notes if ok else problems).append(f"{m.name}: {why}")
    if not any(_prc_affiliated(m) for m in cfg.models):
        return PolicyResult("P2", "deepseek-on-prem", True, "no DeepSeek/Qwen model configured")
    if problems:
        return PolicyResult("P2", "deepseek-on-prem", False, "; ".join(problems))
    return PolicyResult("P2", "deepseek-on-prem", True, "; ".join(notes))


def p3_panel_size(cfg: MaraConfig) -> PolicyResult:
    from .bias.diversity import identity_conflicts

    entries = [{"family": m.family.value, "model": m.model, "type": m.provider} for m in cfg.models]
    if collisions := identity_conflicts(entries):
        return PolicyResult("P3", "panel-size", False, f"ambiguous model identity across families {sorted(collisions)}")
    rev = {cfg.model_by_name(n).family for n in cfg.roles.reviewers}
    jud = {cfg.model_by_name(n).family for n in cfg.roles.judges}
    n_rev, n_jud = len(rev), len(jud)
    judge_families = [cfg.model_by_name(n).family.value for n in cfg.roles.judges]
    if len(judge_families) != len(jud):
        # the jury counts one vote per family and pass: two judges of one family give that family two forward and
        # two reverse votes on every finding, and scoring discards such a family entirely
        return PolicyResult("P3", "panel-size", False,
                            f"each judge must come from a different model family, got {sorted(judge_families)}")
    skeptic_fam = cfg.model_by_name(cfg.roles.skeptic).family
    if n_rev == 1 and skeptic_fam in rev:
        return PolicyResult("P3", "panel-size", False, "skeptic shares the only reviewer family (self-preference)")
    if n_rev >= MIN_FAMILIES and n_jud >= MIN_FAMILIES:
        return PolicyResult("P3", "panel-size", True, f"reviewers span {n_rev} families, judges {n_jud}")
    if n_rev >= 2 and n_jud >= 2 and cfg.reduced_panel_reason.strip():
        return PolicyResult("P3", "panel-size", True, f"reduced panel ({n_rev}/{n_jud} families) justified: {cfg.reduced_panel_reason.strip()}")
    return PolicyResult(
        "P3", "panel-size", False,
        f"reviewers span {n_rev} model families and judges {n_jud}; at least {MIN_FAMILIES} required "
        "(exactly 2 is allowed only with a non-empty reduced_panel_reason)",
    )


def p4_gate_bounds(cfg: MaraConfig) -> PolicyResult:
    """P4: the settings that can loosen the jury within their bounds (docs/adr/0012-gate-bounds.md): the self-family
    discount, the agreement below which a finding goes to a human, every judge's weight (a model that only reviews is
    not read by the jury, so not bounded), the accept threshold and the quorum of independent judges. It also refuses
    judge weights under which a lone judge family decides a jury outcome (mara.scoring.jury.lone_family_decisions,
    docs/adr/0015-lone-judge-family.md), naming the first such decision. Each setting out of bounds is named in the
    reason."""
    gate = cfg.gate
    problems = []
    if gate.self_judge_discount > MAX_SELF_JUDGE_DISCOUNT:
        problems.append(f"gate.self_judge_discount={gate.self_judge_discount} exceeds {MAX_SELF_JUDGE_DISCOUNT}")
    if gate.human_threshold_alpha < MIN_HUMAN_THRESHOLD_ALPHA:
        problems.append(f"gate.human_threshold_alpha={gate.human_threshold_alpha} below {MIN_HUMAN_THRESHOLD_ALPHA}")
    for name in cfg.roles.judges:
        m = cfg.model_by_name(name)
        if m.weight < MIN_JUDGE_WEIGHT:
            problems.append(f"judge {m.name}: weight={m.weight} below {MIN_JUDGE_WEIGHT}")
    if not MIN_ACCEPT_THRESHOLD < gate.accept_threshold <= MAX_ACCEPT_THRESHOLD:
        problems.append(f"gate.accept_threshold={gate.accept_threshold} not above {MIN_ACCEPT_THRESHOLD} and at most {MAX_ACCEPT_THRESHOLD}")
    if gate.min_independent_judges < MIN_INDEPENDENT_JUDGES:
        problems.append(f"gate.min_independent_judges={gate.min_independent_judges} below {MIN_INDEPENDENT_JUDGES}")
    jury = Jury.from_config(cfg)
    decisions = lone_family_decisions(jury, [cfg.model_by_name(n).family for n in cfg.roles.reviewers],
                                      accept_threshold=gate.accept_threshold, alpha_threshold=gate.human_threshold_alpha)
    if decisions:
        first = decisions[0]
        weights = ", ".join(f"{f.value} {jury.weights[f]}" for f in (first.family, *first.against))
        more = len(decisions) - 1
        problems.append(f"judge family {first.family.value} alone {first.decision} a finding against "
                        f"{', '.join(f.value for f in first.against)} (weights {weights})"
                        + (f" ({more} more such decision{'s' if more > 1 else ''})" if more else ""))
    if problems:
        return PolicyResult("P4", "gate-bounds", False, "; ".join(problems))
    return PolicyResult("P4", "gate-bounds", True,
                        f"self_judge_discount={gate.self_judge_discount}, human_threshold_alpha={gate.human_threshold_alpha}, "
                        f"accept_threshold={gate.accept_threshold}, min_independent_judges={gate.min_independent_judges}, "
                        f"judge weights at least {MIN_JUDGE_WEIGHT}, no lone judge family decides a jury outcome")


def p5_data_residency(cfg: MaraConfig) -> PolicyResult:
    if cfg.allow_source_code_to_non_on_prem:
        return PolicyResult("P5", "data-residency", True, "allow_source_code_to_non_on_prem is true (explicit override)")
    bad = [f"{m.name}: data_residency={m.data_residency}" for m in cfg.models
           if m.provider != "mock" and m.data_residency not in ("on_prem", "vendor_api_zdr", "vendor_api_retained")]
    retained = []
    for m in cfg.models:
        if m.provider == "mock" or m.data_residency != "vendor_api_retained":
            continue
        # a per-model, recorded exception: the vendor keeps prompts for a while (abuse monitoring) but the
        # organisation approved sending source code to this one model; it never widens P5 for any other
        if not m.retention_approval_ref.strip():
            bad.append(f"{m.name}: data_residency=vendor_api_retained needs retention_approval_ref (ticket or contract clause)")
        else:
            retained.append(f"{m.name} (approval {m.retention_approval_ref.strip()})")
    # on_prem is a claim about where the weights run; it must match the endpoint: a self-hosted
    # OpenAI-compatible server on a private host. A public URL declared on_prem is not on-prem.
    for m in cfg.models:
        if m.provider == "mock" or m.data_residency != "on_prem":
            continue
        if m.provider != "openai_compatible":
            bad.append(f"{m.name}: data_residency=on_prem but provider {m.provider} is a vendor API")
            continue
        ok, why = _host_is_private(m.base_url or "", tuple(cfg.private_dns_suffixes))
        if not ok:
            bad.append(f"{m.name}: data_residency=on_prem but {why}")
    # vendor_api_zdr / vendor_api_retained are claims about a vendor's contract. The SDK providers call a
    # fixed vendor endpoint; an openai_compatible model sends the code (and its api_key_env value as the
    # bearer token) to whatever base_url says, so the claim only holds for a host the config names as a
    # contracted vendor endpoint, never for any HTTPS host at all.
    vendor_hosts = set(cfg.vendor_api_hosts)
    for m in cfg.models:
        if m.provider != "openai_compatible" or m.data_residency not in ("vendor_api_zdr", "vendor_api_retained"):
            continue
        host = _host(m.base_url or "")
        if host not in vendor_hosts:
            bad.append(f"{m.name}: data_residency={m.data_residency} but host {host or '(none)'} is not in vendor_api_hosts "
                       "(the vendor endpoints the organisation's contract covers)")
    if bad:
        return PolicyResult("P5", "data-residency", False,
                            "source code may only be sent to on_prem or vendor_api_zdr models, or to a vendor_api_retained "
                            "model with a recorded approval: " + "; ".join(bad))
    if retained:
        return PolicyResult("P5", "data-residency", True,
                            "every non-mock model is on_prem or vendor_api_zdr, except approved vendor_api_retained: " + ", ".join(retained))
    return PolicyResult("P5", "data-residency", True, "every non-mock model is on_prem or vendor_api_zdr")


PSIRT_ALLOWED_TIERS = ("A", "B")
PSIRT_ALLOWED_SEVERITIES = ("Critical", "High")


def p6_psirt_scope(cfg: MaraConfig) -> PolicyResult:
    """G-12: the PSIRT hand-off, when enabled, must be narrow (tier A/B, Critical/High) so review
    false positives do not consume PSIRT judgement, must go over HTTPS, and must never carry an
    inline secret."""
    ps = cfg.psirt
    if not ps.enabled:
        return PolicyResult("P6", "psirt-scope", True, "PSIRT hand-off disabled (G-12 not yet wired; see governance check)")
    problems = []
    parsed = urlparse(ps.webhook_url)
    if parsed.scheme.lower() != "https" or not parsed.hostname:
        problems.append(f"webhook_url must be https:// with a host (got {ps.webhook_url!r})")
    elif parsed.username or parsed.password or parsed.query or parsed.fragment:
        problems.append("webhook_url must not carry embedded credentials, query parameters or a fragment")
    if not ps.product.strip():
        problems.append("product identifier is empty")
    if not ps.token_env.strip():
        problems.append("token_env is empty; the bearer token must come from the environment")
    bad_t = [x for x in ps.trigger_tiers if x not in PSIRT_ALLOWED_TIERS]
    bad_s = [x for x in ps.trigger_severities if x not in PSIRT_ALLOWED_SEVERITIES]
    if bad_t or not ps.trigger_tiers:
        problems.append(f"trigger_tiers must be a non-empty subset of {list(PSIRT_ALLOWED_TIERS)} (got {ps.trigger_tiers})")
    if bad_s or not ps.trigger_severities:
        problems.append(f"trigger_severities must be a non-empty subset of {list(PSIRT_ALLOWED_SEVERITIES)} (got {ps.trigger_severities})")
    if problems:
        return PolicyResult("P6", "psirt-scope", False, "; ".join(problems))
    return PolicyResult("P6", "psirt-scope", True,
                        f"PSIRT hand-off for product {ps.product!r}: tiers {ps.trigger_tiers}, severities {ps.trigger_severities}, "
                        f"token from ${ps.token_env}, {ps.early_warning_hours} h early warning")


def p7_ml_bom(cfg: MaraConfig, workspace: Workspace) -> PolicyResult:
    """G-7: every self-hosted model (mara.mlbom.self_hosted_models) must be a complete machine-learning-model
    component in the CycloneDX ML-BOM (safetensors-only per-file SHA-256, licence, source, signature
    method), and the BOM must be signed when require_signature is set. Reads the BOM file, never
    the network. Until ml_bom.required is true the policy only reports."""

    from .mlbom import STATUS_COMPLETE, status_for_config

    mb = cfg.ml_bom
    base = workspace.root
    statuses = status_for_config(cfg, base)
    if not statuses:
        return PolicyResult("P7", "ml-bom", True, "no self-hosted model configured; nothing to list in an ML-BOM")
    complete = [n for n, s in statuses.items() if s.status == STATUS_COMPLETE]
    summary = "; ".join(f"{n}({s.model_id}) {s.status}" for n, s in statuses.items())
    if not mb.required:
        return PolicyResult("P7", "ml-bom", True,
                            f"not required yet; {len(complete)}/{len(statuses)} self-hosted models have a complete component in {mb.path}: {summary}")
    problems = [f"{n}({s.model_id}): " + "; ".join(s.problems) for n, s in statuses.items() if s.status != STATUS_COMPLETE]
    if mb.require_signature:
        if not mb.bundle.strip():
            problems.append("require_signature is set but ml_bom.bundle is empty")
        elif not resolve(mb.bundle, base).exists():  # the workspace, like the BOM itself (mlbom.status_for_config)
            problems.append(f"signature bundle {mb.bundle} not found")
        else:
            # offline: the bundle must be for this BOM. The signature itself is verified by cosign when a review
            # runs (mlbom.verify_signature); P7 runs on every config load and never reaches the network
            from .mlbom import bundle_digest_matches

            ok, why = bundle_digest_matches(resolve(mb.path, base), resolve(mb.bundle, base))
            if not ok:
                problems.append(why)
        if not mb.certificate_identity.strip() or not mb.certificate_oidc_issuer.strip():
            problems.append("require_signature needs certificate_identity and certificate_oidc_issuer for keyless verification")
    if problems:
        return PolicyResult("P7", "ml-bom", False, "; ".join(problems))
    sig = f", signature bundle {mb.bundle}" if mb.require_signature else ""
    return PolicyResult("P7", "ml-bom", True, f"{len(complete)}/{len(statuses)} self-hosted models complete in {mb.path}{sig}: {summary}")


def p8_unsupervised_reject(cfg: MaraConfig, workspace: Workspace, today: dt.date | None = None) -> PolicyResult:
    """Assessment #60: unsupervised rejection needs a passing Alternative Annotator Test.

    `gate.unsupervised_reject_allowed: true` is only valid while the Evidence record `calib/latest.json` (written by
    scripts/calibrate.py) stands (mara.evidence) and records a passing test. While it is false - the default - every
    rejected or dropped finding no human has ruled on goes to the human queue for its rejection review
    (docs/adr/0005-jury-outcome.md). The first thing wrong is said, in this order: the mode, the test, the date.
    """
    if not cfg.gate.unsupervised_reject_allowed:
        return PolicyResult(
            "P8", "unsupervised-reject", True,
            "unsupervised_reject_allowed is false: every rejected or dropped finding goes to the human queue for its "
            "rejection review",
        )
    try:
        latest = json.loads(resolve(AAT_EVIDENCE, workspace.root).read_text(encoding="utf-8"))
        if not isinstance(latest, dict):
            raise ValueError("not a JSON object")
    except (OSError, ValueError):
        return PolicyResult(
            "P8", "unsupervised-reject", False,
            "unsupervised_reject_allowed is true but calib/latest.json is missing or unreadable; "
            "run scripts/calibrate.py --mode live first",
        )
    today = today or dt.date.today()
    header = Header.from_json(latest)
    problems = standing(header, today)
    for problem in problems:
        if isinstance(problem, NotLive):
            return PolicyResult("P8", "unsupervised-reject", False,
                                f"the recorded test ran in mode {problem.mode!r}, not live; a mock run can never justify unsupervised rejection")
    aat = latest.get("aat")
    aat = aat if isinstance(aat, dict) else {}  # a record whose test is of another shape records no passing test
    if aat.get("method") != AAT_METHOD:
        return PolicyResult("P8", "unsupervised-reject", False,
                            f"the recorded test uses method {aat.get('method')!r}, not {AAT_METHOD!r}; rerun scripts/calibrate.py --mode live")
    rejection = aat.get("rejection")
    if not aat.get("passed") or not (isinstance(rejection, dict) and rejection.get("passed")):
        return PolicyResult("P8", "unsupervised-reject", False, "the recorded Alternative Annotator Test did not pass")
    for problem in problems:
        if isinstance(problem, NoDate):
            return PolicyResult("P8", "unsupervised-reject", False, "calib/latest.json has no valid date")
        if isinstance(problem, Future):
            return PolicyResult(
                "P8", "unsupervised-reject", False,
                f"the recorded date {problem.date.isoformat()} is in the future; calib/latest.json must record a real, past run",
            )
        if isinstance(problem, Stale):
            return PolicyResult("P8", "unsupervised-reject", False,
                                f"the test passed {problem.age_days} days ago (limit {problem.limit}); rerun the calibration")
    assert header.date is not None  # a record that stands has a date
    age = (today - header.date).days
    return PolicyResult(
        "P8", "unsupervised-reject", True,
        f"Alternative Annotator Test passed {header.date.isoformat()} ({age} days ago, n={aat.get('n')}, "
        f"agreement={aat.get('agreement')} vs chance {aat.get('chance_agreement')}, p={aat.get('p_value')}; "
        f"{aat['rejection'].get('n')} decided rejections, miss-rate upper bound {aat['rejection'].get('miss_rate_upper')})",
    )


def p9_in_country(cfg: MaraConfig) -> PolicyResult:
    """An in-country pipeline (`site: prc`; report chapter 26, CN-1) sends neither source nor findings out of the
    country. Every model that is not a mock is self-hosted: `openai_compatible`, `on_prem`, on a private host, which no
    setting overrides (`allow_source_code_to_non_on_prem` is refused, where P5 takes it). Findings do not leave as
    tickets on a hosted tracker, and a PSIRT hand-off goes to a private host; the review itself runs its L0 tools
    in-country (mara.tools.runner.run_all: osv-scanner against an offline database, zizmor offline), which the pipeline
    derives from `site` and no setting turns off, so it is not this policy's check. "Private" is what is checked, as P2
    and P5 check it (an RFC 1918 or loopback address, a .internal/.local/.lan name, a zone the config declares): it is
    not a check of where the host stands, and a private name that resolves to a gateway outside the country passes. Nor
    can the config say whose code a target is: a site that reviews in-country code with another config is not caught."""
    if cfg.site != "prc":
        return PolicyResult("P9", "in-country", True, f"site {cfg.site}: no in-country rule applies")
    problems = []
    for m in cfg.models:
        if m.provider == "mock":
            continue
        if m.provider != "openai_compatible" or m.data_residency != "on_prem":
            problems.append(f"{m.name}: provider {m.provider}, data_residency {m.data_residency}; an in-country model is "
                            "openai_compatible and on_prem")
            continue
        ok, why = _host_is_private(m.base_url or "", tuple(cfg.private_dns_suffixes))
        if not ok:
            problems.append(f"{m.name}: {why}")
    if cfg.allow_source_code_to_non_on_prem:
        problems.append("allow_source_code_to_non_on_prem is set: no setting lets source leave an in-country site")
    if cfg.human_queue.enabled and cfg.human_queue.ticketing != "none":
        problems.append(f"human_queue.ticketing is {cfg.human_queue.ticketing}: findings would leave the country as tickets; "
                        "set it to none and decide them from out/human_queue.md")
    if cfg.psirt.enabled:
        ok, why = _host_is_private(cfg.psirt.webhook_url, tuple(cfg.private_dns_suffixes))
        if not ok:
            problems.append(f"psirt.webhook_url: {why}")
    if problems:
        return PolicyResult("P9", "in-country", False, "; ".join(problems))
    return PolicyResult("P9", "in-country", True, "site prc: every model is self-hosted on a private host, and no ticket or "
                        "hand-off leaves the country")


# a function of the config alone: MaraConfig refuses to build a config one of them fails
CONFIG_POLICIES = (
    p1_covered_models,
    p2_deepseek_on_prem,
    p3_panel_size,
    p4_gate_bounds,
    p5_data_residency,
    p6_psirt_scope,
    p9_in_country,
)


def config_policies(cfg: MaraConfig) -> list[PolicyResult]:
    """P1 to P6 and P9, which read nothing but the config."""
    return [p(cfg) for p in CONFIG_POLICIES]


def workspace_policies(cfg: MaraConfig, workspace: Workspace, today: dt.date | None = None) -> list[PolicyResult]:
    """P7 and P8, which read the files of `workspace`, P8 at `today`; load_config runs them once the config is built."""
    return [p7_ml_bom(cfg, workspace), p8_unsupervised_reject(cfg, workspace, today)]


def evaluate_policies(cfg: MaraConfig, workspace: Workspace, today: dt.date | None = None) -> list[PolicyResult]:
    """Every policy result, P1 to P9 in order."""
    return sorted(config_policies(cfg) + workspace_policies(cfg, workspace, today), key=lambda r: int(r.id[1:]))


@dataclass(frozen=True)
class ConfigCheck:
    """A config file as `mara check-config` and the workbench's environment page read it: the config, or why its
    structure is invalid (`error`, the exception's text as it is), and the nine policy results when it is not.
    `passed` holds exactly when `load_config` accepts the file."""

    config: MaraConfig | None
    error: str
    policies: tuple[PolicyResult, ...]
    warnings: tuple[str, ...] = ()  # config_warnings: what the config says that changes nothing; no policy fails for it

    @property
    def structure_ok(self) -> bool:
        return self.config is not None

    @property
    def passed(self) -> bool:
        return self.config is not None and all(r.passed for r in self.policies)


def _independent_seats(cfg: MaraConfig) -> list[tuple[int, int]]:
    """(finder families, judge families independent of them) for every set of reviewer families that could find one
    finding."""
    by_name = {m.name: m.family for m in cfg.models}
    judges = {by_name[n] for n in cfg.roles.judges}
    reviewers = sorted({by_name[n] for n in cfg.roles.reviewers}, key=lambda fam: fam.value)
    out = []
    for mask in range(1, 2 ** len(reviewers)):
        finders = {fam for i, fam in enumerate(reviewers) if mask >> i & 1}
        out.append((len(finders), len(judges - finders)))
    return out


def judging_family_counts(cfg: MaraConfig) -> set[int]:
    """How many judge families can vote on one finding with its quorum met, over every set of reviewer families that
    could have found it, every seat independent of them voting or some of them voided: the counts the agreement proxy
    is ever read on. A finding short of its quorum goes to a human whatever its agreement, so those counts are left
    out; fewer than two families have no agreement to read."""
    least = max(2, cfg.gate.min_independent_judges)  # a voided judge leaves fewer voting, the quorum still met
    return {n for _finders, seats in _independent_seats(cfg) for n in range(least, seats + 1)}


def unreachable_quorum(cfg: MaraConfig) -> str | None:
    """Why no finding can reach its quorum under `cfg`, or None when one can: whichever families find it, fewer judge
    families than `gate.min_independent_judges` are independent of them, and finder corroboration, when it is on, does
    not apply either. Every finding then needs a human, and no review of a target with a finding is complete without
    one ruling each."""
    from .scoring.jury import corroborable

    gate = cfg.gate
    if any(seats >= gate.min_independent_judges or corroborable(finders, seats, gate.min_independent_judges, gate.finder_corroboration)
           for finders, seats in _independent_seats(cfg)):
        return None
    return (f"no finding can reach its quorum: gate.min_independent_judges is {gate.min_independent_judges}, and whichever "
            f"reviewer families find a finding, fewer judge families are independent of them, so every finding needs a "
            f"human; add a judge family that does not review, or decide every finding by hand knowingly")


def inert_tightening(cfg: MaraConfig) -> str | None:
    """Why `human_queue.tighten_alpha_step` changes no outcome under `cfg`, or None when it does or is 0. The agreement
    proxy takes few values (mara.scoring.jury.attainable_agreement): a tightened threshold that no value lies between
    it and the base sends the same findings to a human as the base does."""
    from .scoring.jury import attainable_agreement

    hq, base = cfg.human_queue, cfg.gate.human_threshold_alpha
    if not hq.enabled or hq.tighten_alpha_step == 0:
        return None
    tightened = min(1.0, round(base + hq.tighten_alpha_step, 4))
    counts = sorted(judging_family_counts(cfg))
    moved = [n for n in counts if any(base <= v < tightened for v in attainable_agreement(n))]
    if moved:
        return None
    values = "; ".join(f"{n} judge families: {', '.join(str(v) for v in attainable_agreement(n))}" for n in counts)
    return (f"human_queue.tighten_alpha_step {hq.tighten_alpha_step} changes no outcome: it moves the agreement threshold from "
            f"{base} to {tightened}, and the agreement proxy takes no value between them with this panel"
            + (f" ({values})" if values else " (no finding can reach its quorum on two or more judge families)")
            + "; set it to 0, or to a step that crosses one of those values")


def config_warnings(cfg: MaraConfig) -> tuple[str, ...]:
    """What `cfg` sets that has no effect. A warning fails no policy and refuses no config: `mara check-config` prints it."""
    return tuple(w for w in (unreachable_quorum(cfg), inert_tightening(cfg)) if w)


def check_config_file(path: str | Path, workspace: Workspace) -> ConfigCheck:
    """The structure of the config file `path` and every policy result, whether or not a policy fails, P7 and P8 read
    from `workspace`. A file that cannot be read, is not YAML or fails validation (config.INVALID_FILE_ERRORS) is an invalid
    structure with nothing to evaluate; any other exception is a bug and propagates."""
    try:
        cfg = load_config(path, workspace, enforce_policies=False)
    except INVALID_FILE_ERRORS as e:
        return ConfigCheck(None, str(e), ())
    return ConfigCheck(cfg, "", tuple(evaluate_policies(cfg, workspace)), config_warnings(cfg))

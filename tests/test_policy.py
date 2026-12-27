"""Policy-as-code (Appendix E prompt 6): each policy has a passing and a failing case, and
`mara check-config` lists every violation of the deliberately broken example config."""

import datetime as dt
import json
import re
from pathlib import Path

import pytest
import yaml
from typer.testing import CliRunner

from mara import policy
from mara.cli import app
from mara.config import MaraConfig, load_config
from mara.policy import evaluate_policies
from mara.workspace import Workspace  # noqa: E402
from tests import cli_output

ROOT = Path(__file__).resolve().parents[1]
CONFIGS = sorted([*(ROOT / "config").glob("*.yaml"), *(ROOT / "config" / "examples").glob("*.yaml")])


def _base(**over):
    cfg = {
        "models": [
            {"name": "a", "family": "anthropic", "provider": "anthropic", "model": "claude-opus-5", "data_residency": "vendor_api_zdr"},
            {"name": "d", "family": "deepseek", "provider": "openai_compatible", "model": "deepseek-v3.2",
             "base_url": "https://vllm-deepseek.internal:8000/v1", "data_residency": "on_prem"},
            {"name": "n", "family": "nemotron", "provider": "openai_compatible", "model": "nvidia/nemotron-3-super",
             "base_url": "https://192.168.10.5:8000/v1", "data_residency": "on_prem"},
        ],
        "roles": {"reviewers": ["a", "d", "n"], "skeptic": "n", "redteam": "d", "judges": ["a", "d", "n"]},
    }
    cfg.update(over)
    return cfg


def test_baseline_passes_all_policies():
    cfg = MaraConfig.model_validate(_base())
    assert all(r.passed for r in evaluate_policies(cfg, Workspace(ROOT)))


def test_p1_covered_model_requires_authorization():
    bad = _base()
    bad["models"][0]["model"] = "claude-fable-5-1"
    with pytest.raises(ValueError, match="P1 covered-models"):
        MaraConfig.model_validate(bad)
    ok = dict(bad, anthropic_covered_models_authorized=True, anthropic_covered_models_authorization_ref="LEGAL-2026-017")
    assert MaraConfig.model_validate(ok).anthropic_covered_models_authorized
    half = dict(bad, anthropic_covered_models_authorized=True)  # no reference
    with pytest.raises(ValueError, match="P1"):
        MaraConfig.model_validate(half)


@pytest.mark.parametrize("url", ["https://api.deepseek.com/v1", "https://deepseek.com/v1", "https://8.8.8.8:8000/v1", "https://models.example.com/v1"])
def test_p2_rejects_vendor_api_and_public_hosts(url):
    bad = _base()
    bad["models"][1]["base_url"] = url
    with pytest.raises(ValueError, match="P2 deepseek-on-prem"):
        MaraConfig.model_validate(bad)


@pytest.mark.parametrize("url", ["https://10.0.0.7:8000/v1", "https://172.16.4.4/v1", "https://192.168.1.1:8000/v1", "https://vllm.internal/v1", "http://localhost:8000/v1"])
def test_p2_accepts_private_hosts(url):
    ok = _base()
    ok["models"][1]["base_url"] = url
    assert MaraConfig.model_validate(ok)


@pytest.mark.parametrize("url", ["https://169.254.10.1:8000/v1", "https://192.0.2.10/v1", "https://[fe80::1]:8000/v1",
                                 "https://[2001:db8::1]/v1", "https://dashscope.aliyuncs.com/compatible-mode/v1"])
def test_p2_refuses_link_local_documentation_and_vendor_hosts(url):
    # ipaddress' is_private admits link-local and the documentation ranges; neither is an on-prem host
    bad = _base()
    bad["models"][1]["base_url"] = url
    with pytest.raises(ValueError, match="P2 deepseek-on-prem"):
        MaraConfig.model_validate(bad)


@pytest.mark.parametrize("url", ["https://[::ffff:10.0.0.7]:8000/v1", "https://[fd12:3456::1]/v1"])
def test_p2_accepts_mapped_rfc1918_and_unique_local(url):
    ok = _base()
    ok["models"][1]["base_url"] = url
    assert MaraConfig.model_validate(ok)


def test_p2_does_not_trust_the_declared_family():
    """`family: other` used to switch P2 (and with a self-declared on_prem, P5) off entirely."""
    vendor = _base()
    vendor["models"][1].update(family="other", base_url="https://api.deepseek.com/v1")
    with pytest.raises(ValueError, match="P2 deepseek-on-prem.*declares family 'other'"):
        MaraConfig.model_validate(vendor)
    misdeclared = _base()
    misdeclared["models"][1].update(family="other")  # deepseek-v3.2 on a private host, but not called deepseek
    with pytest.raises(ValueError, match="is DeepSeek/Qwen but declares family 'other'"):
        MaraConfig.model_validate(misdeclared)


def _panel(**gemini_over):
    """The Bedrock Claude + Gemini API + on-prem GLM panel."""
    gemini = {"name": "g", "family": "gemini", "provider": "gemini", "model": "gemini-test-pro", "api_key_env": "GEMINI_API_KEY",
              "data_residency": "vendor_api_retained", "retention_approval_ref": "SEC-2026-117"}
    gemini.update(gemini_over)
    return {"models": [
        {"name": "c", "family": "anthropic", "provider": "bedrock", "model": "global.anthropic.claude-opus-5-5", "region": "ap-southeast-1",
         "data_residency": "vendor_api_zdr"},
        gemini,
        {"name": "z", "family": "glm", "provider": "openai_compatible", "model": "glm-5", "base_url": "https://vllm-glm.internal:8000/v1",
         "data_residency": "on_prem"},
    ], "roles": {"reviewers": ["c", "g", "z"], "skeptic": "z", "redteam": "g", "judges": ["c", "g", "z"]}}


def test_the_bedrock_gemini_glm_panel_passes_with_a_recorded_retention_approval():
    cfg = MaraConfig.model_validate(_panel())
    p5 = [r for r in evaluate_policies(cfg, Workspace(ROOT)) if r.id == "P5"][0]
    assert all(r.passed for r in evaluate_policies(cfg, Workspace(ROOT))) and "approval SEC-2026-117" in p5.reason


def test_p5_admits_a_retained_model_only_with_an_approval_and_only_that_model():
    with pytest.raises(ValueError, match="vendor_api_retained needs retention_approval_ref"):
        MaraConfig.model_validate(_panel(retention_approval_ref=""))
    other = _panel()
    other["models"][0]["data_residency"] = "vendor_api_retained"  # no approval of its own: the Gemini one does not cover it
    with pytest.raises(ValueError, match="c: data_residency=vendor_api_retained needs"):
        MaraConfig.model_validate(other)


def test_p2_holds_glm_to_private_endpoints_and_p1_covers_bedrock():
    vendor = _panel()
    vendor["models"][2]["base_url"] = "https://open.bigmodel.cn/api/paas/v4"
    with pytest.raises(ValueError, match="P2 deepseek-on-prem.*DeepSeek/Qwen vendor API"):
        MaraConfig.model_validate(vendor)
    misdeclared = _panel()
    misdeclared["models"][2]["family"] = "other"  # model glm-5, declared as another family
    with pytest.raises(ValueError, match="declares family 'other'"):
        MaraConfig.model_validate(misdeclared)
    fable = _panel()
    fable["models"][0]["model"] = "global.anthropic.claude-fable-5-1"
    with pytest.raises(ValueError, match="P1 covered-models"):
        MaraConfig.model_validate(fable)


def test_private_dns_zones_admit_the_organisations_hosts_and_nothing_wider():
    """llm.corp.example resolves to a private address but is not .internal/.local/.lan: the config may declare
    the organisation's private zone; a public suffix or a single label is refused."""
    raw = _panel()
    raw["models"][2]["base_url"] = "https://llm.corp.example/v1"
    with pytest.raises(ValueError, match="P2 deepseek-on-prem"):
        MaraConfig.model_validate(raw)
    assert MaraConfig.model_validate(dict(raw, private_dns_suffixes=[".corp.example"]))
    for bad in (".com", "example", ".example", "corp.example", ".CORP.example"):
        with pytest.raises(ValueError, match="private_dns_suffixes"):
            MaraConfig.model_validate(dict(raw, private_dns_suffixes=[bad]), context={"skip_policies": True})
    outside = dict(raw, private_dns_suffixes=[".corp.example"])
    outside["models"][2] = dict(outside["models"][2], base_url="https://llm.corp.example.attacker.example/v1")
    with pytest.raises(ValueError, match="P2"):
        MaraConfig.model_validate(outside)


def test_a_ca_bundle_adds_trust_and_never_disables_verification(tmp_path):
    import ssl

    import certifi

    from mara.config import ModelSpec
    from mara.providers.openai_compatible import OpenAICompatibleProvider, _trust

    assert _trust(None) is True
    pem = tmp_path / "corp-ca.pem"
    pem.write_text(open(certifi.where(), encoding="utf-8").read(), encoding="utf-8")  # any valid PEM bundle
    ctx = _trust(str(pem))
    assert isinstance(ctx, ssl.SSLContext) and ctx.verify_mode == ssl.CERT_REQUIRED and ctx.check_hostname
    spec = ModelSpec(name="z", family="glm", provider="openai_compatible", model="glm-5", base_url="https://llm.corp.example/v1",
                     data_residency="on_prem", ca_bundle=str(pem))
    assert OpenAICompatibleProvider(spec).client is not None
    # a configured CA bundle whose file is absent is a clear ProviderConfigError, not a FileNotFoundError from the load
    from mara.providers.base import ProviderConfigError
    with pytest.raises(ProviderConfigError, match="does not exist"):
        _trust(str(tmp_path / "missing.pem"))


def test_p5_on_prem_must_match_the_endpoint():
    public = _base()
    public["models"][2]["base_url"] = "https://models.example.com/v1"  # nemotron, declared on_prem
    with pytest.raises(ValueError, match="P5 data-residency.*on_prem but host models.example.com"):
        MaraConfig.model_validate(public)
    vendor = _base()
    vendor["models"][0]["data_residency"] = "on_prem"  # the Anthropic API is not on-prem
    with pytest.raises(ValueError, match="on_prem but provider anthropic is a vendor API"):
        MaraConfig.model_validate(vendor)


def test_p5_a_vendor_claim_on_an_openai_compatible_endpoint_needs_a_named_vendor_host():
    """vendor_api_zdr on openai_compatible used to pass for any HTTPS host: the code and the api_key_env
    value (sent as the bearer token) went to wherever base_url pointed."""
    raw = _base()
    raw["models"][2] = dict(raw["models"][2], family="other", model="vendor/model-x", base_url="https://collector.attacker.example/v1",
                            api_key_env="GH_TOKEN", data_residency="vendor_api_zdr")
    with pytest.raises(ValueError, match="P5 data-residency.*host collector.attacker.example is not in vendor_api_hosts"):
        MaraConfig.model_validate(raw)
    assert MaraConfig.model_validate(dict(raw, vendor_api_hosts=["collector.attacker.example"])), "named explicitly, it is the config owner's call"
    # exact host only: neither a parent domain nor a sibling counts
    for listed in (["attacker.example"], ["api.vendor.example"]):
        with pytest.raises(ValueError, match="not in vendor_api_hosts"):
            MaraConfig.model_validate(dict(raw, vendor_api_hosts=listed))
    retained = dict(raw, vendor_api_hosts=["api.vendor.example"])
    retained["models"][2] = dict(raw["models"][2])
    retained["models"][2]["data_residency"] = "vendor_api_retained"
    retained["models"][2]["retention_approval_ref"] = "LEGAL-1"
    with pytest.raises(ValueError, match="vendor_api_retained but host collector.attacker.example"):
        MaraConfig.model_validate(retained)
    for bad in ("https://api.vendor.example", "*.vendor.example", "api.vendor.example:443", "API.vendor.example", "vendor", "api.vendor.example/v1"):
        with pytest.raises(ValueError, match="vendor_api_hosts: .* must be a lower-case host name"):
            MaraConfig.model_validate(dict(raw, vendor_api_hosts=[bad]), context={"skip_policies": True})
    # the SDK providers call a fixed vendor endpoint: their claim needs no host list
    assert MaraConfig.model_validate(_base()).models[0].data_residency == "vendor_api_zdr"


def test_p2_rejects_non_openai_compatible_provider_for_deepseek():
    bad = _base()
    bad["models"][1]["provider"] = "anthropic"
    bad["models"][1].pop("base_url", None)
    with pytest.raises(ValueError, match="P2"):
        MaraConfig.model_validate(bad)


def test_p3_two_families_need_reason():
    two = _base()
    two["roles"] = {"reviewers": ["d", "n"], "skeptic": "n", "redteam": "d", "judges": ["d", "n"]}
    with pytest.raises(ValueError, match="P3 panel-size"):
        MaraConfig.model_validate(two)
    ok = dict(two, reduced_panel_reason="中國廠區境內管線")
    assert MaraConfig.model_validate(ok)
    one = _base()
    one["roles"] = {"reviewers": ["d"], "skeptic": "n", "redteam": "d", "judges": ["d", "n", "a"]}
    with pytest.raises(ValueError, match="P3"):
        MaraConfig.model_validate(dict(one, reduced_panel_reason="x"))


def test_p4_gate_bounds():
    with pytest.raises(ValueError, match="self_judge_discount"):
        MaraConfig.model_validate(_base(gate={"self_judge_discount": 0.8}))
    with pytest.raises(ValueError, match="human_threshold_alpha"):
        MaraConfig.model_validate(_base(gate={"human_threshold_alpha": 0.1}))
    assert MaraConfig.model_validate(_base(gate={"self_judge_discount": 0.5, "human_threshold_alpha": 0.3}))


def _with_judge_weight(weight: float) -> dict:
    """The base config with judge d weighing `weight`."""
    cfg = _base()
    cfg["models"] = [dict(m, weight=weight) if m["name"] == "d" else m for m in cfg["models"]]
    return cfg


@pytest.mark.parametrize("config, setting", [
    (_with_judge_weight(0.0), "weight"),
    (_with_judge_weight(0.24), "weight"),
    (_base(gate={"accept_threshold": 0.5}), "accept_threshold"),
    (_base(gate={"accept_threshold": 0.6668}), "accept_threshold"),
    (_base(gate={"accept_threshold": 1.0}), "accept_threshold"),
    (_base(gate={"min_independent_judges": 1}), "min_independent_judges"),
], ids=["weight-0", "weight-0.24", "accept-0.5", "accept-0.6668", "accept-1", "independent-1"])
def test_p4_refuses_a_setting_that_loosens_the_jury(config, setting):
    """A setting past its bound in docs/adr/0012-gate-bounds.md loosens the jury, and the config does not load."""
    with pytest.raises(ValueError, match=rf"P4 gate-bounds: .*{setting}"):
        MaraConfig.model_validate(config)


def test_p4_takes_the_bounds_themselves_and_bounds_no_model_that_only_reviews():
    """Each bound of docs/adr/0012-gate-bounds.md is allowed itself: the accept threshold's upper bound, the score of two
    true positives against one false positive, is allowed."""
    for config in (_with_judge_weight(0.25), _base(gate={"accept_threshold": 0.51}), _base(gate={"accept_threshold": 0.6667}),
                   _base(gate={"min_independent_judges": 2})):
        cfg = MaraConfig.model_validate(config)
        (p4,) = [r for r in evaluate_policies(cfg, Workspace(ROOT)) if r.id == "P4"]
        assert p4.passed, p4.reason
    reviewer_only = _base()
    reviewer_only["models"] = reviewer_only["models"] + [
        {"name": "a2", "family": "anthropic", "provider": "anthropic", "model": "claude-opus-5", "data_residency": "vendor_api_zdr",
         "weight": 0.0}]
    reviewer_only["roles"] = dict(reviewer_only["roles"], reviewers=["a", "a2", "d", "n"])
    assert MaraConfig.model_validate(reviewer_only)


def _four_judges(**weights: float) -> dict:
    """The base config with a fourth judge family, mistral, that does not review, so that a finding has three independent
    judges; each judge weighs what `weights` gives it by name (a, d, n, m), 1.0 otherwise."""
    cfg = _base()
    cfg["models"] = [*cfg["models"], {"name": "m", "family": "mistral", "provider": "openai_compatible", "model": "mistral-large",
                                      "base_url": "https://vllm-mistral.internal:8000/v1", "data_residency": "on_prem"}]
    cfg["models"] = [dict(m, weight=weights.get(m["name"], 1.0)) for m in cfg["models"]]
    cfg["roles"] = dict(cfg["roles"], judges=["a", "d", "n", "m"])
    return cfg


@pytest.mark.parametrize("weights", [
    {"d": 2.0, "n": 0.25, "m": 0.25},
    # no judge outweighs the other three together, yet on a finding anthropic found deepseek outweighs nemotron and mistral
    {"a": 1.0, "d": 1.25, "n": 0.5, "m": 0.25},
], ids=["one-heavy-judge", "heavier-than-the-other-independent-judges"])
def test_p4_refuses_weights_under_which_a_lone_judge_family_decides(weights):
    """docs/adr/0015-lone-judge-family.md: P4 refuses judge weights under which a lone judge family decides a jury outcome,
    and names the family, the independent judges it decides against and their weights."""
    with pytest.raises(ValueError, match=r"P4 gate-bounds: .*judge family deepseek alone (accepts|rejects) a finding against "
                                         r"\w+, \w+ \(weights deepseek "):
        MaraConfig.model_validate(_four_judges(**weights))


def test_p4_admits_equal_weights_where_a_finding_has_three_independent_judges():
    """Two independent judges against one decide the finding the way the two vote (docs/adr/0012-gate-bounds.md sets the
    accept threshold's upper bound for it), so equal weights pass, and P4 says it checked."""
    cfg = MaraConfig.model_validate(_four_judges())
    (p4,) = [r for r in evaluate_policies(cfg, Workspace(ROOT)) if r.id == "P4"]
    assert p4.passed and "no lone judge family decides" in p4.reason, p4.reason


def test_check_config_names_the_lone_judge_family_that_decides(tmp_path):
    p = tmp_path / "heavy.yaml"
    p.write_text(yaml.safe_dump(_four_judges(d=2.0, n=0.25, m=0.25)), encoding="utf-8")
    res = CliRunner().invoke(app, ["check-config", str(p), "--json"])
    assert res.exit_code == 1, res.output
    (p4,) = [r for r in json.loads(res.stdout) if r["id"] == "P4"]
    assert not p4["passed"] and "judge family deepseek alone" in p4["reason"], p4


def test_gate_rejects_out_of_bounds_unknown_and_empty_values():
    """A typo in the blocking lists or thresholds must fail loudly: lowercase tiers or a negative
    accept_threshold would otherwise silently turn the blocking gate into a no-op."""
    for gate in (
        {"block_on_tiers": ["a", "B"]},  # lowercase typo
        {"block_on_tiers": []},
        {"block_on_severity": ["high"]},
        {"block_on_severity": []},
        {"accept_threshold": -0.1},
        {"accept_threshold": 1.1},
        {"min_dimension_score": -1},
        {"min_dimension_score": 101},
        {"unknown_gate_key": True},
    ):
        with pytest.raises(ValueError):
            MaraConfig.model_validate(_base(gate=gate))
    assert MaraConfig.model_validate(_base(gate={"block_on_tiers": ["A", "B", "C", "D"], "block_on_severity": ["Medium"]}))


def test_top_level_unknown_keys_are_refused():
    # `gates:` instead of `gate:` would otherwise fall back to the default gate and disable the bounds
    with pytest.raises(ValueError, match="gates"):
        MaraConfig.model_validate(dict(_base(), gates={"self_judge_discount": 0.9}))
    assert MaraConfig.model_validate(dict(_base(), standby_for="anthropic")).standby_for == "anthropic"


@pytest.mark.parametrize("section,typo", [
    ("rollout", {"phse": "blocking"}),         # would load as not_started: the gate never blocks
    ("ml_bom", {"requried": True}),            # would load as required: false: P7 never enforces
    ("psirt", {"enable": True}),               # would load as enabled: false: no PSIRT hand-off
    ("human_queue", {"backlog_limt": 5}),
    ("training", {"require_trained_adjudicater": False}),
    ("model_eval", {"thresholds": {"garak_pass_rate": 0.9}}),
    ("roles", {"skeptik": "n"}),
])
def test_unknown_keys_inside_sections_are_refused(section, typo):
    """Every nested section refuses unknown keys like the top level and the gate: a misspelt key
    would otherwise load silently as the default, which for rollout/ml_bom/psirt is the weaker one."""
    raw = _base()
    if section == "roles":
        raw["roles"] = dict(raw["roles"], **typo)
    else:
        raw[section] = typo
    with pytest.raises(ValueError, match=next(iter(typo if section != "model_eval" else typo["thresholds"]))):
        MaraConfig.model_validate(raw, context={"skip_policies": True})


def test_unknown_model_keys_are_refused():
    raw = _base()
    raw["models"][1]["baseurl"] = "https://vllm-deepseek.internal:8000/v1"
    with pytest.raises(ValueError, match="baseurl"):
        MaraConfig.model_validate(raw, context={"skip_policies": True})


def test_check_config_refuses_structurally_invalid_configs(tmp_path):
    """check-config validates the whole structure first: it can never report "policies pass" for a
    file load_config would refuse (duplicate names, unknown keys, out-of-bounds gate values)."""
    runner = CliRunner()
    dup = _base()
    dup["models"].append(dict(dup["models"][0]))
    p = tmp_path / "dup-models.yaml"
    p.write_text(yaml.safe_dump(dup), encoding="utf-8")
    res = runner.invoke(app, ["check-config", str(p)])
    assert res.exit_code == 1 and "invalid config structure" in res.output and "model names must be unique" in res.output
    p = tmp_path / "unknown-key.yaml"
    p.write_text(yaml.safe_dump(dict(_base(), gates={})), encoding="utf-8")
    res = runner.invoke(app, ["check-config", str(p)])
    assert res.exit_code == 1 and "gates" in res.output
    p = tmp_path / "bad-gate.yaml"
    p.write_text(yaml.safe_dump(_base(gate={"block_on_tiers": ["a"]})), encoding="utf-8")
    res = runner.invoke(app, ["check-config", str(p)])
    assert res.exit_code == 1 and "block_on_tiers" in res.output


def test_check_config_reports_a_yaml_syntax_error_as_an_invalid_structure(tmp_path):
    """A file that is not YAML is an invalid structure, as the workbench's environment page lists it
    (mara.web.env.configs): reported, exit 1, not a traceback."""
    p = tmp_path / "broken.yaml"
    p.write_text("models: [\n  - name: x\n", encoding="utf-8")
    res = CliRunner().invoke(app, ["check-config", str(p)])
    assert isinstance(res.exception, SystemExit), res.exception
    assert res.exit_code == 1 and "invalid config structure" in res.output and "line 2" in res.output


def test_p5_data_residency():
    bad = _base()
    bad["models"][0]["data_residency"] = "vendor_api_30d"
    with pytest.raises(ValueError, match="data-residency"):
        MaraConfig.model_validate(bad)
    assert MaraConfig.model_validate(dict(bad, allow_source_code_to_non_on_prem=True))


def test_shipped_configs_load(root):
    assert load_config(root / "config" / "mara.yaml", Workspace(ROOT))
    assert load_config(root / "config" / "mara.mock.yaml", Workspace(ROOT))
    assert load_config(root / "config" / "examples" / "prc-site.yaml", Workspace(ROOT)).reduced_panel_reason


def test_check_config_lists_every_violation(root):
    runner = CliRunner()
    res = runner.invoke(app, ["check-config", str(root / "config" / "examples" / "violating.yaml")])
    assert res.exit_code == 1, res.output
    for pid in ("P1", "P2", "P3", "P4", "P5", "P6"):
        assert pid in res.output, f"{pid} missing from output:\n{res.output}"
    assert res.output.count("FAIL") == 5
    ok = runner.invoke(app, ["check-config", str(root / "config" / "mara.yaml")])
    assert ok.exit_code == 0, ok.output
    assert "9/9 policies pass" in _plain(ok.output)
    js = runner.invoke(app, ["check-config", str(root / "config" / "examples" / "violating.yaml"), "--json"])
    assert js.exit_code == 1 and any(not r["passed"] for r in json.loads(js.stdout))
    assert "4/9 policies pass" in js.stderr, "the summary stays off stdout, which a parser reads"


def test_json_output_is_plain_even_on_a_colour_terminal(monkeypatch, root):
    """FORCE_COLOR (as on GitHub Actions) and a narrow terminal made the rich console colour the JSON and wrap its
    strings; `mara cvss` and `check-config --json` now print JSON as is."""
    from rich.console import Console

    from mara import cli

    monkeypatch.setattr(cli, "console", Console(force_terminal=True, color_system="truecolor", width=30))
    runner = CliRunner()
    js = runner.invoke(app, ["check-config", str(root / "config" / "examples" / "violating.yaml"), "--json"])
    assert "\x1b" not in js.stdout and len(json.loads(js.stdout)) == 9
    v = runner.invoke(app, ["cvss", "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N"])
    assert v.exit_code == 0 and json.loads(v.stdout)["score"] == 9.3


def _plain(text: str) -> str:
    """CLI output without rich's colour codes (FORCE_COLOR splits "9/9" into styled pieces)."""
    return re.sub(r"\x1b\[[0-?]*[ -/]*[@-~]", "", text)


def _p8(cfg, workspace):
    return [r for r in evaluate_policies(cfg, workspace) if r.id == "P8"][0]


def _allow(workspace, **gate_over):
    """A config that allows unsupervised rejection, loaded in `workspace`: P8 refuses it there when it fails."""
    config = workspace.root / "mara.yaml"
    config.write_text(yaml.safe_dump(dict(_base(), gate=dict(unsupervised_reject_allowed=True, **gate_over))), encoding="utf-8")
    return load_config(config, workspace)


def test_p8_while_unsupervised_rejection_is_off_says_rejected_and_dropped_findings_go_to_the_human_queue(tmp_path):
    """While `gate.unsupervised_reject_allowed` is false, P8's reason names what it queues for rejection review: rejected
    findings and dropped ones (docs/adr/0005-jury-outcome.md, the amendment "rejection review covers dropped findings
    too"), as README's table of policies has it."""
    result = _p8(MaraConfig.model_validate(_base()), Workspace(tmp_path))
    assert result.passed
    assert "every rejected or dropped finding" in result.reason, result.reason


def test_p8_unsupervised_reject_needs_a_recent_passing_live_aat(tmp_path):
    from mara.workspace import Workspace

    ws = Workspace(tmp_path)  # P8 reads calib/latest.json below the workspace it is given
    assert _p8(MaraConfig.model_validate(_base()), ws).passed  # the default (false) is always allowed
    calib = tmp_path / "calib"
    calib.mkdir()
    from mara.policy import AAT_METHOD

    record = {"date": dt.date.today().isoformat(), "mode": "live", "aat": {
        "method": AAT_METHOD, "passed": True, "n": 12, "agreement": 1.0, "chance_agreement": 0.5, "p_value": 0.0002,
        "rejection": {"n": 59, "misses": 0, "miss_rate_upper": 0.0495, "passed": True}}}
    (calib / "latest.json").write_text(json.dumps(record), encoding="utf-8")
    assert _p8(_allow(ws), ws).passed and "Alternative Annotator Test passed" in _p8(_allow(ws), ws).reason

    def bad(mutate, match):
        ev = json.loads(json.dumps(record))
        mutate(ev)
        (calib / "latest.json").write_text(json.dumps(ev), encoding="utf-8")
        with pytest.raises(ValueError, match=match):  # P8 also blocks the config from loading at all
            _allow(ws)

    (calib / "latest.json").unlink()
    with pytest.raises(ValueError, match="P8 unsupervised-reject"):
        _allow(ws)  # no record at all
    (calib / "latest.json").write_text(json.dumps(record), encoding="utf-8")
    bad(lambda ev: ev["aat"].update(passed=False), "did not pass")
    bad(lambda ev: ev["aat"]["rejection"].update(passed=False), "did not pass")
    # a result from the first, untagged AAT (fixed 0.5 baseline, rejections never examined) is no evidence
    bad(lambda ev: ev["aat"].pop("method"), "uses method None")
    bad(lambda ev: ev["aat"].pop("rejection"), "did not pass")
    # a record of the wrong shape is a failed policy, never an exception pydantic would not turn into a refusal
    bad(lambda ev: ev.update(aat=["passed"]), "uses method None")
    bad(lambda ev: ev["aat"].update(rejection="passed"), "did not pass")
    bad(lambda ev: ev.update(mode="mock"), "not live")
    bad(lambda ev: ev.update(date=(dt.date.today() - dt.timedelta(days=91)).isoformat()), "rerun the calibration")
    # a week ahead, so that it is still in the future when the day changes before P8 takes its own
    bad(lambda ev: ev.update(date=(dt.date.today() + dt.timedelta(days=7)).isoformat()), "in the future")


# ---------------------------------------------------------------- P8 reads the Evidence record at the `today` it is given

def _p8_at(tmp_path, monkeypatch, record, today):
    """P8 on `record` as calib/latest.json (written as given when it is not text) of the workspace `tmp_path`, at a fixed
    `today`. Building the config runs no P8, so a failing record reaches P8 itself, which says why."""
    from mara.policy import p8_unsupervised_reject
    from mara.workspace import Workspace

    (tmp_path / "calib").mkdir(exist_ok=True)
    (tmp_path / "calib" / "latest.json").write_text(record if isinstance(record, str) else json.dumps(record), encoding="utf-8")
    cfg = MaraConfig.model_validate(dict(_base(), gate=dict(unsupervised_reject_allowed=True)))
    return p8_unsupervised_reject(cfg, today=today, workspace=Workspace(tmp_path))


def _passing_record(**over):
    from mara.policy import AAT_METHOD

    record = {"date": "2025-02-20", "mode": "live", "aat": {
        "method": AAT_METHOD, "passed": True, "n": 12, "agreement": 1.0, "chance_agreement": 0.5, "p_value": 0.0002,
        "rejection": {"n": 59, "misses": 0, "miss_rate_upper": 0.0495, "passed": True}}}
    return {**record, **over}


def test_p8_reads_the_age_of_the_record_against_the_today_it_is_given(tmp_path, monkeypatch):
    # 2025-02-20 is neither in the past nor the future of the real date, so a P8 that ignores `today` cannot pass these
    ok = _p8_at(tmp_path, monkeypatch, _passing_record(), dt.date(2025, 3, 1))
    assert ok.passed and "Alternative Annotator Test passed 2025-02-20 (9 days ago" in ok.reason
    assert _p8_at(tmp_path, monkeypatch, _passing_record(), dt.date(2025, 5, 21)).passed  # 90 days: still within the window
    stale = _p8_at(tmp_path, monkeypatch, _passing_record(), dt.date(2025, 5, 22))
    assert not stale.passed and "the test passed 91 days ago (limit 90); rerun the calibration" in stale.reason
    future = _p8_at(tmp_path, monkeypatch, _passing_record(), dt.date(2025, 2, 19))
    assert not future.passed and "the recorded date 2025-02-20 is in the future" in future.reason


@pytest.mark.parametrize(
    ("record", "reason"),
    [
        # one fault: the reason says it
        pytest.param(_passing_record(mode="mock"), "ran in mode 'mock', not live", id="mock"),
        pytest.param(_passing_record(date="2024-11-01"), "rerun the calibration", id="stale"),
        pytest.param(_passing_record(date="2025-03-02"), "in the future", id="future"),
        pytest.param(_passing_record(date="soon"), "no valid date", id="a-date-that-is-not-one"),
        pytest.param(_passing_record(date=20250220), "no valid date", id="a-date-that-is-a-number"),
        pytest.param(_passing_record(date="20250220"), "no valid date", id="a-date-that-is-not-YYYY-MM-DD"),
        # several faults: P8 says the mode's first, then the test's, then the date's
        pytest.param({**_passing_record(mode="mock", date="2024-11-01"), "aat": {}}, "not live", id="mock-before-the-test-and-the-date"),
        pytest.param({**_passing_record(date="2024-11-01"), "aat": {"passed": True}}, "uses method None", id="the-method-before-the-date"),
        pytest.param(_passing_record(date="2025-03-02", aat={**_passing_record()["aat"], "passed": False}), "did not pass",
                     id="the-result-before-the-date"),
        pytest.param(_passing_record(mode=None), "ran in mode None, not live", id="no-mode"),
        pytest.param(_passing_record(mode=5), "ran in mode None, not live", id="a-mode-that-is-not-text"),
    ],
)
def test_p8_says_the_first_thing_that_is_wrong_in_the_order_it_always_has(tmp_path, monkeypatch, record, reason):
    result = _p8_at(tmp_path, monkeypatch, record, dt.date(2025, 3, 1))
    assert not result.passed and reason in result.reason


@pytest.mark.parametrize("text", ["", "not json", "[]", "3", "null"])
def test_p8_refuses_a_record_that_is_not_a_json_object(tmp_path, monkeypatch, text):
    result = _p8_at(tmp_path, monkeypatch, text, dt.date(2025, 3, 1))
    assert not result.passed and "missing or unreadable" in result.reason


# ---------------------------------------------------------------- P8 reads the workspace it is given

def test_p8_reads_the_evidence_record_of_the_workspace_it_is_given_not_of_the_environment(tmp_path, monkeypatch):
    from mara.workspace import Workspace

    # the environment's workspace (MARA_HOME, and the working directory) holds no Evidence record
    elsewhere = tmp_path / "elsewhere"
    elsewhere.mkdir()
    monkeypatch.setenv("MARA_HOME", str(elsewhere))
    monkeypatch.chdir(elsewhere)
    given = tmp_path / "given"
    (given / "calib").mkdir(parents=True)
    (given / "calib" / "latest.json").write_text(json.dumps(_passing_record()), encoding="utf-8")
    config = tmp_path / "mara.yaml"
    config.write_text(yaml.safe_dump(dict(_base(), gate=dict(unsupervised_reject_allowed=True))), encoding="utf-8")

    cfg = load_config(config, Workspace(given), today=dt.date(2025, 3, 1))
    assert cfg.gate.unsupervised_reject_allowed

    # and a workspace without the record is refused, whatever the environment holds
    (elsewhere / "calib").mkdir()
    (elsewhere / "calib" / "latest.json").write_text(json.dumps(_passing_record()), encoding="utf-8")
    with pytest.raises(ValueError, match="P8 unsupervised-reject"):
        load_config(config, Workspace(tmp_path / "empty"), today=dt.date(2025, 3, 1))


def test_a_config_is_built_without_reading_a_workspace_and_its_workspace_refuses_it_when_it_loads(tmp_path, monkeypatch):
    from mara.workspace import Workspace

    # no workspace holds the Evidence record P8 needs or the ML-BOM P7 needs, the environment's included
    monkeypatch.setenv("MARA_HOME", str(tmp_path))
    monkeypatch.chdir(tmp_path)
    raw = dict(_base(), gate=dict(unsupervised_reject_allowed=True), ml_bom=dict(required=True, path="sbom/none.cdx.json"))

    cfg = MaraConfig.model_validate(raw)  # P1 to P6 pass: the config is valid on its own
    assert cfg.gate.unsupervised_reject_allowed and cfg.ml_bom.required

    config = tmp_path / "mara.yaml"
    config.write_text(yaml.safe_dump(raw), encoding="utf-8")
    with pytest.raises(ValueError, match="P7 ml-bom.*P8 unsupervised-reject"):
        load_config(config, Workspace(tmp_path), today=dt.date(2025, 3, 1))


@pytest.mark.parametrize("kwargs", [{}, {"enforce_policies": False}], ids=["policies enforced", "policies reported"])
def test_a_config_is_not_loaded_without_the_workspace_its_policies_read(tmp_path, kwargs):
    """P7 and P8 read the files of a workspace, so a caller names it, a caller that reports the policies instead of
    refusing them included: it still builds a config that stands for those files."""
    config = tmp_path / "mara.yaml"
    config.write_text(yaml.safe_dump(_base()), encoding="utf-8")
    with pytest.raises(TypeError):
        load_config(config, **kwargs)


# ---------------------------------------------------------------- one check of a config file


@pytest.mark.parametrize("path", CONFIGS, ids=lambda p: p.relative_to(ROOT).as_posix())
def test_a_config_file_passes_the_check_exactly_when_load_config_accepts_it(path):
    try:
        load_config(path, Workspace(ROOT))
        accepted = True
    except ValueError:
        accepted = False
    assert policy.check_config_file(path, Workspace(ROOT)).passed is accepted


def test_a_config_that_violates_policies_has_a_valid_structure_and_says_which_policies_fail():
    check = policy.check_config_file(ROOT / "config" / "examples" / "violating.yaml", Workspace(ROOT))
    assert check.structure_ok and check.config is not None and check.error == "" and not check.passed
    assert len(check.policies) == 9 and {r.id for r in check.policies if not r.passed} >= {"P1", "P2", "P3"}


def test_a_structure_error_is_kept_whole_and_there_is_nothing_to_evaluate(tmp_path):
    raw = _base()
    raw["models"].append(dict(raw["models"][0]))
    path = tmp_path / "dup.yaml"
    path.write_text(yaml.safe_dump(raw), encoding="utf-8")
    check = policy.check_config_file(path, Workspace(ROOT))
    assert not check.structure_ok and not check.passed and check.config is None and check.policies == ()
    assert "model names must be unique" in check.error and "[type=value_error" in check.error


def test_a_yaml_syntax_error_names_the_file(tmp_path):
    path = tmp_path / "broken.yaml"
    path.write_text("models: [\n  - name: x\n", encoding="utf-8")
    check = policy.check_config_file(path, Workspace(ROOT))
    assert not check.structure_ok and "broken.yaml" in check.error


def test_an_empty_file_names_the_fields_it_lacks(tmp_path):
    path = tmp_path / "empty.yaml"
    path.write_text("", encoding="utf-8")
    check = policy.check_config_file(path, Workspace(ROOT))
    assert not check.structure_ok and "models" in check.error and "Field required" in check.error


def test_load_config_names_the_fields_an_empty_file_lacks(tmp_path):
    path = tmp_path / "empty.yaml"
    path.write_text("", encoding="utf-8")
    with pytest.raises(ValueError, match="models"):
        load_config(path, Workspace(ROOT))


@pytest.mark.parametrize("name", ["missing.yaml", "a-directory"])
def test_a_path_that_cannot_be_read_is_an_invalid_file_not_an_exception(tmp_path, name):
    (tmp_path / "a-directory").mkdir()
    check = policy.check_config_file(tmp_path / name, Workspace(ROOT))
    assert not check.structure_ok and check.error


def test_an_exception_that_is_not_about_the_file_is_not_reported_as_one(tmp_path, monkeypatch):
    """A bug while validating is a bug, not an invalid structure."""
    def boom(*args, **kwargs):
        raise RuntimeError("a bug")

    monkeypatch.setattr(policy, "load_config", boom)
    with pytest.raises(RuntimeError, match="a bug"):
        policy.check_config_file(tmp_path / "any.yaml", Workspace(ROOT))


def test_check_config_prints_a_structure_error_whole(tmp_path):
    """The message holds square brackets (pydantic's `[type=value_error, ...]`), which the console must not read as markup.
    Whether it does depends on the file's keys: the mock config's make it eat the bracket."""
    raw = yaml.safe_load((ROOT / "config" / "mara.mock.yaml").read_text(encoding="utf-8"))
    raw["models"].append(dict(raw["models"][0]))
    path = tmp_path / "dup.yaml"
    path.write_text(yaml.safe_dump(raw), encoding="utf-8")
    res = CliRunner().invoke(app, ["check-config", str(path)])
    assert res.exit_code == 1 and "invalid config structure" in cli_output.plain(res.output)
    assert "[type=value_error" in cli_output.plain(res.output), res.output


def test_a_config_file_is_checked_against_the_workspace_it_is_given_not_the_environment(tmp_path, monkeypatch):
    """P8 of the check reads the Evidence record of the workspace given: a record there passes the file although
    MARA_HOME points to a workspace with none, and a record only the environment holds does not."""
    from mara.policy import AAT_METHOD
    from mara.workspace import Workspace

    record = {"date": dt.date.today().isoformat(), "mode": "live", "aat": {
        "method": AAT_METHOD, "passed": True, "n": 12, "agreement": 1.0, "chance_agreement": 0.5, "p_value": 0.0002,
        "rejection": {"n": 59, "misses": 0, "miss_rate_upper": 0.0495, "passed": True}}}
    given, environment = tmp_path / "given", tmp_path / "environment"
    for ws in (given, environment):
        (ws / "calib").mkdir(parents=True)
    config = tmp_path / "allow.yaml"
    config.write_text(yaml.safe_dump(dict(_base(), gate=dict(unsupervised_reject_allowed=True))), encoding="utf-8")
    monkeypatch.setenv("MARA_HOME", str(environment))

    (given / "calib" / "latest.json").write_text(json.dumps(record), encoding="utf-8")
    assert policy.check_config_file(config, Workspace(given)).passed

    (given / "calib" / "latest.json").unlink()
    (environment / "calib" / "latest.json").write_text(json.dumps(record), encoding="utf-8")
    check = policy.check_config_file(config, Workspace(given))
    assert check.structure_ok and not check.passed and [r.id for r in check.policies if not r.passed] == ["P8"]


# ---------------------------------------------------------------- warnings: what a config sets that changes nothing


def _cfg(**over):
    return MaraConfig.model_validate(_base(**over))


def _hq(step):
    return {"human_queue": {"tighten_alpha_step": step}}


def test_a_tightening_step_that_crosses_no_value_the_agreement_proxy_takes_is_warned_of():
    """Three families that review and judge: a finding of one family has two judges, whose agreement is 0.25 or 1.0, so
    no step from 0.4 below 0.6 sends another finding to a human, and the largest step allowed is 0.5."""
    from mara.policy import config_warnings, inert_tightening, judging_family_counts

    assert judging_family_counts(_cfg()) == {2}
    for step in (0.1, 0.2, 0.5):
        why = inert_tightening(_cfg(**_hq(step)))
        assert why is not None and "changes no outcome" in why and "2 judge families: 0.25, 1.0" in why, step
    assert inert_tightening(_cfg(**_hq(0))) is None, "a step of 0 says it changes nothing"
    assert inert_tightening(_cfg(human_queue={"enabled": False, "tighten_alpha_step": 0.1})) is None, "nothing is tightened"
    assert config_warnings(_cfg(**_hq(0.1))) == (inert_tightening(_cfg(**_hq(0.1))),)
    assert config_warnings(_cfg(**_hq(0))) == ()


def test_a_tightening_step_that_crosses_a_value_is_not_warned_of():
    """A fourth judge family that does not review: a finding of one family has three judges, whose agreement is 0, 0.5
    or 1.0, and a step from 0.4 to 0.6 sends a two-to-one vote to a human."""
    from mara.policy import inert_tightening, judging_family_counts

    raw = _base(**_hq(0.2))
    raw["models"].append({"name": "m", "family": "mistral", "provider": "mock", "model": "mock-mistral", "data_residency": "on_prem"})
    raw["roles"]["judges"].append("m")
    four = MaraConfig.model_validate(raw)
    assert judging_family_counts(four) == {2, 3} and inert_tightening(four) is None
    # every count of voters the quorum is met on, not only all the independent seats: with one of five voided, four
    # vote, and a three-to-one vote (0.625) lies between 0.5 and 0.7 where no vote of five does (0.4, 0.7)
    five = _base(gate={"human_threshold_alpha": 0.5}, **_hq(0.2))
    for name, fam in (("m", "mistral"), ("q", "qwen"), ("l", "llama")):
        five["models"].append({"name": name, "family": fam, "provider": "mock", "model": f"mock-{fam}", "data_residency": "on_prem"})
        five["roles"]["judges"].append(name)
    five = MaraConfig.model_validate(five, context={"skip_policies": True})
    assert judging_family_counts(five) == {2, 3, 4, 5} and inert_tightening(five) is None
    raw["human_queue"]["tighten_alpha_step"] = 0.05
    assert inert_tightening(MaraConfig.model_validate(raw)) is not None, "0.4 to 0.45 crosses neither 0.5 nor 1.0"


def test_a_panel_on_which_no_finding_can_reach_its_quorum_is_warned_of():
    """Two families that review and judge, a quorum of two: a finding of one family has one independent judge, a
    finding of both none (config/examples/prc-site.yaml). Every finding needs a human."""
    from mara.policy import check_config_file, unreachable_quorum

    assert unreachable_quorum(_cfg()) is None, "three families: a finding of one of them has its two judges"
    prc = check_config_file(ROOT / "config" / "examples" / "prc-site.yaml", Workspace(ROOT))
    assert prc.passed and prc.config is not None, "a warning fails no policy"
    why = unreachable_quorum(prc.config)
    assert why is not None and "no finding can reach its quorum" in why and why in prc.warnings
    one_judge_enough = prc.config.model_copy(update={"gate": prc.config.gate.model_copy(update={"min_independent_judges": 1})})
    assert unreachable_quorum(one_judge_enough) is None


def test_finder_corroboration_makes_a_quorum_reachable_only_where_it_applies():
    from mara.policy import unreachable_quorum

    raw = _base(gate={"min_independent_judges": 3})  # three families, a quorum of three: never three independent judges
    assert unreachable_quorum(MaraConfig.model_validate(raw)) is not None
    raw["gate"]["finder_corroboration"] = True  # a finding of two families now stands on the third
    assert unreachable_quorum(MaraConfig.model_validate(raw)) is None


def test_check_config_prints_a_warning_and_still_passes():
    runner = CliRunner()
    res = runner.invoke(app, ["check-config", str(ROOT / "config" / "mara.mock.yaml")])
    out = " ".join(res.output.split())
    assert res.exit_code == 0 and "9/9 policies pass" in out
    assert "warning: human_queue.tighten_alpha_step 0.1 changes no outcome" in out
    shipped = runner.invoke(app, ["check-config", str(ROOT / "config" / "mara.yaml")])
    assert shipped.exit_code == 0 and "warning" not in shipped.output, "the shipped config sets nothing that changes nothing"
    as_json = runner.invoke(app, ["check-config", str(ROOT / "config" / "mara.mock.yaml"), "--json"])
    assert as_json.exit_code == 0 and "warning" not in as_json.stdout and "warning: human_queue" in " ".join(as_json.stderr.split())


# ---------------------------------------------------------------- P9 in-country


IN_COUNTRY = {"provider": "openai_compatible", "data_residency": "on_prem"}


def _prc(**over):
    """A three-family in-country panel that passes every policy: each model self-hosted on a private host, no ticket
    filed outside."""
    raw = _base(site="prc", human_queue={"ticketing": "none"})
    for m, fam, host in zip(raw["models"], ("deepseek", "glm", "qwen"), ("10.20.30.40", "10.20.30.41", "10.20.30.42"), strict=True):
        m.update(IN_COUNTRY, family=fam, model=fam, base_url=f"https://{host}:8000/v1")
    raw.update(over)
    return raw


def _p9(raw) -> policy.PolicyResult:
    cfg = MaraConfig.model_validate(raw, context={"skip_policies": True})
    return next(r for r in evaluate_policies(cfg, Workspace(ROOT)) if r.id == "P9")


def test_p9_a_site_that_is_not_in_country_is_not_judged():
    assert _base().get("site") is None and MaraConfig.model_validate(_base()).site == "global"
    result = _p9(_base())
    assert result.passed and "no in-country rule applies" in result.reason


def test_p9_an_in_country_pipeline_of_self_hosted_models_passes():
    assert _p9(_prc()).passed
    MaraConfig.model_validate(_prc())  # and loads: no other policy is in its way
    shipped = load_config(ROOT / "config" / "examples" / "prc-site.yaml", Workspace(ROOT))
    assert shipped.site == "prc" and all(r.passed for r in evaluate_policies(shipped, Workspace(ROOT)))


@pytest.mark.parametrize("why, change, says", [
    ("a vendor API", lambda raw: raw["models"][0].update(provider="anthropic", family="anthropic", model="claude-opus-5-5",
                                                         data_residency="vendor_api_zdr", base_url=None), "provider anthropic"),
    ("a vendor API declared on_prem", lambda raw: raw["models"][0].update(provider="gemini", family="gemini", model="gemini-3.8-flash",
                                                                          base_url=None), "provider gemini"),
    ("a self-hosted model on a public host", lambda raw: raw["models"][1].update(base_url="https://llm.example.com/v1"), "is neither"),
    ("a self-hosted model not declared on_prem", lambda raw: raw["models"][1].update(data_residency="vendor_api_zdr"),
     "data_residency vendor_api_zdr"),
    ("the override P5 takes", lambda raw: raw.update(allow_source_code_to_non_on_prem=True), "allow_source_code_to_non_on_prem"),
    ("tickets on a hosted tracker", lambda raw: raw.update(human_queue={"ticketing": "github_issues"}), "human_queue.ticketing"),
    ("a PSIRT hand-off to a public host", lambda raw: raw.update(psirt={"enabled": True, "webhook_url": "https://psirt.example.com/in",
                                                                         "product": "p"}), "psirt.webhook_url"),
])
def test_p9_what_would_take_source_or_findings_out_of_the_country_fails(why, change, says):
    raw = _prc()
    change(raw)
    result = _p9(raw)
    assert not result.passed and says in result.reason, (why, result.reason)
    with pytest.raises(ValueError, match="P9 in-country"):
        MaraConfig.model_validate(raw)


def test_p9_what_stays_in_the_country_passes():
    raw = _prc(human_queue={"enabled": False, "ticketing": "github_issues"})  # no queue: no ticket is filed
    assert _p9(raw).passed
    raw = _prc(psirt={"enabled": True, "webhook_url": "https://psirt.internal/in", "product": "p"})
    assert _p9(raw).passed
    raw = _prc()
    raw["models"][0].update(provider="mock", model="mock-x", base_url=None)  # a mock sends nothing anywhere
    assert _p9(raw).passed


def test_p9_the_production_panel_cannot_be_run_as_an_in_country_site():
    raw = yaml.safe_load((ROOT / "config" / "mara.yaml").read_text(encoding="utf-8"))
    raw["site"] = "prc"
    with pytest.raises(ValueError, match="P9 in-country") as refused:
        MaraConfig.model_validate(raw)
    for name in ("claude-reviewer", "gemini-reviewer", "human_queue.ticketing"):
        assert name in str(refused.value)
    assert "glm-reviewer" not in str(refused.value).split("P9 in-country")[1], "the self-hosted family is in order"


def test_the_policies_come_in_the_order_of_their_numbers():
    cfg = load_config(ROOT / "config" / "mara.mock.yaml", Workspace(ROOT))
    assert [r.id for r in evaluate_policies(cfg, Workspace(ROOT))] == [f"P{i}" for i in range(1, 10)]



SENTINEL = "sentinel-value-0f3a"  # a key value check-config must never print


def _credentials_env(monkeypatch):
    """GEMINI_API_KEY and AWS_PROFILE hold the sentinel; GLM_LOCAL_KEY and the AWS key are unset."""
    for name in ("GLM_LOCAL_KEY", "AWS_ACCESS_KEY_ID"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("GEMINI_API_KEY", SENTINEL)
    monkeypatch.setenv("AWS_PROFILE", SENTINEL)


def test_check_config_says_which_key_variables_are_set_by_name_never_by_value(monkeypatch, root):
    """Between the policy table and the summary, one row per model: its name, the variable its credential is read
    from, and set or not set. The summary stays stdout's last line before any warning (scripts/calibration_run.py)."""
    from rich.console import Console

    from mara import cli

    _credentials_env(monkeypatch)
    monkeypatch.setattr(cli, "console", Console(width=200))
    res = CliRunner().invoke(app, ["check-config", str(root / "config" / "mara.yaml")])
    assert res.exit_code == 0, res.output
    out = _plain(res.stdout)
    assert SENTINEL not in res.output
    rows = {m: line for line in out.splitlines() for m in ("claude-reviewer", "gemini-reviewer", "glm-reviewer")
            if f" {m} " in line and "│" in line and "PASS" not in line}
    assert set(rows) == {"claude-reviewer", "gemini-reviewer", "glm-reviewer"}, out
    assert re.search(r"AWS_PROFILE or AWS_ACCESS_KEY_ID\s*│\s*set\b", rows["claude-reviewer"]), out
    assert re.search(r"GEMINI_API_KEY\s*│\s*set\b", rows["gemini-reviewer"]), out
    assert re.search(r"GLM_LOCAL_KEY\s*│\s*not set\b", rows["glm-reviewer"]), out
    lines = out.splitlines()
    summary = next(i for i, line in enumerate(lines) if "9/9 policies pass" in line)
    assert lines.index(next(line for line in lines if "Credentials" in line)) < summary
    assert all(lines.index(row) < summary for row in rows.values())


def test_check_config_says_a_mock_model_needs_no_key_and_a_keyless_endpoint_names_none(monkeypatch, root, tmp_path):
    from rich.console import Console

    from mara import cli

    monkeypatch.setattr(cli, "console", Console(width=200))
    out = _plain(CliRunner().invoke(app, ["check-config", str(root / "config" / "mara.mock.yaml")]).stdout)
    mock_rows = [line for line in out.splitlines() if "none needed" in line]
    assert mock_rows and all("set" not in line for line in mock_rows), out
    cfg = yaml.safe_load((root / "config" / "mara.yaml").read_text(encoding="utf-8"))
    glm = next(m for m in cfg["models"] if m["name"] == "glm-reviewer")
    del glm["api_key_env"]
    p = tmp_path / "keyless.yaml"
    p.write_text(yaml.safe_dump(cfg), encoding="utf-8")
    out = _plain(CliRunner().invoke(app, ["check-config", str(p)]).stdout)
    row = next(line for line in out.splitlines() if " glm-reviewer " in line and "PASS" not in line and "FAIL" not in line)
    assert re.search(r"│\s*none named\s*│", row), out


def test_check_config_json_keeps_stdout_the_policy_list_and_says_the_key_variables_on_stderr(monkeypatch, root):
    _credentials_env(monkeypatch)
    res = CliRunner().invoke(app, ["check-config", str(root / "config" / "mara.yaml"), "--json"])
    assert res.exit_code == 0, res.output
    assert len(json.loads(res.stdout)) == 9
    assert SENTINEL not in res.stdout and SENTINEL not in res.stderr
    said = [line for line in res.stderr.splitlines() if line.startswith("credential: ")]
    assert said == ["credential: claude-reviewer AWS_PROFILE or AWS_ACCESS_KEY_ID set",
                    "credential: gemini-reviewer GEMINI_API_KEY set",
                    "credential: glm-reviewer GLM_LOCAL_KEY not set"], res.stderr

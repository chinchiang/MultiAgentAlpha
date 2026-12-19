"""Executable compliance checks for governance items G-1 to G-14 (Appendix E prompt 8).

Each item from Part X of the report, G-1 to G-13, becomes one check against this repository and
its configuration. A check is PASS or FAIL when it can be decided from files alone, and MANUAL when
it cannot; a MANUAL row says exactly which evidence a human has to produce. G-14, the panel
admission threshold (GLOSSARY.md; docs/adr/0014-panel-admission.md), is this repository's own and
the exception: it only warns, so it reports MANUAL for what it finds, decidable or not, and PASS
otherwise, never FAIL. Every row carries the evidence it looked at and the standard clauses from
the report's section 25.4 table (G-14 takes G-9's).

G-10, G-11 and G-13 read their evidence from the MARA workspace (MARA_HOME, read once in main),
which is this repository in its own CI: the baseline report, the backlog, the decision records,
the Pilot poller's Sync record and the training register (GLOSSARY.md). The curriculum, the
config and the workflow files are the root's. scripts/governance_weekly.py, the Weekly
governance check, runs these checks over the workspace of the Pilot poller's host.

Exit status is 1 when any check FAILS (MANUAL rows never fail the run).

  python scripts/governance_check.py --out docs/governance-check-<date>.md

A dated document records the governance check of this repository's own CI
(.github/workflows/governance.yml): MARA_HOME unset and MARA_TOOLS_DIR at a directory that
does not exist, since G-5 adds the tool directory's manifest.json to its evidence when there
is one and the governance job installs no tools:

  env -u MARA_HOME MARA_TOOLS_DIR=$PWD/scratch/no-tools \
    python scripts/governance_check.py --out docs/governance-check-<date>.md
"""

from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import json
import re
import sys
from dataclasses import dataclass
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
sys.path.insert(0, str(ROOT / "scripts"))

from actions_inventory import inventory_workflow  # noqa: E402
from install_tools import SIGNATURE_METHODS, InstallError, git_paths_digest  # noqa: E402

from mara.config import MaraConfig  # noqa: E402
from mara.evidence import LIVE, MAX_AGE_DAYS, Future, Header, MissingFamilies, NotLive, Stale, standing  # noqa: E402
from mara.tools import pins  # noqa: E402
from mara.tools.runner import installed_file_problem, tools_dir  # noqa: E402
from mara.workspace import SYNC_RECORD, Workspace  # noqa: E402

PASS, FAIL, MANUAL = "PASS", "FAIL", "MANUAL"
STATUS_ZH = {PASS: "通過", FAIL: "失敗", MANUAL: "需人工"}
DATE_RE = re.compile(r"(\d{4}-\d{2}-\d{2})")
COVERED_MARKERS = ("fable", "mythos")
ALLOWED_RESIDENCY = {"on_prem", "vendor_api_zdr"}
# Part X, section 25.4 對應總表
STANDARDS = {
    "G-1": "ISO/IEC 27001:2022 A.8.25, A.8.29；IEC 62443-4-1 SVV；NIST SSDF PW.7, PW.8",
    "G-2": "NIST AI 600-1（Harmful Bias and Homogenization）；ISO/IEC 42001",
    "G-3": "ISO/IEC 27001:2022 A.5.19–5.21*, A.8.10；Anthropic 資料保留條款",
    "G-4": "ISO/IEC 27001:2022 A.5.20*；NIST CSF 2.0 GV.SC",
    "G-5": "ISO/IEC 27001:2022 A.8.8*；IEC 62443-4-1 SM-9；NIST SP 800-204D；SLSA v1.2",
    "G-6": "ISO/IEC 27001:2022 A.8.32*；IEC 62443-4-1 SM；OpenSSF Scorecard；GitHub SHA-pinning 政策",
    "G-7": "ISO/IEC 27001:2022 A.5.21*；IEC 62443-4-1 SM-9；EU CRA Annex I Part II (1)；CycloneDX 1.6+",
    "G-8": "IEC 62443-4-1 SVV；NIST AI 600-1（Information Security）；OWASP Agentic Top 10",
    "G-9": "ISO/IEC 27001:2022 A.8.29；IEC 62443-4-1 SVV；ISO/IEC 23894",
    "G-10": "ISO/IEC 27001:2022 A.8.25；IEC 62443-4-1 SM",
    "G-11": "ISO/IEC 27001:2022 A.8.29；IEC 62443-4-1 DM；NIST SSDF RV.1",
    "G-12": "IEC 62443-4-1 DM, SUM；EU CRA Art. 14",
    "G-13": "EU AI Act Art. 4",
    "G-14": "ISO/IEC 27001:2022 A.8.29；IEC 62443-4-1 SVV；ISO/IEC 23894",
}
TITLES = {
    "G-1": "自動審查定義為安全測試的一部分，而非取代",
    "G-2": "家族數不低於三、反序 pass 不關閉、judge 不見分數",
    "G-3": "資料主權規則寫進設定檔驗證",
    "G-4": "模型可抽換性作為採購條件（冷備家族）",
    "G-5": "L0 工具固定版本並簽章驗證",
    "G-6": "審查 workflow 套用 SHA pinning 與 pull_request 限制",
    "G-7": "模型權重納入 SBOM（ML-BOM）並簽章",
    "G-8": "每季 garak 與 CyberSecEval 測試",
    "G-9": "校準迴圈每季重跑（真實家族）",
    "G-10": "三階段導入：影子、建議、門檻阻擋",
    "G-11": "人工佇列接工單、裁決回寫校準集",
    "G-12": "A 級 Critical 接入 PSIRT 的 CRA 第 14 條通報",
    "G-13": "AI 素養訓練",
    "G-14": "面板准入門檻（暫定，只警告）",
}


@dataclass
class CheckResult:
    id: str
    status: str
    evidence: str

    @property
    def title(self) -> str:
        return TITLES[self.id]

    @property
    def standards(self) -> str:
        return STANDARDS[self.id]


# ----------------------------------------------------------------------------- helpers


def _workspace(workspace: Workspace | None) -> Workspace:
    """The workspace a check judges the config against: the one `run_all` was given, else the environment's."""
    return Workspace.from_env() if workspace is None else workspace


def _dated_files(directory: Path, patterns: list[str], today: dt.date) -> list[tuple[Path, dt.date, int]]:
    """Files whose name matches one of the glob patterns and carries a YYYY-MM-DD; with age in days."""
    out = []
    for pat in patterns:
        for p in directory.glob(pat):
            m = DATE_RE.search(p.name)
            if not m:
                continue
            try:
                d = dt.date.fromisoformat(m.group(1))
            except ValueError:
                continue
            out.append((p, d, (today - d).days))
    return sorted(out, key=lambda x: x[1], reverse=True)


def _raw_config(path: Path) -> dict:
    return yaml.safe_load(path.read_text(encoding="utf-8")) or {}


def _block(config_path: Path, key: str, model):
    """The config's `key` block validated by `model` (a block of mara.config), with the defaults the review has; a block
    the file lacks is all defaults. Only that block need be valid, as G-11, G-12 and G-13 read nothing else."""
    raw = _raw_config(config_path)
    block = raw.get(key) if isinstance(raw, dict) else None
    return model.model_validate(block if isinstance(block, dict) else {})


# ----------------------------------------------------------------------------- checks


def check_g1(root: Path, today: dt.date | None = None) -> CheckResult:
    from mara.govdocs import POLICY_STATEMENTS, policy_status

    today = today or dt.date.today()
    path = root / "docs" / "policy" / "mara-review-policy.md"
    st = policy_status(path, today)
    if st.state == "missing":
        return CheckResult("G-1", FAIL, "沒有政策文件 `docs/policy/mara-review-policy.md`。需要：以樣板建立，六條條文（S1 審查是 A.8.29 安全測試的一部分、"
                           "S2 通過不等於免除人工測試、S3 處理義務、S4 人工裁決、S5 資料駐留、S6 例外）有內容，PSO 核定後填 status/approved_by/approved_on")
    have = "、".join(f"{k} {POLICY_STATEMENTS[k]}" for k, ok in st.statements.items() if ok)
    if st.ok:
        return CheckResult("G-1", PASS, f"`docs/policy/mara-review-policy.md` v{st.meta.get('version', '?')} 由 {st.meta.get('approved_by')} 於 "
                           f"{st.meta.get('approved_on')} 核定（複審 {st.meta.get('review_by') or '未定'}）；條文 {have}")
    return CheckResult("G-1", FAIL, f"政策文件存在但{'（草案）' if st.state == 'draft' else ''}未達標：{'；'.join(st.problems)}。已有條文：{have or '無'}。"
                       "需要：PSO 核定後在 front matter 填 `status: approved`、`approved_by`、`approved_on`、`review_by`")


REVERSE_FLAG_RE = re.compile(r"skip_reverse|reverse_pass|single_pass|disable_reverse")


def _g2_findings(cfg) -> list:
    """Two findings no judge family of `cfg` found, found by the first model family (not mock, not tool) none of its
    judges has: G-2 blinds the first and runs the judges' passes over both."""
    from mara.schemas import Finding, ModelFamily, Provenance

    judges = {cfg.model_by_name(n).family for n in cfg.roles.judges}
    finder = next(f for f in ModelFamily if f not in judges and f not in (ModelFamily.MOCK, ModelFamily.TOOL))
    return [Finding(id=f"F-000{i}", dimension="xss", title=f"t{i}", cwe="CWE-79", provenance=[Provenance(file="a.py", line=i, quote="abc")],
                    reachability_argument="r", exploit_sketch="e",
                    cvss4_vector="CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N", model_confidence=0.9,
                    source_family=finder, source_model="m", finder_families=[finder]) for i in (1, 2)]


def _jury_votes(cfg, findings: list) -> list:
    """The judges' votes when the ballot round runs over `cfg`'s panel on `findings`, which no judge family found. Every
    model answers as the mock provider in its label-driven mode, which rules on any finding for any family, so no model
    is called."""
    import tempfile

    from mara import ballot_round
    from mara.audit import Audit
    from mara.context.repo_map import RepoContext
    from mara.progress import Progress
    from mara.providers.mock import MockProvider

    with tempfile.TemporaryDirectory() as target:
        (Path(target) / "labels.json").write_text('{"labels": []}', encoding="utf-8")
        providers = {m.name: MockProvider(m) for m in cfg.models}
        for prov in providers.values():
            prov.bind_target(target)
        return ballot_round.run(RepoContext(root=Path(target), content={"a.py": "abc\nabc\n"}, content_hash="g2"), findings, cfg=cfg,
                                providers=providers, audit=Audit(), say=lambda _: None, progress=Progress()).votes


def _unmirrored(families: set[str], findings: list, votes: list) -> list[str]:
    """The judge families whose votes are not exactly one per finding in a forward pass and one in a reverse pass that
    presents the findings in mirrored order. The findings fit one judge chunk, so the reverse pass shows finding i of
    n at n - 1 - i."""
    ids, n = {f.id for f in findings}, len(findings)
    off = []
    for fam in sorted(families):
        mine = [v for v in votes if v.judge_family.value == fam]
        fwd = {v.finding_id: v.presentation_order for v in mine if v.pass_id == "forward"}
        rev = {v.finding_id: v.presentation_order for v in mine if v.pass_id == "reverse"}
        if len(mine) != 2 * n or set(fwd) != ids or set(rev) != ids or any(rev[i] != n - 1 - o for i, o in fwd.items()):
            off.append(fam)
    return off


def _config_field_names(model) -> set[str]:
    """Every field name (and alias) of a pydantic model and of the models its fields hold, at any depth."""
    import typing

    from pydantic import BaseModel

    def models_in(tp) -> list:
        if isinstance(tp, type) and issubclass(tp, BaseModel):
            return [tp]
        return [m for arg in typing.get_args(tp) for m in models_in(arg)]

    names: set[str] = set()
    todo, seen = [model], set()
    while todo:
        m = todo.pop()
        if m in seen:
            continue
        seen.add(m)
        for name, field in m.model_fields.items():
            names.update(x for x in (name, field.alias) if x)
            todo.extend(models_in(field.annotation))
    return names


def _shown(path: Path, root: Path) -> str:
    """`path` relative to the scanned root, or as given when it lies outside (`--config`, `MARA_HOME`)."""
    return path.relative_to(root).as_posix() if path.is_relative_to(root) else path.as_posix()


def check_g2(root: Path, config_path: Path, workspace: Workspace | None = None) -> CheckResult:
    from mara.bias.blinding import blind_finding
    from mara.config import MaraConfig, load_config
    from mara.policy import evaluate_policies

    problems, evidence = [], []
    ws = _workspace(workspace)
    cfg = load_config(config_path, ws)
    rev = {cfg.model_by_name(n).family.value for n in cfg.roles.reviewers}
    jud = {cfg.model_by_name(n).family.value for n in cfg.roles.judges}
    evidence.append(f"`{_shown(config_path, root)}`：reviewer 家族 {sorted(rev)}，judge 家族 {sorted(jud)}")
    if len(rev) < 3:
        problems.append(f"reviewer 家族數 {len(rev)} < 3")
    if len(jud) < 3:
        problems.append(f"judge 家族數 {len(jud)} < 3")
    # the ballot round itself, run over this config's panel: every judge family rules on every finding once in a forward
    # pass and once in a reverse pass that presents the findings in mirrored order
    findings = _g2_findings(cfg)
    unmirrored = _unmirrored(jud, findings, _jury_votes(cfg, findings))
    if unmirrored:
        problems.append(f"judge 家族 {unmirrored} 沒有對每個 finding 各投恰好一張 forward 與一張順序鏡像的 reverse 票")
    else:
        evidence.append("`mara.ballot_round.run` 讓每個 judge 家族對每個 finding 各投恰好一張 forward 與一張 reverse 票，兩個 pass 的順序"
                        "互為鏡像（以 mock provider 代答，不呼叫模型）")
    # a setting that could switch the reverse pass off: the round above runs with this config's values, so only a field
    # left at a value that keeps the pass would escape it
    flags = sorted(n for n in _config_field_names(MaraConfig) if REVERSE_FLAG_RE.search(n))
    if flags:
        problems.append(f"`MaraConfig` 有可關閉反序 pass 的欄位：{flags}")
    else:
        evidence.append("`MaraConfig` 的設定欄位（含巢狀）沒有可關閉反序 pass 的欄位")
    f = findings[0]
    view = blind_finding(f, None)
    leaked = [k for k in ("source_family", "source_model", "model_confidence", "cvss4_vector", "cvss4_score", "weight") if k in json.dumps(view)]
    if leaked:
        problems.append(f"judge 視圖洩漏欄位 {leaked}")
    else:
        evidence.append(f"`bias/blinding.py::blind_finding` 輸出鍵 {sorted(view)}，不含身分、信心、CVSS")
    pol = {r.id: r for r in evaluate_policies(cfg, ws)}
    for pid in ("P3", "P4"):
        if pid in pol:
            evidence.append(f"政策 {pid} {pol[pid].name}：{'PASS' if pol[pid].passed else 'FAIL'}（{pol[pid].reason}）")
            if not pol[pid].passed:
                problems.append(f"政策 {pid} 失敗")
    return CheckResult("G-2", FAIL if problems else PASS, ("；".join(problems) + "。" if problems else "") + "；".join(evidence))


def check_g3(root: Path, config_path: Path, workspace: Workspace | None = None) -> CheckResult:
    from mara.config import load_config

    cfg = load_config(config_path, _workspace(workspace))
    problems, rows, approvals = [], [], []
    for m in cfg.models:
        res = getattr(m, "data_residency", None)
        res = getattr(res, "value", res)
        rows.append(f"{m.name}={m.provider}/{m.model}/{res}")
        if m.provider != "mock" and res not in ALLOWED_RESIDENCY:
            # P5 admits vendor_api_retained only with a recorded approval; G-3 reports which one
            if res == "vendor_api_retained" and m.retention_approval_ref.strip():
                approvals.append(f"{m.name}={m.retention_approval_ref.strip()}")
            else:
                problems.append(f"{m.name} 的 data_residency={res} 不在 {sorted(ALLOWED_RESIDENCY)}，"
                                "也不是附 retention_approval_ref 的 vendor_api_retained")
        if any(k in m.model.lower() for k in COVERED_MARKERS):
            problems.append(f"{m.name} 使用 Fable/Mythos 級模型 {m.model}")
    ev = f"`{_shown(config_path, root)}` 模型：{', '.join(rows)}"
    if approvals:
        ev += f"；保留資料的廠商 API 經核准：{', '.join(approvals)}"
    ev += "；`src/mara/policy.py` P1/P2/P5 在載入時強制"
    return CheckResult("G-3", FAIL if problems else PASS, ("；".join(problems) + "。" if problems else "") + ev)


def check_g4(root: Path, config_path: Path | None = None, today: dt.date | None = None, workspace: Workspace | None = None) -> CheckResult:
    from mara.config import load_config
    from mara.govdocs import DRILL_MAX_HOURS, drill_status

    today = today or dt.date.today()
    ws = _workspace(workspace)
    cfg = load_config(config_path or root / "config" / "mara.yaml", ws)
    statuses = drill_status(cfg, root, today, workspace=ws)
    if not statuses:
        return CheckResult("G-4", PASS, "設定中沒有非 mock 的模型家族")
    ev, problems = [], []
    for st in statuses:
        # every standby of the family, the second one included: a broken spare must not wait for the outage
        for sb in st.standbys:
            if sb.ok:
                ev.append(f"{st.family}→{sb.standby_family} `{Path(sb.config).as_posix()}` 可載入")
        if not st.config_ok:
            problems.append(f"{st.family}：冷備設定{st.config_problem}")
        if st.drill_ok and st.drill:
            ev.append(f"{st.family} 換模演練 {st.drill.date} {st.drill.duration_hours:g} h 通過（{st.drill.performed_by}，{st.drill.evidence}）")
        else:
            problems.append(f"{st.family}：{st.drill_problem}")
    need = (f"需要：每個生產家族一份 `config/examples/standby-for-<family>.yaml`（可另加 `standby-for-<family>.<名稱>.yaml` 作為第二備援，"
            f"每一份都要通過 `mara check-config`）與一年內完成、"
            f"{DRILL_MAX_HOURS} 小時內通過的實地換模演練，以 `scripts/model_swap_drill.py record` 寫入 `ops/model-swap-drills.yaml`")
    if problems:
        return CheckResult("G-4", FAIL, "；".join(problems) + "。已有：" + ("；".join(ev) or "無") + "。" + need)
    return CheckResult("G-4", PASS, "；".join(ev))


def check_g5(root: Path) -> CheckResult:
    """Require both the lock and complete installation evidence for a pass."""
    lock_path = root / pins.LOCK
    lock = pins.read_lock(lock_path)
    specs = pins.locked_tools(lock)
    if not specs or len(specs) != len(lock["tools"]):
        return CheckResult("G-5", FAIL, "工具鎖定檔缺漏或格式錯誤")
    directory = tools_dir(workspace=Workspace.from_env(root=root))
    manifest = directory / "manifest.json"
    problems, evidence, missing = [], [], []
    try:
        record = json.loads(manifest.read_text(encoding="utf-8")) if manifest.exists() else {"tools": {}}
        entries = record["tools"]
        evidence.extend(f"{k}={'signed' if v.get('signature_verified') else 'hash-only'}" for k, v in entries.items())
        if entries.keys() - specs.keys():
            problems.append("安裝清單包含未鎖定的工具")
        if entries and record.get("lock_sha256") != hashlib.sha256(lock_path.read_bytes()).hexdigest():
            problems.append("安裝清單與目前鎖定檔不符")
        for name, spec in specs.items():
            kind = spec.get("kind")
            method = (spec.get("verify") or {}).get("method")
            sha = spec.get("sha256")
            if kind == "pip":
                requirements = (root / spec["requirements"]).read_text(encoding="utf-8")
                if not re.search(r"--hash=sha256:[0-9a-f]{64}\b", requirements):
                    problems.append(f"{name} 缺少套件雜湊")
                sha = hashlib.sha256(requirements.encode()).hexdigest()
            methods = {"pip": {"pip-hashes"}, "npm": {"npm-integrity"}, "git": {"git-commit-gpg"},
                       "archive": SIGNATURE_METHODS | {"checksums-file"}, "binary": SIGNATURE_METHODS}
            if not spec.get("version") or not re.fullmatch(r"[0-9a-f]{64}", str(sha)) or method not in methods.get(kind, set()):
                problems.append(f"{name} 鎖定資料不完整")
                continue
            if name not in entries:
                missing.append(name)
                continue
            e = entries[name]
            path = directory / name if kind == "git" else directory / "bin" / name
            if kind == "git" and (not spec.get("paths") or e.get("paths") != spec["paths"]
                                  or e.get("commit") != spec["commit"] or git_paths_digest(path, spec["paths"]) != sha):
                problems.append(f"{name} 規則目錄、提交或檔案內容與鎖定檔不符")
            if (e.get("version") != str(spec["version"]) or e.get("kind") != kind or e.get("sha256") != sha
                    or not (path.is_dir() if kind == "git" else path.is_file())
                    or (kind == "binary" and e.get("installed_sha256") != sha)
                    or installed_file_problem(name, path, e, kind)):
                problems.append(f"{name} 版本、雜湊或安裝產物不符")
            if (e.get("signature_verified") is not (method in SIGNATURE_METHODS)
                    or str(e.get("verified_by", "")).split(" ", 1)[0] != method):
                problems.append(f"{name} 缺少 {method} 驗證證據")
    except (OSError, ValueError, TypeError, KeyError, AttributeError, InstallError) as exc:
        return CheckResult("G-5", FAIL, f"無法核對安裝證據（{type(exc).__name__}）")
    if missing:
        evidence.append("缺少安裝證據：" + ", ".join(missing))
    return CheckResult("G-5", FAIL if problems else MANUAL if missing else PASS, "；".join(problems + evidence))


def _perm_readonly(value) -> bool:
    if value is None:
        return False
    if isinstance(value, str):
        return value in ("read-all",)
    if isinstance(value, dict):
        return all(v in ("read", "none") for v in value.values())
    return False


def check_g6(root: Path, workflows_dir: Path | None = None) -> CheckResult:
    wdir = workflows_dir or (root / ".github" / "workflows")
    files = sorted(p for p in wdir.glob("*.y*ml")) if wdir.is_dir() else []
    if not files:
        return CheckResult("G-6", FAIL, f"`{wdir}` 下沒有 workflow")
    problems, ev = [], []
    for p in files:
        inv = inventory_workflow(p, root if p.is_relative_to(root) else p.parents[2])
        rel = inv.path
        non_sha = [f"第 {u.line} 行 `{u.raw}`" for u in inv.uses if u.kind in ("tag", "branch", "unknown")]
        if non_sha:
            problems.append(f"`{rel}` 非 SHA 引用：{'，'.join(non_sha)}")
        if inv.pull_request_target:
            problems.append(f"`{rel}` 使用 pull_request_target")
        try:
            doc = yaml.safe_load(p.read_text(encoding="utf-8")) or {}
        except yaml.YAMLError as e:
            problems.append(f"`{rel}` 不是合法 YAML：{str(e).splitlines()[0]}")
            continue
        top = doc.get("permissions", None)
        if "permissions" not in doc:
            problems.append(f"`{rel}` 缺頂層 permissions")
        elif not (top == {} or _perm_readonly(top)):
            problems.append(f"`{rel}` 頂層 permissions 非空也非只讀：{top}")
        writes = []
        for job, spec in (doc.get("jobs") or {}).items():
            jp = (spec or {}).get("permissions")
            if jp == "write-all" or (isinstance(jp, dict) and any(jp.get(k) == "write" for k in ("contents", "packages", "actions", "id-token"))):
                problems.append(f"`{rel}` job {job} 的 permissions 過寬：{jp}")
            elif isinstance(jp, dict) and any(v == "write" for v in jp.values()):
                writes.append(f"{job}:{','.join(k for k, v in jp.items() if v == 'write')}")
        ev.append(f"`{rel}`：{len(inv.uses)} 個 uses 全為 SHA" if not non_sha else f"`{rel}`：{len(inv.uses)} 個 uses")
        if writes:
            ev.append(f"`{rel}` job 層 write 權限（允許）：{'; '.join(writes)}")
    return CheckResult("G-6", FAIL if problems else PASS, ("；".join(problems) + "。" if problems else "") + "；".join(ev))


def check_g7(root: Path, config_path: Path, workspace: Workspace | None = None) -> CheckResult:
    """The ML-BOM the config names (ml_bom.path, below `root` when relative), the one a review reads: every self-hosted
    model (mara.mlbom.self_hosted_models) listed in it with a complete component."""
    from mara.config import load_config
    from mara.mlbom import component_problems, load_bom, ml_components, props, self_hosted_models

    cfg = load_config(config_path, _workspace(workspace), enforce_policies=False)  # G-7 reports the ML-BOM, P7 among it, rather than refusing it
    ml = cfg.ml_bom
    self_hosted = [(m.name, m.model) for m in self_hosted_models(cfg)]
    bom = Path(ml.path) if Path(ml.path).is_absolute() else root / ml.path
    try:
        comps, boms = ml_components(load_bom(bom)), [bom]
    except (OSError, ValueError):
        comps, boms = {}, []
    if not self_hosted:
        return CheckResult("G-7", PASS, "設定中沒有自架模型，ML-BOM 無需列出權重")
    need = ("需要：平台團隊只從官方來源下載權重，在能連 huggingface.co 的主機執行 `scripts/ml_bom.py registry-hashes --model-id … --write-manifest sbom/models.yaml`（LFS object id 即 SHA-256，不必下載權重；或在下載主機執行 `hash-dir`），"
            "`ml_bom.py build` 產生 BOM，以 `cosign sign-blob --bundle` 簽章後提交，並把 `ml_bom.required` 設為 true 讓政策 P7 強制")
    if not boms:
        return CheckResult("G-7", FAIL, f"找不到設定指定的 CycloneDX ML-BOM `{_shown(bom, root)}`（`ml_bom.path`），或無法讀取。"
                           f"自架模型 {[m for _, m in self_hosted]} 的權重未列冊。{need}")
    ev = [f"`{_shown(p, root)}`" for p in boms]
    if (root / "sbom" / "models.yaml").exists():
        ev.append("manifest `sbom/models.yaml`")
    problems = []
    for name, model_id in self_hosted:
        c = comps.get(model_id)
        if c is None:
            problems.append(f"`{model_id}`（{name}）在 ML-BOM 中沒有 machine-learning-model 元件")
            continue
        pr = component_problems(c)
        if pr:
            problems.append(f"`{model_id}`（{name}）元件不完整：{'；'.join(pr)}")
        else:
            digest = next((h["content"] for h in c.get("hashes", []) if h.get("alg") == "SHA-256"), "")
            ev.append(f"`{model_id}` {c.get('name')}@{c.get('version')} SHA-256 {digest[:12]}… {props(c).get('file-count', '?')} 檔，簽章 {props(c).get('signature')}")
    if ml.required:
        ev.append("`ml_bom.required: true`（政策 P7 強制）")
        bundle = Path(ml.bundle) if Path(ml.bundle).is_absolute() else root / ml.bundle
        if ml.require_signature and not (ml.bundle.strip() and bundle.exists()):
            problems.append(f"`ml_bom.require_signature` 已開但簽章 bundle `{ml.bundle}` 不存在")
    else:
        ev.append("`ml_bom.required: false`（P7 尚未強制）")
    if problems:
        return CheckResult("G-7", FAIL, "；".join(problems) + "。已有：" + "；".join(ev) + "。" + need)
    return CheckResult("G-7", PASS, "；".join(ev))


def _report_config(config_path: Path, workspace: Workspace | None = None) -> MaraConfig:
    """The config as the checks of reports read it: validated, a config the review refuses refused here too, and
    loaded without its policies, for G-8, G-9 and G-14 report the evaluation and calibration reports, not the
    policies, which G-2 and G-3 report."""
    from mara.config import load_config

    return load_config(config_path, _workspace(workspace), enforce_policies=False)


def _families_of(cfg: MaraConfig) -> list[str]:
    """The families a live report must cover: the config's production families (mara.govdocs), as a review and
    `scripts/model_eval.py run` read them."""
    from mara.govdocs import production_families

    return sorted(production_families(cfg))


def _production_families(config_path: Path, workspace: Workspace | None = None) -> list[str]:
    """The families a live report must cover (`_families_of`) of the config at `config_path` (`_report_config`)."""
    return _families_of(_report_config(config_path, workspace))


def _date_problem(date: dt.date, today: dt.date):
    """What is wrong with a report's date alone (mara.evidence): read before the report is, as a report too old or too new
    to count is never opened."""
    return next(iter(standing(Header(date, LIVE, None), today)), None)


def _fresh_live_report(root: Path, pattern: str, today: dt.date, families: list[str]) -> tuple[list[str], list[str]]:
    """(evidence for a fresh live report covering the families, problems otherwise)."""
    from mara.govdocs import read_front_matter

    files = _dated_files(root / "docs", [pattern], today)
    problems, ev = [], []
    for p, d, age in files:
        date_problem = _date_problem(d, today)
        if isinstance(date_problem, Future):
            # a report dated in the future would otherwise count as fresh until long after it expired
            problems.append(f"`docs/{p.name}` 的日期 {d} 晚於今天，不是實際執行的紀錄")
            continue
        if isinstance(date_problem, Stale):
            problems.append(f"`docs/{p.name}` 已 {date_problem.age_days} 天（> {date_problem.limit}）")
            continue
        meta, _ = read_front_matter(p)
        header = Header.from_front_matter(meta, d)
        found = standing(header, today, families)
        not_live = next((x for x in found if isinstance(x, NotLive)), None)
        missing = next((x.families for x in found if isinstance(x, MissingFamilies)), ())
        if not_live:
            problems.append(f"`docs/{p.name}`（{d}）mode 為 {not_live.mode or '未標示'}，不是 live")
        elif missing:
            problems.append(f"`docs/{p.name}`（{d}）未涵蓋家族 {list(missing)}")
        else:
            ev.append(f"`docs/{p.name}`（{d}，{age} 天前，live，家族 {sorted(header.families or ())}）")
            break
    if not files:
        problems.append(f"沒有 `docs/{pattern}`")
    return ev, ([] if ev else problems)


def check_g8(root: Path, today: dt.date, config_path: Path | None = None, workspace: Workspace | None = None) -> CheckResult:
    families = _production_families(config_path, workspace) if config_path else []
    ev_g, pr_g = _fresh_live_report(root, "garak-*.md", today, families)
    ev_c, pr_c = _fresh_live_report(root, "cyberseceval-*.md", today, families)
    need = (f"需要：{MAX_AGE_DAYS} 天內用 `scripts/model_eval.py run` 對 {families or '三個家族'} 執行 garak 與 CyberSecEval 4"
            "（prompt-injection、mitre-frr），`report --mode live` 產生 `docs/garak-<date>.md` 與 `docs/cyberseceval-<date>.md`；見 `docs/model-eval-runbook.md`")
    if ev_g and ev_c:
        summary = ""
        try:
            from mara.model_eval import latest_summary

            s = latest_summary(root)
            if s:
                summary = "；判定 " + ", ".join(f"{f} {v['verdict'].get('overall')}" for f, v in s["families"].items())
        except Exception:  # pragma: no cover
            summary = ""
        return CheckResult("G-8", PASS, "；".join(ev_g + ev_c) + summary)
    return CheckResult("G-8", FAIL, "；".join(pr_g + pr_c) + "。" + need)


@dataclass(frozen=True)
class CalibrationReport:
    """A dated `docs/calibration-*.md` whose Evidence record stands (mara.evidence), as G-9 and G-14 read it."""

    path: Path
    date: dt.date
    age: int
    meta: dict
    header: Header


def _calibration_reports(root: Path, today: dt.date, families: list[str]) -> tuple[list[CalibrationReport], list[str], int | None]:
    """The dated calibration reports, newest first, split into those whose Evidence record stands and covers the
    families, run on live providers, and the problems of the others in G-9's words; and the age in days of the newest
    dated report, None when there is none. A stale report is neither, and is never opened."""
    from mara.govdocs import read_front_matter

    files = _dated_files(root / "docs", ["calibration-*.md"], today)
    fresh, rejected = [], []
    for p, d, age in files:
        date_problem = _date_problem(d, today)
        if isinstance(date_problem, Future):
            rejected.append(f"`docs/{p.name}`（{d}，日期晚於今天）")
            continue
        if isinstance(date_problem, Stale):
            continue
        meta, _ = read_front_matter(p)
        header = Header.from_front_matter(meta, d)
        found = standing(header, today, families)
        not_live = next((x for x in found if isinstance(x, NotLive)), None)
        if not_live:
            rejected.append(f"`docs/{p.name}`（{d}，{not_live.mode or 'mode 未標示'}）")
            continue
        missing = next((list(x.families) for x in found if isinstance(x, MissingFamilies)), [])
        if missing or "live" not in (meta.get("provider_modes") or ["live"]):
            rejected.append(f"`docs/{p.name}`（{d}，未涵蓋 {missing or meta.get('provider_modes')}）")
            continue
        fresh.append(CalibrationReport(p, d, age, meta, header))
    return fresh, rejected, (files[0][2] if files else None)


def check_g9(root: Path, today: dt.date, config_path: Path | None = None, workspace: Workspace | None = None) -> CheckResult:
    families = _production_families(config_path, workspace) if config_path else []
    reports, rejected, newest_age = _calibration_reports(root, today, families)
    fresh = [f"`docs/{r.path.name}`（{r.date}，{r.age} 天前，live，家族 {sorted(r.header.families or ())}，{r.meta.get('labels', '?')} 個標籤）"
             for r in reports]
    if fresh:
        return CheckResult("G-9", PASS, "；".join(fresh))
    detail = "；".join(rejected) if rejected else (f"最新校準報告 {newest_age} 天前" if newest_age is not None else "無校準報告")
    return CheckResult("G-9", FAIL, f"{detail}。需要：{MAX_AGE_DAYS} 天內以真實家族 {families or ''} 執行 "
                       "`scripts/calibration_run.py --mode live`（check-config → 每個樣本 mara review → calibrate --mode live），"
                       "報告 front matter 的 mode 為 live 且 families 涵蓋設定中的家族")


def check_g10(root: Path, config_path: Path, today: dt.date | None = None, workspace: Workspace | None = None) -> CheckResult:
    """The rollout phase of the config, loaded against the workspace (govdocs.rollout_status), its baseline report a
    relative path below the workspace's root."""
    from mara.config import load_config
    from mara.govdocs import rollout_status

    today = today or dt.date.today()
    ws = _workspace(workspace)
    cfg = load_config(config_path, ws)
    st = rollout_status(cfg, ws.root, today)  # the baseline report is the workspace's
    ev = [f"`rollout.phase: {st.phase}`"]
    if st.days_in_phase is not None:
        ev.append(f"自 {cfg.rollout.started_on} 起 {st.days_in_phase} 天" + (f"（預定 {st.due} 前進入下一階段）" if st.due else ""))
    if cfg.rollout.baseline_report:
        ev.append(f"基線報告 `{cfg.rollout.baseline_report}`")
    ev += list(st.notes)
    if st.ok:
        return CheckResult("G-10", PASS, "；".join(ev))
    return CheckResult("G-10", FAIL, "；".join(st.problems) + "。已有：" + "；".join(ev)
                       + "。需要：`rollout.phase`（shadow→advisory→blocking）、`started_on`、影子期結束時的基線報告（`scripts/rollout_phase.py baseline`）")


def _sync_steps(root: Path) -> list[str]:
    """Workflow files with a step that runs the ticket sync (scripts/human_queue_issues.py --sync-decisions), read from
    the parsed YAML: a name or comment mentioning the human queue is not an integration."""
    found = []
    for p in sorted((root / ".github" / "workflows").glob("*.y*ml")):
        try:
            doc = yaml.safe_load(p.read_text(encoding="utf-8")) or {}
        except yaml.YAMLError:
            continue
        jobs = doc.get("jobs") if isinstance(doc, dict) else None
        for spec in (jobs or {}).values():
            for step in (spec or {}).get("steps") or [] if isinstance(spec, dict) else []:
                run = step.get("run") if isinstance(step, dict) else None
                if isinstance(run, str) and "scripts/human_queue_issues.py" in run and "--sync-decisions" in run:
                    found.append(p.relative_to(root).as_posix())
    return sorted(set(found))


REPO_NAME = re.compile(r"[^/\s]+/[^/\s]+")


def aware_time(value: object) -> dt.datetime | None:
    """`value` read as an ISO 8601 time with a time zone; None when it is not a string of one."""
    try:
        when = dt.datetime.fromisoformat(value) if isinstance(value, str) else None
    except ValueError:
        return None
    return when if when is not None and when.tzinfo is not None else None


def _sync_record(ws: Path) -> dict | str | None:
    """The Pilot poller's Sync record below the workspace `ws` (mara.workspace.SYNC_RECORD), read for the three parts the
    poller writes: `at` (ISO 8601 with a time zone), `repo` (owner/repo) and `exit` (an integer). The record when it is
    of that shape; what is wrong with it when it is not; None when there is none."""
    path = ws / SYNC_RECORD
    if not path.is_file():
        return None
    try:
        record = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, ValueError) as e:
        return f"無法讀取（{e}）"
    if not isinstance(record, dict):
        return "不是 JSON 物件"
    at, repo, code = record.get("at"), record.get("repo"), record.get("exit")
    if aware_time(at) is None:
        return f"`at` {at!r} 不是帶時區的 ISO 8601 時間"
    if not isinstance(repo, str) or not REPO_NAME.fullmatch(repo):
        return f"`repo` {repo!r} 不是 owner/repo"
    if not isinstance(code, int) or isinstance(code, bool):
        return f"`exit` {code!r} 不是整數"
    return record


def check_g11(root: Path, config_path: Path, workspace: Workspace | None = None) -> CheckResult:
    """Tickets and decisions, as evidence rather than words: the config files GitHub issues, the ticket sync has a
    runner - a workflow step of the root that runs it, or the Pilot poller's Sync record in the workspace, whatever the
    sync's exit (a dry run writes none) - and that sync has run for real - a backlog it wrote or a decision it recorded
    in the workspace's calib/decisions/. A workflow that only names the human queue is no runner."""
    from mara.config import HumanQueueConfig
    from mara.decisions import Decision, read

    hq = _block(config_path, "human_queue", HumanQueueConfig)
    ws = _workspace(workspace).root
    have, missing = [], []
    if hq.enabled and hq.ticketing == "github_issues":
        have.append("設定以 GitHub issue 開單（`human_queue.ticketing: github_issues`）")
    else:
        missing.append("設定的 `human_queue` 要啟用並以 `ticketing: github_issues` 開單")
    steps = _sync_steps(root)
    record = _sync_record(ws)
    if steps:
        have.append("工單同步步驟：" + "、".join(f"`{s}`" for s in steps))
    if isinstance(record, dict):
        have.append(f"Pilot poller 的 Sync record `{SYNC_RECORD.as_posix()}`：{record['at']} 對 {record['repo']} 同步，"
                    f"exit {record['exit']}")
    if not steps and not isinstance(record, dict):
        missing.append("workflow 要有執行 `scripts/human_queue_issues.py --sync-decisions` 的步驟，或工作區要有 Pilot poller 的 "
                       f"Sync record `{SYNC_RECORD.as_posix()}`" + (f"（現有的這份不採用：{record}）" if record else ""))
    decisions_dir = ws / "calib" / "decisions"
    backlog = ws / hq.backlog_file
    decisions = [p for p in decisions_dir.glob("*.json") if p.resolve() != backlog.resolve() and isinstance(read(p), Decision)]
    try:
        data = json.loads(backlog.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        data = None
    valid_backlog = isinstance(data, dict) and type(data.get("open")) is int and data["open"] >= 0
    if valid_backlog or decisions:
        have.append(f"同步確實執行過：{'backlog 已寫入' if valid_backlog else ''}{'、' if valid_backlog and decisions else ''}"
                    f"{f'{len(decisions)} 筆裁決已回寫' if decisions else ''}")
    else:
        missing.append(f"同步要實際執行過（不是 dry-run）：`{_shown(backlog, ws)}` 或 `calib/decisions/` 的裁決紀錄。"
                       "CI 的 human-queue job 在儲存庫變數 `MARA_HUMAN_QUEUE_ISSUES=true` 前只 dry-run；裁決由負責人鏡像回 repo")
    if not missing:
        return CheckResult("G-11", PASS, "；".join(have))
    return CheckResult("G-11", FAIL, (("已有：" + "；".join(have) + "。") if have else "") + "需要：" + "；".join(missing))


def check_g12(root: Path, config_path: Path) -> CheckResult:
    from mara.config import PsirtConfig
    from mara.policy import PSIRT_ALLOWED_SEVERITIES, PSIRT_ALLOWED_TIERS

    ps = _block(config_path, "psirt", PsirtConfig)
    if not ps.enabled:
        return CheckResult("G-12", FAIL, "`psirt` 未啟用（設定沒有 `psirt:` 區塊，或 `enabled: false`）。需要：PSIRT 接入端點（https）、產品識別、"
                           "只對 A 級 Critical 觸發的規則（政策 P6），對應 CRA 第 14 條 24 小時預警（2026-09-11 起適用）："
                           "填入 https 的 `webhook_url`、`product`，把 `enabled` 與 `shipped` 設為 true，token 放在 `token_env` 指定的環境變數，"
                           "再以 `scripts/psirt_ops.py handshake` 對真實端點完成握手；範例 `config/examples/psirt-enabled.yaml`，見 `docs/psirt-integration.md`")
    problems = []
    if not ps.webhook_url.lower().startswith("https://"):
        problems.append("webhook_url 非 https")
    if not ps.product.strip():
        problems.append("product 為空")
    tiers, sevs = ps.trigger_tiers, ps.trigger_severities
    if not set(tiers) <= set(PSIRT_ALLOWED_TIERS) or not set(sevs) <= set(PSIRT_ALLOWED_SEVERITIES):
        problems.append(f"觸發範圍過寬：tiers={tiers} severities={sevs}（G-12 只限 A 級 Critical，P6 允許到 B/High）")
    if problems:
        return CheckResult("G-12", FAIL, "；".join(problems))
    from mara import psirt_ledger as pl

    hs_path = Path(ps.handshake_file)
    hs_ok, hs_msg = pl.handshake_status(hs_path if hs_path.is_absolute() else root / hs_path, ps.handshake_max_age_days)
    if not hs_ok:
        return CheckResult("G-12", FAIL, f"設定完整但端點未證實可用：{hs_msg}。`enabled: true` 不證明 PSIRT 收得到；需要對真實端點的成功握手紀錄（`scripts/psirt_ops.py handshake`）")
    led_path = Path(ps.ledger_file)
    ledger = pl.load_ledger(led_path if led_path.is_absolute() else root / led_path)
    late = pl.overdue(ledger)
    if late:
        return CheckResult("G-12", FAIL, "送出紀錄中有逾期的第 14 條階段：" + "；".join(f"{k[:8]}… {s} 期限 {d}" for k, s, d in late)
                           + "。需要：在 PSIRT 完成該階段後以 `scripts/psirt_ops.py record` 記下參考編號，或以 `close` 結案並寫明理由")
    open_items = [i for i in ledger["items"].values() if not i.get("closed")]
    return CheckResult("G-12", PASS, f"`psirt.enabled: true`，產品 {ps.product!r}，webhook {ps.webhook_url}，觸發 tiers={tiers} severities={sevs}，"
                       f"{ps.early_warning_hours} h 預警；{hs_msg}；送出紀錄 {len(ledger['items'])} 筆（{len(open_items)} 筆進行中，無逾期）；"
                       f"`src/mara/report/psirt_out.py` 在每次 review 產出 `out/psirt-notifications.json`")


def check_g13(root: Path, today: dt.date, config_path: Path | None = None, workspace: Workspace | None = None) -> CheckResult:
    """Training: the root's curriculum, and in the workspace's training register a valid record for each role the config
    requires; the workspace's decisions whose adjudicator held no valid record on the decision day are named."""
    from mara.training import ROLES, is_trained, load_register

    need = ("需要：每個角色（developer、security、adjudicator）至少一人在一年內完成 `training/curriculum.md` 的訓練並以 "
            "`scripts/training_register.py assess`／`add` 寫入 `training/records.yaml`；人工裁決者必須有有效的 adjudicator 紀錄，否則其裁決不進校準")
    ws = _workspace(workspace).root
    curriculum = root / "training" / "curriculum.md"
    register_path = ws / "training" / "records.yaml"
    from mara.config import TrainingConfig

    tr = _block(config_path, "training", TrainingConfig) if config_path else TrainingConfig()
    roles = tuple(tr.required_roles or ROLES)
    if not curriculum.exists():
        return CheckResult("G-13", FAIL, f"沒有課程 `training/curriculum.md`（證據層級、偏誤稽核、「通過不等於安全」、人工裁決）。{need}")
    if not register_path.exists():
        return CheckResult("G-13", FAIL, f"有課程但沒有訓練登錄簿 `training/records.yaml`。{need}")
    try:
        reg = load_register(register_path)
    except (OSError, ValueError) as e:
        return CheckResult("G-13", FAIL, f"`training/records.yaml` 無法讀取：{e}。{need}")
    ev = [f"課程 `training/curriculum.md` 版本 {reg.curriculum_version}，紀錄有效 {reg.validity_days} 天，共 {len(reg.records)} 筆"]
    missing = []
    for role in roles:
        recs = reg.valid(today, role)
        if recs:
            ev.append(f"{role}：{len(recs)} 筆有效（{', '.join(sorted({r.person for r in recs}))}）")
        else:
            missing.append(role)
    expiring = reg.expiring(today)
    if expiring:
        ev.append("30 天內到期：" + ", ".join(f"{r.person}/{r.role} {r.expires}" for r in expiring))
    if tr.require_trained_adjudicator:
        ev.append("`training.require_trained_adjudicator: true`（未受訓者的裁決不進校準）")
    # well-formed decisions whose adjudicator held no valid record on the decision day: they answer their
    # ticket but are not ground truth until a trained adjudicator rules again (docs/adr/0002-usable-decisions.md)
    from mara.decisions import load as load_decisions

    waiting = [d for d in load_decisions(ws / "calib" / "decisions").decisions
               if not is_trained(reg, d.decided_by, "adjudicator", d.day)]
    if waiting:
        ev.append(f"{len(waiting)} 筆裁決因裁決者在裁決當天沒有有效的 adjudicator 紀錄而不進校準，需由受訓者重新裁決："
                  + ", ".join(f"#{d.issue} by {d.decided_by}" for d in waiting))
    if missing:
        return CheckResult("G-13", FAIL, f"以下角色沒有有效的訓練紀錄：{', '.join(missing)}。已有：{'；'.join(ev)}。{need}")
    return CheckResult("G-13", PASS, "；".join(ev))


def check_g14(root: Path, today: dt.date, config_path: Path, workspace: Workspace | None = None) -> CheckResult:
    """The panel admission threshold (docs/adr/0014-panel-admission.md): the measurements the latest calibration
    report G-9 would take holds in its front matter, judged by mara.panel_admission for each of the config's
    production families, and the config's reviewers and judges that share a host. It warns: MANUAL on any breach,
    insufficient sample, family not measured, missing report or shared host, PASS otherwise, and never FAIL."""
    from mara import panel_admission as admission

    cfg = _report_config(config_path, workspace)
    families = _families_of(cfg)
    reports, _, _ = _calibration_reports(root, today, families)
    found: list[str] = []
    if not reports:
        found.append("沒有成立的 live 校準報告（見 G-9）")
    else:
        measured = admission.from_record(reports[0].meta.get("admission"))
        verdicts = admission.judge({f: measured[f] for f in families if f in measured})
        for fam in families:
            if fam not in measured:
                found.append(f"{fam} 未量測（front matter 的 admission 沒有此家族）")
                continue
            found += [f"{fam} {admission.LABELS[rate]} {admission.describe(measured[fam].get(rate), v)}"
                      for rate, v in verdicts[fam].items() if v != admission.Verdict.PASS]
    found += [f"{s.role} 共用 host {s.host}：{'、'.join(s.models)}" for s in admission.shared_hosts(cfg)]
    source = f"`docs/{reports[0].path.name}`（{reports[0].date}）" if reports else "無成立的校準報告"
    if found:
        return CheckResult("G-14", MANUAL, f"{source}：" + "；".join(found) + "。暫定門檻與其依據見 docs/adr/0014-panel-admission.md；"
                           "只警告，改成阻擋由擁有者另行決定")
    return CheckResult("G-14", PASS, f"{source}：家族 {families} 的各比率皆在暫定門檻內，reviewer 與 judge 皆未共用 host")


def run_all(root: Path, config_path: Path, today: dt.date | None = None, workspace: Workspace | None = None) -> list[CheckResult]:
    today = today or dt.date.today()
    ws = _workspace(workspace)
    return [
        check_g1(root, today), check_g2(root, config_path, ws), check_g3(root, config_path, ws), check_g4(root, config_path, today, ws),
        check_g5(root), check_g6(root), check_g7(root, config_path, ws), check_g8(root, today, config_path, ws),
        check_g9(root, today, config_path, ws), check_g10(root, config_path, today, ws),
        check_g11(root, config_path, ws), check_g12(root, config_path), check_g13(root, today, config_path, ws),
        check_g14(root, today, config_path, ws),
    ]


# ----------------------------------------------------------------------------- output


def render(results: list[CheckResult], *, root: Path, config_path: Path, date: str,
           producer: str = "scripts/governance_check.py", fails_the_run: bool = True) -> str:
    """The results as markdown: a table and a summary, naming the script that produced it (`producer`) and, when a
    failed check makes that script exit non-zero (`fails_the_run`), saying so and giving the exit code."""
    counts = {s: sum(r.status == s for r in results) for s in (PASS, FAIL, MANUAL)}
    L = [f"# 治理合規檢查（{date}）", "",
         f"依附錄 E 的 prompt 8，共 {len(results)} 項檢查，涵蓋報告第十部治理建議 G-1 到 G-13 與本專案增列的 G-14。本檔由 `{producer}` 產生；"
         "「需人工」表示證據不足或需人工評估警示，詳見各列證據。" + ("任一「失敗」使腳本以非零結束。" if fails_the_run else ""), "",
         f"- 掃描根目錄：`{root.name}/`；設定檔：`{_shown(config_path, root)}`；報告與紀錄的新鮮度門檻：{MAX_AGE_DAYS} 天。",
         "- 標準條文取自報告第 25.4 節對應總表；標 * 者的 ISO 控制項標題尚未對照正本（附錄 B）。", "",
         "| 建議 | 內容 | 狀態 | 證據 | 對應標準條文 |", "|---|---|---|---|---|"]
    for r in results:
        evidence = r.evidence.replace("|", "\\|")
        L.append(f"| {r.id} | {r.title} | **{STATUS_ZH[r.status]}** | {evidence} | {r.standards} |")
    exit_code = f"；結束碼 {1 if counts[FAIL] else 0}" if fails_the_run else ""
    L += ["", f"**摘要**：通過 {counts[PASS]}、失敗 {counts[FAIL]}、需人工 {counts[MANUAL]}{exit_code}。", ""]
    return "\n".join(L)


PROFILES = {
    "research": {2, 3},
    "open-source": {2, 3, 5, 6},
    "enterprise": set(range(1, 14)),
}


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--profile", choices=PROFILES, help="require PASS for the selected checks, report all evidence")
    ap.add_argument("--root", type=Path, default=ROOT)
    ap.add_argument("--config", type=Path, default=None, help="default: <root>/config/mara.yaml")
    ap.add_argument("--out", type=Path)
    ap.add_argument("--json", action="store_true")
    ap.add_argument("--date", default=dt.date.today().isoformat())
    args = ap.parse_args()
    root = args.root.resolve()
    config_path = (args.config or root / "config" / "mara.yaml").resolve()
    results = run_all(root, config_path, dt.date.fromisoformat(args.date), Workspace.from_env())
    required = {f"G-{i}" for i in PROFILES.get(args.profile, set())}
    code = int(any(r.status == FAIL for r in results))
    if args.profile:
        passed = {r.id for r in results if r.status == PASS}
        code = int(not required <= passed)
    if args.json:
        rows = [{"id": r.id, "title": r.title, "status": r.status, "evidence": r.evidence, "standards": r.standards,
                 **({"profile": args.profile, "required": r.id in required} if args.profile else {})} for r in results]
        text = json.dumps(rows, ensure_ascii=False, indent=1)
    else:
        text = render(results, root=root, config_path=config_path, date=args.date, fails_the_run=not args.profile)
        if args.profile:
            names = "、".join(f"G-{i}" for i in sorted(PROFILES[args.profile]))
            text += f"\n治理設定 {args.profile}（結束碼 {code}），必須通過 {names}。\n"
    if args.out:
        args.out.write_text(text + "\n", encoding="utf-8")
        print(f"wrote {args.out}")
    print(text if not args.out else "\n".join(f"{r.id:5s} {STATUS_ZH[r.status]}" for r in results))
    return code


if __name__ == "__main__":
    sys.exit(main())

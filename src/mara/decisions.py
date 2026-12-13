"""Human decisions (G-11 write-back, G-13): the one rule for when a decision counts.

A decision is one adjudicator's true/false-positive ruling on one human-queue key, mirrored from a
closed ticket into calib/decisions/<key>.json by scripts/human_queue_issues.py --sync-decisions.
This module defines that record and the two levels of trust in it (docs/adr/0002-usable-decisions.md):

- well-formed: the record is consistent with itself (a ruling, a decision event, and a key that is
  both its file name and the queue key of its own fields: the v3 key of its claim, or the v2 key of
  its place for a record made before claim identity, docs/adr/0011-claim-identity.md). A well-formed
  decision answers its ticket: the key is not queued again.
- usable: well-formed, under a v3 key, bound to the review it is compared with (the same reviewed content,
  mara.reviewed_content), not contradicted on its key, and - whenever training is required - made by an
  adjudicator holding a valid training record on the decision day. Only a usable decision is
  ground truth: calibration labels, the Alternative Annotator Test, false-positive rates.

It also reads the ticket backlog the sync writes (beside the decisions by default), which the human queue's
tightening is decided from (mara.human_queue.tightening).
"""

from __future__ import annotations

import datetime as dt
import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import TYPE_CHECKING

from .human_queue import queue_key, v2_key
from .reviewed_content import ReviewedContent
from .training import Register, is_trained

if TYPE_CHECKING:
    from .config import MaraConfig, TrainingConfig

VERDICTS = ("true_positive", "false_positive")
BACKLOG_FILE = "backlog.json"

# fields the rule reads; everything else a record carries (url, finding_id, decision_label, the sync's
# training snapshot) travels along unchanged
_CORE = ("key", "target_id", "revision", "context_hash", "dimension", "file", "line", "cwe", "quote_verified", "decision",
         "decision_event_id", "decided_by", "decided_at", "issue")


@dataclass(frozen=True)
class Decision:
    key: str
    target_id: str
    revision: str
    context_hash: str
    file: str
    line: int
    cwe: str
    decision: str
    decision_event_id: int | str
    decided_by: str
    decided_at: str
    issue: int | None = None
    dimension: str | None = None  # None, with quote_verified, for a decision under the v2 key of its place
    quote_verified: bool | None = None
    extra: dict = field(default_factory=dict, compare=False, hash=False)

    @classmethod
    def parse(cls, record: object) -> Decision | str:
        """The decision a record holds, or why it is not well-formed."""
        if not isinstance(record, dict):
            return "not a JSON object"
        r = record
        if r.get("decision") not in VERDICTS:
            return f"decision {r.get('decision')!r} is not one of {', '.join(VERDICTS)}"
        for name in ("key", "target_id", "revision", "context_hash", "file", "cwe", "decided_by", "decided_at"):
            if not isinstance(r.get(name), str) or not r[name].strip():
                return f"{name} is missing or empty"
        if not r.get("decision_event_id"):
            return "no decision event id"
        try:
            line = int(r.get("line"))  # type: ignore[arg-type]
            dt.datetime.fromisoformat(r["decided_at"].replace("Z", "+00:00"))
        except (TypeError, ValueError):
            return "line or decided_at is unreadable"
        if line < 1:
            return "line is not a positive number"
        content = ReviewedContent.of_record(r)
        if r["key"].startswith("v2-"):
            if r["key"] != v2_key(r["file"], line, r["cwe"], content):
                return "key is not the v2 queue key of the record's own fields"
            dimension, verified = None, None
        else:
            dimension, verified = r.get("dimension"), r.get("quote_verified")
            if not isinstance(dimension, str) or not dimension.strip():
                return "dimension is missing or empty"
            if not isinstance(verified, bool):
                return "quote_verified is missing or not true or false"
            if r["key"] != queue_key(dimension, r["file"], line, r["cwe"], verified, content):
                return "key is not the v3 queue key of the record's own fields"
        issue = r.get("issue")
        return cls(key=r["key"], target_id=r["target_id"], revision=r["revision"], context_hash=r["context_hash"],
                   file=r["file"], line=line, cwe=r["cwe"], decision=r["decision"], decision_event_id=r["decision_event_id"],
                   decided_by=r["decided_by"], decided_at=r["decided_at"], issue=issue if isinstance(issue, int) else None,
                   dimension=dimension, quote_verified=verified, extra={k: v for k, v in r.items() if k not in _CORE})

    def to_record(self) -> dict:
        core = {"key": self.key, "target_id": self.target_id, "revision": self.revision, "context_hash": self.context_hash,
                "file": self.file, "line": self.line, "cwe": self.cwe, "decision": self.decision,
                "decision_event_id": self.decision_event_id, "decided_by": self.decided_by, "decided_at": self.decided_at}
        if self.issue is not None:
            core["issue"] = self.issue
        if self.dimension is not None:
            core["dimension"], core["quote_verified"] = self.dimension, self.quote_verified
        return {**self.extra, **core}

    @property
    def content(self) -> ReviewedContent:
        """The reviewed content the decision binds to."""
        return ReviewedContent(self.target_id, self.revision, self.context_hash)

    @property
    def day(self) -> dt.date:
        """The decision day: training is judged on it."""
        return dt.datetime.fromisoformat(self.decided_at.replace("Z", "+00:00")).date()


@dataclass
class Loaded:
    decisions: list[Decision]
    malformed: list[tuple[Path, str]]


def read(path: Path) -> Decision | str:
    """The well-formed decision in one calib/decisions/<key>.json file, or why there is none."""
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as e:
        return f"unreadable: {e}"
    parsed = Decision.parse(raw)
    if isinstance(parsed, Decision) and path.name != f"{parsed.key}.json":
        return f"file name is not the record's key {parsed.key}"
    return parsed


def load(directory: Path | str) -> Loaded:
    """Every decision record in `directory` (the backlog file is not one), split into well-formed
    decisions and damaged records with the reason."""
    out = Loaded([], [])
    d = Path(directory)
    if not d.is_dir():
        return out
    for p in sorted(d.glob("*.json")):
        if p.name == BACKLOG_FILE:
            continue
        parsed = read(p)
        if isinstance(parsed, Decision):
            out.decisions.append(parsed)
        else:
            out.malformed.append((p, parsed))
    return out


def read_backlog(cfg: MaraConfig, root: Path) -> int | None:
    """Open ticket count as last written by scripts/human_queue_issues.py, or None if unknown."""
    path = root / cfg.human_queue.backlog_file
    if not path.is_file():
        return None
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        # a damaged file (a list, a string) is an unknown backlog, never a crash in Pipeline.__init__
        return int(data.get("open", 0)) if isinstance(data, dict) else None
    except (OSError, ValueError, TypeError):
        return None


@dataclass(frozen=True)
class TrainingRequirement:
    """G-13: whether a decision needs a trained adjudicator to count, and the register that says who is
    trained. Required with no readable register means nobody is trained (fail closed); `problem` says why."""

    required: bool = True
    register: Register | None = None
    problem: str = ""

    @classmethod
    def from_config_file(cls, path: Path | str, root: Path) -> TrainingRequirement:
        """From a MARA config's `training` block; the register resolves below `root`, the root of the MARA workspace.
        A config that cannot be read keeps training required."""
        import yaml

        from .config import TrainingConfig
        from .training import load_register
        from .workspace import resolve

        try:
            raw = yaml.safe_load(Path(path).read_text(encoding="utf-8")) or {}
            cfg = TrainingConfig.model_validate((raw.get("training") if isinstance(raw, dict) else None) or {})
        except (OSError, ValueError, yaml.YAMLError) as e:
            cfg, why = TrainingConfig(), f"config {path} unreadable ({e}); training stays required"
        else:
            why = ""
        if not cfg.require_trained_adjudicator:
            return cls(required=False)
        register_path = resolve(cfg.register_file, root)
        try:
            return cls(required=True, register=load_register(register_path), problem=why)
        except (OSError, ValueError, KeyError, TypeError) as e:
            return cls(required=True, problem=f"{why}; " * bool(why) + f"training register {cfg.register_file} unavailable ({e})")

    @classmethod
    def from_config(cls, cfg: TrainingConfig, root: Path) -> TrainingRequirement:
        """From an already loaded `training` block; the register resolves below `root`, the root of the MARA workspace."""
        from .training import load_register
        from .workspace import resolve

        if not cfg.require_trained_adjudicator:
            return cls(required=False)
        try:
            return cls(required=True, register=load_register(resolve(cfg.register_file, root)))
        except (OSError, ValueError, KeyError, TypeError) as e:
            return cls(required=True, problem=f"training register {cfg.register_file} unavailable ({e})")

    def satisfied_by(self, d: Decision) -> bool:
        return not self.required or is_trained(self.register, d.decided_by, "adjudicator", d.day)


@dataclass
class Selection:
    usable: list[Decision]
    excluded: list[tuple[Decision, str]]

    def by_reason(self) -> dict[str, int]:
        """Excluded keys per reason: a key contradicted by three records is one item that cannot be used."""
        keys: dict[str, set[str]] = {}
        for d, why in self.excluded:
            keys.setdefault(why, set()).add(d.key)
        return {why: len(k) for why, k in sorted(keys.items())}


def select(decisions: list[Decision], content: ReviewedContent | None, training: TrainingRequirement) -> Selection:
    """The usable decisions for a review of `content`, and every other decision with why it is not usable: 'unbound'
    (another reviewed content, or none: a report whose reviewed content is not known binds no decision,
    ReviewedContent.of_report), then 'legacy_key' (a decision under the v2 key of its place, which names no claim:
    docs/adr/0011-claim-identity.md), then 'untrained', then 'contradictory' (the remaining decisions on a key disagree;
    all of them are excluded). Agreeing records of one key count once."""
    sel = Selection([], [])
    candidates: dict[str, list[Decision]] = {}
    for d in decisions:
        if content is None or d.content != content:
            sel.excluded.append((d, "unbound"))
        elif d.dimension is None:
            sel.excluded.append((d, "legacy_key"))
        elif not training.satisfied_by(d):
            sel.excluded.append((d, "untrained"))
        else:
            candidates.setdefault(d.key, []).append(d)
    for ds in candidates.values():
        if len({d.decision for d in ds}) > 1:
            sel.excluded += [(d, "contradictory") for d in ds]
        else:
            sel.usable.append(ds[0])
    return sel

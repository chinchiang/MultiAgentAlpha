"""Freeze the review partition register from local bundles. Reads source, writes a new register only.
Reviewed content follows docs/adr/0002-usable-decisions.md. See docs/review-quality.md.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
from pathlib import Path

from pydantic import BaseModel, ConfigDict, Field, TypeAdapter

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from mara.context.repo_map import build_context  # noqa: E402
from mara.review_quality import Case, Split, partitions  # noqa: E402
from mara.reviewed_content import ReviewedContent  # noqa: E402
from mara.workspace import Workspace  # noqa: E402


class Source(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    sample: str = Field(pattern=r"^[a-zA-Z0-9][a-zA-Z0-9_.-]*$")
    project: str
    split: Split


def register(samples: Path, sources: list[Source]) -> list[Case]:
    """Reject exact and near copies across splits, including renamed files with whitespace-only edits."""
    seen: list[tuple[Source, set[bytes]]] = []
    cases = []
    for source in sources:
        folder = samples / source.sample
        if not folder.is_dir() or folder.is_symlink():
            raise ValueError(f"missing or linked sample {source.sample}")
        ctx = build_context(folder)
        lines = {hashlib.sha256(" ".join(line.split()).encode()).digest() for text in ctx.content.values()
                 for line in text.splitlines() if line.strip()}
        if not lines or not ctx.complete:
            raise ValueError(f"empty or incomplete sample {source.sample}")
        for prior, other in seen:
            if prior.split != source.split and len(lines & other) / len(lines | other) >= 0.9:
                raise ValueError(f"similar content across splits {prior.sample} and {source.sample}")
        seen.append((source, lines))
        cases.append(Case(**source.model_dump(), **vars(ReviewedContent.of_bundle(ctx))))
    return list(partitions(cases).values())


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--samples", type=Path, required=True)
    parser.add_argument("--plan", type=Path, required=True)
    args = parser.parse_args()
    sources = TypeAdapter(list[Source]).validate_json(args.plan.read_bytes())
    rows = register(args.samples, sources)
    path = Workspace.from_env().root / "calib/partitions.json"
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("x", encoding="utf-8") as out:
        json.dump([row.model_dump() for row in rows], out, indent=2)


if __name__ == "__main__":
    main()

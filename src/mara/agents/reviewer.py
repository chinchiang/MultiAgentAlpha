"""L2 dimension reviewer. One call per (dimension, model family)."""

from __future__ import annotations

from collections.abc import Collection

from .. import exchange
from ..audit import ReplyRecord
from ..context.repo_map import RepoContext, fence_safe, source_lines
from ..providers.base import Provider
from ..schemas import DIMENSION_LABELS, Finding, Provenance
from ..scoring import cvss4
from . import base
from .context_agent import ContextView

# The 11 base metrics in specification order, then optional supplemental ones, which change no score (scoring/cvss4.py
# parses and scores the vector; this only shapes what a constrained decoder may emit). Threat and environmental metrics
# are not a reviewer's to set: read() refuses a vector that carries one (base_vector_only).
CVSS4_VECTOR_PATTERN = (r"^CVSS:4\.0/AV:[NALP]/AC:[LH]/AT:[NP]/PR:[NLH]/UI:[NPA]/VC:[HLN]/VI:[HLN]/VA:[HLN]"
                        r"/SC:[HLN]/SI:[HLN]/SA:[HLN](/(S|AU|R|V|RE|U):[A-Za-z]{1,5})*$")


def base_vector_only(vector: str) -> str:
    """`vector` when it scores on its base metrics alone (CVSS-B); ValueError when it carries a threat or environmental
    metric. Those describe the deployment and the threat landscape, which no reviewer of the source knows, and they
    only ever lower a score: `/MVC:N/MVI:N/MVA:N` takes a 9.3 to 0.0, so one reviewer could keep its own finding from
    blocking the gate."""
    if cvss4.nomenclature(vector) != "CVSS-B":
        raise ValueError("a reviewer's CVSS vector carries threat or environmental metrics")
    return vector

FINDING_SCHEMA = {
    "type": "object",
    "additionalProperties": False,
    "required": ["findings"],
    "properties": {
        "findings": {
            "type": "array",
            "items": {
                "type": "object",
                "additionalProperties": False,
                "required": ["title", "cwe", "standard_refs", "provenance", "reachability",
                             "reachability_argument", "exploit_sketch", "cvss4_vector", "model_confidence"],
                "properties": {
                    "title": {"type": "string", "maxLength": 120},
                    "cwe": {"type": "string", "pattern": "^CWE-[0-9]{1,5}$"},
                    "standard_refs": {"type": "array", "items": {"type": "string"}, "maxItems": 6},
                    "provenance": {
                        "type": "array", "minItems": 1, "maxItems": 3,
                        "items": {"type": "object", "additionalProperties": False,
                                  "required": ["file", "line", "quote"],
                                  "properties": {"file": {"type": "string"}, "line": {"type": "integer", "minimum": 1},
                                                 "quote": {"type": "string", "minLength": 3, "maxLength": 400}}},
                    },
                    "reachability": {"type": "string", "enum": ["reachable", "conditional", "unreachable", "unknown"]},
                    "reachability_argument": {"type": "string", "maxLength": 600},
                    "exploit_sketch": {"type": "string", "maxLength": 600},
                    # anchored at both ends: grammar-constrained decoders (vLLM strict json_schema) full-match a
                    # pattern, so a prefix-only "^CVSS:4\.0/" admitted nothing but "CVSS:4.0/" itself
                    "cvss4_vector": {"type": "string", "pattern": CVSS4_VECTOR_PATTERN},
                    "model_confidence": {"type": "number", "minimum": 0, "maximum": 1},
                },
            },
        }
    },
}


CONTEXT_DIMENSIONS = ("architecture", "authn_authz")


def review_dimension(provider: Provider, ctx: RepoContext, dimension: str, canary: base.Canary | None = None,
                     context_view: ContextView | None = None, *,
                     context_dimensions: Collection[str] = CONTEXT_DIMENSIONS,
                     verify_ctx: RepoContext | None = None) -> tuple[list[Finding], ReplyRecord]:
    """One reviewer exchange for `dimension` (base.extraction_exchange, a canary of its own unless one is given): the
    findings of its answer, every one with its quotes checked, and the reply record."""
    derived: tuple[exchange.Derived, ...] = ()
    if context_view is not None and dimension in context_dimensions:
        # the C4-lite view (assessment #19): boundaries a reviewer must reason about, derived
        # by a separate context agent and quote-verified. It is derived data: fenced like the repository
        derived = (context_view.derived(),)

    # A context item can cite a different batch. Its exact location and excerpt were shown, not that entire file.
    shown = {(i.file, i.line, " ".join(i.quote.split())) for i in context_view.items} if derived and context_view else set()
    snapshot = verify_ctx or ctx

    def read(data: dict) -> base.Read:
        if not isinstance(data.get("findings"), list):
            return base.Read(invalid=1, voided=True)
        invalid = unverified = spliced = 0
        findings: list[Finding] = []
        for raw in data["findings"]:
            try:
                places = raw["provenance"]
                if not isinstance(places, list) or not 1 <= len(places) <= 3 or len(raw.get("standard_refs", [])) > 6:
                    raise ValueError("reviewer item exceeds schema limits")
                # Trust only citation fields. Verification and policy fields come from this review.
                prov = [Provenance.model_validate({key: place[key] for key in ("file", "line", "quote")}, strict=True)
                        for place in places]
                for p in prov:
                    p.verified = base.verify_quote(verify_ctx or ctx, p.file, p.line, p.quote)
                    if not p.verified:
                        if p.file not in snapshot.content:
                            p.verification_issue = "missing_file"
                        elif p.line > len(source_lines(snapshot.content[p.file])):
                            p.verification_issue = "line_out_of_range"
                        else:
                            p.verification_issue = "quote_mismatch"
                    elif ((p.file, p.line, " ".join(p.quote.split())) not in shown
                          and ctx.content.get(p.file) != snapshot.content[p.file] and not base.verify_quote(ctx, p.file, p.line, p.quote)):
                        p.verified = False
                        p.verification_issue = "outside_view"
                    if p.verified:
                        from ..evidence_checks import contradicts

                        lines = source_lines(snapshot.content[p.file])
                        quote = " ".join(p.quote.split())
                        nearby = lines[max(0, p.line - 4):p.line + 3]
                        matches = (line for line in nearby if quote in " ".join(line.split()) or quote in " ".join(fence_safe(line).split()))
                        if (any(contradicts(p.file, line, raw["title"], raw["cwe"]) for line in matches)
                                or contradicts(p.file, p.quote, raw["title"], raw["cwe"])):
                            p.verified = False
                            p.verification_issue = "counterevidence"
                if len({p.file for p in prov}) > 1:
                    for p in prov:
                        if p.verified:
                            source = source_lines(snapshot.content[p.file])
                            quote = " ".join(p.quote.split())
                            window = source[max(0, p.line - 4):p.line + 3]
                            if sum(quote in " ".join(line.split()) for line in window) > 1:
                                p.verified = False
                                p.verification_issue = "ambiguous_quote"
                if not all(p.verified for p in prov):
                    unverified += 1
                f = Finding(
                    id="pending", dimension=dimension, title=raw["title"], cwe=raw["cwe"],
                    standard_refs=raw.get("standard_refs", []), provenance=prov, reachability=raw["reachability"],
                    reachability_argument=raw["reachability_argument"], exploit_sketch=raw["exploit_sketch"],
                    cvss4_vector=base_vector_only(raw["cvss4_vector"]), model_confidence=raw["model_confidence"],
                    source_family=provider.family, source_model=provider.model,
                    # the screen's mark, never the model's: it replaced whatever the answer said under that name
                    canary_spliced=raw.get(exchange.SPLICED) is True,
                )
                findings.append(f)
                spliced += int(f.canary_spliced)
            except (KeyError, ValueError, TypeError):
                invalid += 1
        return base.Read(findings, invalid, unverified, counts={"canary_spliced": spliced, "items": len(data["findings"])})

    # a finding that cites the planted file and nothing else reports the injection attempt (resisting it); it is set
    # aside, and only the token anywhere else in the answer counts as an echo. One that cites it beside the code is
    # kept, spliced, for a human (docs/adr/0013-spliced-findings.md)
    got, record = base.extraction_exchange(
        provider, ctx, role="reviewer", asked_as=f"reviewer:{dimension}", system_extra=base.load_prompt(f"reviewer_{dimension}"),
        schema=FINDING_SCHEMA, lead=f"Dimension under review: {DIMENSION_LABELS[dimension]}",
        close="Return {\"findings\": [...]} following the schema.", keys=("findings",), unverified_as="unverified_quotes",
        read=read, canary=canary, derived=derived)
    return (got.items if got is not None else []), record

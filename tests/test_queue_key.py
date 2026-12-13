"""The queue key (GLOSSARY.md: queue key) never changes its value: a decision file is named by the key and binds to the
finding through it, so a key computed differently for the same finding would unbind every decision already made
(docs/adr/0002-usable-decisions.md). The v2 values were computed before the human queue's rework moved the key, and
stay those of v2_key, which recognises a decision made under one (docs/adr/0011-claim-identity.md); the v3 values
were computed when claim identity made the queue key the key of a claim."""

import importlib.util
from pathlib import Path

from mara.human_queue import queue_key, v2_key
from mara.reviewed_content import ReviewedContent

ROOT = Path(__file__).resolve().parents[1]
TARGET, REVISION, CONTEXT = "a" * 64, "0123456789abcdef0123456789abcdef01234567", "c" * 64
CONTENT = ReviewedContent(TARGET, REVISION, CONTEXT)


def test_a_v3_key_keeps_its_value_whatever_spelling_the_path_and_the_weakness_have():
    key = queue_key("vulnerabilities", "src/app.py", 10, "CWE-89", True, CONTENT)
    assert key == "v3-77a56717ce016f3f55751a39"
    assert queue_key("vulnerabilities", ".\\src\\app.py", 10, " cwe-89 ", True, CONTENT) == key


def test_another_dimension_or_verification_is_another_v3_key():
    assert queue_key("vulnerabilities", "src/app.py", 10, "CWE-89", False, CONTENT) == "v3-641dbebfc1c95360552d2986"
    assert queue_key("xss", "src/app.py", 10, "CWE-89", True, CONTENT) == "v3-c086289aa28d5b2eaafba554"


def test_a_v2_key_keeps_its_value_whatever_spelling_the_path_and_the_weakness_have():
    key = v2_key("src/app.py", 10, "CWE-89", CONTENT)
    assert key == "v2-4a38f11b31ae424e6a51733b"
    assert v2_key(".\\src\\app.py", 10, " cwe-89 ", CONTENT) == key


def test_a_key_without_the_reviewed_content_is_the_legacy_key():
    """A legacy key is never synced; it is what a finding gets when the target, revision or content is unknown, whatever
    its dimension and verification."""
    assert queue_key("xss", "src/app.py", 10, "CWE-89", False, ReviewedContent(TARGET, REVISION, "")) == "efa446c75c92"
    assert queue_key("vulnerabilities", "./src/app.py", 10, "cwe-89", True) == "efa446c75c92"
    assert v2_key("./src/app.py", 10, "cwe-89") == "efa446c75c92"


def test_another_revision_or_another_line_is_another_v2_key():
    assert v2_key("src/app.py", 10, "CWE-89", ReviewedContent(TARGET, "f" * 40, CONTEXT)) == "v2-a7c1fa676531ee915b949765"
    assert v2_key("src/app.py", 11, "CWE-89", CONTENT) == "v2-a1a347e0516662a510793da2"


def test_every_key_in_the_published_workbench_demo_recomputes_from_its_item():
    spec = importlib.util.spec_from_file_location("build_workbench_demo", ROOT / "scripts" / "build_workbench_demo.py")
    demo = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(demo)
    items = [i for page in demo.committed_data()["api"].values() if isinstance(page, dict) for i in page.get("human_queue", [])]
    assert len(items) >= 20
    for i in items:
        assert queue_key(i["dimension"], i["file"], i["line"], i["cwe"], i["quote_verified"], ReviewedContent.of_record(i)) == i["key"]

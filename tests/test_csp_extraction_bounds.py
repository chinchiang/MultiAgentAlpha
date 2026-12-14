"""tests that the L0 CSP extraction (mara.tools.csp_eval.extract_policies) reads only regular files and takes time
linear in what it reads: a target is untrusted input, and a FIFO or a page made to make a pattern backtrack must not
stall the review. The two patterns rewritten for it are checked on generated pages against the patterns they replace."""

import os
import random
import re
import subprocess
import sys
import threading
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from mara.tools import csp_eval  # noqa: E402

POLICY = "default-src 'self'"
TAG = f'<meta http-equiv="Content-Security-Policy" content="{POLICY}">'


@pytest.mark.skipif(not hasattr(os, "mkfifo"), reason="no FIFOs on this platform")
def test_a_fifo_is_skipped_as_not_a_regular_file_and_the_other_files_are_read(tmp_path):
    """A FIFO named like a page passed every check before the read, and opening it blocked for good."""
    fifo = tmp_path / "pipe.html"
    os.mkfifo(fifo)
    (tmp_path / "page.html").write_text(TAG, encoding="utf-8")
    skipped: list[str] = []
    got: list = []
    t = threading.Thread(target=lambda: got.append(csp_eval.extract_policies(tmp_path, skipped)), daemon=True)
    t.start()
    t.join(10)
    try:
        assert not t.is_alive(), "extract_policies blocked on the FIFO"
    finally:
        if t.is_alive():  # a writer's open releases the reader's, so the thread ends and leaves tmp_path removable
            os.close(os.open(fifo, os.O_WRONLY | os.O_NONBLOCK))
            t.join(10)
    assert skipped == ["pipe.html: not a regular file, not read"]
    assert got == [([csp_eval.CspPolicy(file="page.html", line=1, policy=POLICY)], False)]


def _extract_in_a_child(tmp_path: Path, text: str) -> list[str]:
    """`<line>:<policy>` of each policy extract_policies finds in a page of `text`, run in a child process given 20 s:
    a pattern that backtracks holds the GIL, so no thread of this process could time it out."""
    (tmp_path / "page.html").write_text(text, encoding="utf-8")
    code = ("import sys; sys.path.insert(0, sys.argv[1]); from pathlib import Path; from mara.tools import csp_eval; "
            "print('\\n'.join(f'{p.line}:{p.policy}' for p in csp_eval.extract_policies(Path(sys.argv[2]))[0]))")
    try:
        r = subprocess.run([sys.executable, "-I", "-c", code, str(ROOT / "src"), str(tmp_path)],
                           capture_output=True, text=True, encoding="utf-8", timeout=20)
    except subprocess.TimeoutExpired:
        pytest.fail(f"extract_policies took over 20 s on a page of {len(text):,} characters")
    assert r.returncode == 0, r.stderr
    return r.stdout.splitlines()


def test_a_long_run_of_whitespace_after_http_equiv_takes_linear_time(tmp_path):
    """After `http-equiv=`, a run of n spaces not followed by the policy's name was split between the two `\\s*` of
    `\\s*["']?\\s*` in each of n ways, each tried to the run's end: 400 KB of spaces took minutes."""
    text = TAG + "\n" + '<meta http-equiv=' + " " * 400_000 + '"refresh" content="5">'
    assert _extract_in_a_child(tmp_path, text) == [f"1:{POLICY}"]


def test_many_meta_tags_left_open_take_linear_time(tmp_path):
    """`<meta\\b[^>]*>` searched from each `<meta` to the end of a page with no `>` after it: 150,000 of them took
    minutes."""
    assert _extract_in_a_child(tmp_path, TAG + "\n" + "<meta " * 150_000) == [f"1:{POLICY}"]


def test_many_hits_take_linear_time_to_place_on_their_lines(tmp_path):
    """Each hit's line was counted from the start of the page: 100,000 tags that name the header but hold no
    directive (so no policy, and no MAX_POLICIES to stop at) took about a minute."""
    text = '<meta http-equiv=content-security-policy content="x">\n' * 100_000 + TAG
    assert _extract_in_a_child(tmp_path, text) == [f"100001:{POLICY}"]


# The patterns before the change, the reference the generated pages are checked against.
OLD_META_TAG_RE = re.compile(r"<meta\b[^>]*>", re.I)
OLD_HTTP_EQUIV_RE = re.compile(r"""http-equiv\s*=\s*["']?\s*content-security-policy\s*["']?""", re.I)
OLD_CONTENT_ATTR_RE = re.compile(r"""content\s*=\s*(?:"([^"]*)"|'([^']*)')""", re.I)


def _old_meta_policies(rel: str, text: str) -> list[csp_eval.CspPolicy]:
    out, seen = [], set()
    for tag in OLD_META_TAG_RE.finditer(text):
        if OLD_HTTP_EQUIV_RE.search(tag.group(0)) and (m := OLD_CONTENT_ATTR_RE.search(tag.group(0))):
            line = text.count("\n", 0, tag.start()) + 1
            policy = re.sub(r"\s+", " ", (m.group(1) or m.group(2) or "").strip())
            if policy and (line, policy.lower()) not in seen and re.search(r"\b(?:default-src|img-src)\b", policy):
                seen.add((line, policy.lower()))
                out.append(csp_eval.CspPolicy(file=rel, line=line, policy=policy))
    return out


def _page(rng: random.Random) -> str:
    ws = ["", " ", "  ", "\n", "\t", "\f", "\v", "\u00a0"]  # no "\r": reading turns it into "\n", as the reference does not
    parts = []
    for _ in range(rng.randrange(1, 8)):
        kind = rng.randrange(4)
        if kind == 0:
            parts.append(rng.choice(["<meta ", "<meta", "<metax ", ">", "x", " ", "\n", "<", "<META "]))
        else:
            name = rng.choice(["content-security-policy", "Content-Security-Policy", "content-security-policy-report-only",
                               "refresh", "content-security"])
            q1, q2 = rng.choice(['"', "'", ""]), rng.choice(['"', "'", ""])
            equiv = f"http-equiv{rng.choice(ws)}={rng.choice(ws)}{q1}{rng.choice(ws)}{name}{rng.choice(ws)}{q2}"
            policy = rng.choice([POLICY, "default-src  'none'", "img-src *", ""])
            parts.append(f"<meta {equiv} content={rng.choice(ws)}\"{policy}\"{rng.choice(['>', '', ' >'])}")
    return "".join(parts)


def test_the_rewritten_patterns_find_what_the_old_ones_did_on_generated_pages(tmp_path):
    """The two patterns were rewritten so as not to backtrack; on every page they find the same policies."""
    rng = random.Random(20261214)
    pages = [_page(rng) for _ in range(3000)]
    for start in range(0, len(pages), 100):  # 100 pages a directory keeps each run under MAX_POLICIES
        d = tmp_path / str(start)
        d.mkdir()
        expected = []
        for i, text in enumerate(pages[start:start + 100]):
            rel = f"p{i:03d}.html"
            (d / rel).write_text(text, encoding="utf-8", newline="")
            expected += _old_meta_policies(rel, text)
        got, truncated = csp_eval.extract_policies(d)
        assert not truncated
        if got != expected:
            i = next((i for i, (g, e) in enumerate(zip(got, expected, strict=False)) if g != e), min(len(got), len(expected)))
            p = got[i] if i < len(got) else expected[i]
            pytest.fail(f"policy {i}: got {got[i:i + 1]}, expected {expected[i:i + 1]}, page {d.name}/{p.file}: "
                        f"{(d / p.file).read_text(encoding='utf-8')!r}")

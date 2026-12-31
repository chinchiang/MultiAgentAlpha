"""scripts/advisory_facts.py gathers the facts a new advisory on a hash-locked tool closure needs before it is relocked or
given a dated exception: the advisories on the pinned version and their first fix, which packages of the closure depend
on it and whether they accept the fix, what the fix's own requirements change, and the fix's wheel for the pinned
platform with its SHA-256. The answers of osv.dev and PyPI are recorded (tests/fixtures/advisory_facts/responses.json,
trimmed); a request the recording lacks fails the test, so nothing here touches the network."""

from __future__ import annotations

import io
import json
import random
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import advisory_facts  # noqa: E402

RESPONSES = json.loads((ROOT / "tests" / "fixtures" / "advisory_facts" / "responses.json").read_text(encoding="utf-8"))

# the garak closure's entries for the three packages of GHSA-3fx2-cqw9-xr3c, as tools/model-eval-requirements.txt
# pinned them before #191
LANGGRAPH_LOCK = """\
langchain==1.4.1 \\
    --hash=sha256:1286dd89c7fe2c552ba5b058fae16576e0acc8b0a5c1d060edc24d7d1f9230b7
langgraph==1.2.11 \\
    --hash=sha256:8bab70de7b2d00b5300fb289bcf38d8b241400f3184c1e95e8ce706fb0e8686b
langgraph-sdk==0.4.4 \\
    --hash=sha256:39afe416c91742925e6f8a93715f566d499b36e1b636b804a4ffe3190e4f4e64
"""


def recorded(url: str, body: dict | None = None) -> dict:
    """The recorded answer to a request; any other request is a test failure."""
    key = f"GET {url}" if body is None else f"POST {url} " + json.dumps(body, sort_keys=True)
    if key not in RESPONSES:
        raise AssertionError(f"unrecorded request: {key}")
    return RESPONSES[key]


def facts(tmp_path: Path, lock: str, *packages: str, capsys: pytest.CaptureFixture[str]) -> tuple[int, str]:
    lockfile = tmp_path / "requirements.txt"
    lockfile.write_text(lock, encoding="utf-8")
    code = advisory_facts.main(["--lockfile", str(lockfile), *packages], fetch=recorded)
    return code, " ".join(capsys.readouterr().out.split())


def test_the_advisories_on_the_pinned_version_and_their_first_fix(tmp_path, capsys):
    code, out = facts(tmp_path, LANGGRAPH_LOCK, "langgraph-sdk", "langgraph", capsys=capsys)
    assert code == 0, out
    assert "langgraph-sdk 0.4.4" in out and "langgraph 1.2.11" in out
    assert "GHSA-3fx2-cqw9-xr3c / CVE-2026-118667" in out
    assert "first fixed in 0.4.6" in out and "first fixed in 1.2.14" in out


# the semgrep closure's entries for semgrep and mcp (tools/semgrep-requirements.txt, 2026-10-29)
MCP_LOCK = """\
mcp==1.29.0 \\
    --hash=sha256:f5a075bb611f23d6f4d080c6a1699fa62772eebc562ba9e66b306ddde1c755f7
semgrep==1.179.0 \\
    --hash=sha256:b529c4db63f293918989b84ce4640f12f1b1e4680d9e7fcab5f3554f9113dfc5
"""


def test_a_dependent_that_pins_the_affected_version_refuses_the_fix(tmp_path, capsys):
    """semgrep 1.179.0 requires mcp==1.29.0, so no relock reaches mcp 1.30.0: the case for a dated exception."""
    code, out = facts(tmp_path, MCP_LOCK, "mcp", capsys=capsys)
    assert code == 0, out
    assert "required by semgrep 1.179.0: mcp==1.29.0, refuses 1.30.0" in out


def test_dependents_whose_range_holds_the_fix_accept_it(tmp_path, capsys):
    code, out = facts(tmp_path, LANGGRAPH_LOCK, "langgraph", "langgraph-sdk", capsys=capsys)
    assert code == 0, out
    assert "required by langchain 1.4.1: langgraph<1.3.0,>=1.2.11, accepts 1.2.14" in out
    assert "required by langgraph 1.2.11: langgraph-sdk<0.5.0,>=0.4.2, accepts 0.4.6" in out


def test_what_the_fixs_own_requirements_change(tmp_path, capsys):
    """langgraph 1.2.14 raises its langgraph-sdk floor to 0.4.6; langgraph-sdk 0.4.6 requires what 0.4.4 did."""
    code, out = facts(tmp_path, LANGGRAPH_LOCK, "langgraph", "langgraph-sdk", capsys=capsys)
    assert code == 0, out
    assert ("requirements of 1.2.14 against 1.2.11: - langgraph-sdk<0.5.0,>=0.4.2 + langgraph-sdk<0.5.0,>=0.4.6") in out
    assert "requirements of 0.4.6 against 0.4.4: unchanged" in out


# the garak closure's litellm entry before #189: the cp310-abi3-manylinux_2_28_x86_64 wheel, one of seven
LITELLM_LOCK = """\
litellm==1.101.0 \\
    --hash=sha256:140ee0997324b8fd2405f7f8c26f42c0f364996dc4030187344a90cf27916667
"""


def test_the_fixs_wheel_for_the_pinned_platform_and_its_sha256(tmp_path, capsys):
    """Of 1.101.3's seven wheels, the one with the tags of the wheel 1.101.0 was pinned by; a single universal wheel too."""
    code, out = facts(tmp_path, LITELLM_LOCK, "litellm", capsys=capsys)
    assert code == 0, out
    assert ("wheel of 1.101.3 for the pinned platform: litellm-1.101.3-cp310-abi3-manylinux_2_28_x86_64.whl, "
            "sha256 f6d4781771a209b74162d3f44ac7f894974ed61184702cdc5903442916869cf2") in out
    code, out = facts(tmp_path, LANGGRAPH_LOCK, "langgraph-sdk", capsys=capsys)
    assert ("wheel of 0.4.6 for the pinned platform: langgraph_sdk-0.4.6-py3-none-any.whl, "
            "sha256 57122b02bda41d37a97a5e09eb018aa8c9b3dc85c433880073779bd9324b7eea") in out


def test_a_package_without_advisories_says_so(tmp_path, capsys):
    code, out = facts(tmp_path, LANGGRAPH_LOCK, "langchain", capsys=capsys)
    assert code == 0, out
    assert "langchain 1.4.1" in out and "osv.dev lists no advisory on it" in out


def test_a_package_the_lockfile_does_not_pin_is_a_usage_error(tmp_path, capsys):
    lockfile = tmp_path / "requirements.txt"
    lockfile.write_text(LANGGRAPH_LOCK, encoding="utf-8")
    code = advisory_facts.main(["--lockfile", str(lockfile), "langgraph", "not-a-package"], fetch=recorded)
    captured = capsys.readouterr()
    assert code == 2, captured.out + captured.err
    assert "not-a-package is not pinned in" in captured.err and captured.out == ""


def test_a_relock_the_dependents_allow_gets_a_draft_header_note_and_one_they_refuse_names_them(tmp_path, capsys):
    """The line to start the lockfile header's hand-applied note from; or, when a dependent refuses the fix, who blocks it."""
    code, out = facts(tmp_path, LITELLM_LOCK, "litellm", capsys=capsys)
    assert code == 0, out
    assert ("draft: # - <date>: litellm 1.101.0 -> 1.101.3 (GHSA-7hp6-4w63-5g45 / CVE-2026-114612), the SHA-256 of its "
            "cp310-abi3-manylinux_2_28_x86_64 wheel") in out
    code, out = facts(tmp_path, MCP_LOCK, "mcp", capsys=capsys)
    assert "a relock cannot reach 1.30.0: semgrep 1.179.0 refuses it" in out and "draft:" not in out


# the garak closure's nltk and transformers entries before #189: transformers asks for nltk<=3.8.1 only in extras
NLTK_LOCK = """\
nltk==3.10.3 \\
    --hash=sha256:ff9598a8e20518ee0d557745890cc4435b9578489e2dcbc69c4f81fa060caf7c
transformers==5.17.0 \\
    --hash=sha256:78ec1ce21579b38dfb83950a0658cd119f87212a2fcfdff478096ce9d6c03801
"""


def test_a_requirement_inside_an_extra_the_closure_does_not_install_is_no_dependent(tmp_path, capsys):
    code, out = facts(tmp_path, NLTK_LOCK, "nltk", capsys=capsys)
    assert code == 0, out
    assert "required by transformers" not in out
    assert "draft: # - <date>: nltk 3.10.3 -> 3.10.4" in out


def test_an_advisory_that_names_only_its_last_affected_version_is_cleared_by_a_later_fix(tmp_path, capsys):
    """osv.dev records GHSA-8mgp-746c-j5xp with last_affected 3.10.3 and no fix; GHSA-j456-xh4h-cpf2's 3.10.4 is later,
    so it clears both (osv.dev lists nothing on 3.10.4)."""
    code, out = facts(tmp_path, NLTK_LOCK, "nltk", capsys=capsys)
    assert code == 0, out
    assert "GHSA-8mgp-746c-j5xp / CVE-2026-81726 / PYSEC-2026-3740" in out
    assert "affected up to 3.10.3, no fixed release named" in out and "first fixed in 3.10.4" in out
    assert "wheel of 3.10.4 for the pinned platform: nltk-3.10.4-py3-none-any.whl" in out


def test_the_fix_is_the_one_that_fixes_every_advisory_read_across_every_interval(tmp_path, capsys):
    """Made-up advisories on mcp 1.29.0: the pinned version in a range's second interval; an interval ending at 1.29.0,
    which does not hold it; and a lower fix, 1.29.5, beside the 1.30.0 the others need."""
    osv = {"vulns": [
        {"id": "SYN-1", "summary": "second interval", "affected": [{"package": {"name": "mcp", "ecosystem": "PyPI"}, "ranges": [
            {"type": "ECOSYSTEM", "events": [{"introduced": "2.0.0"}, {"fixed": "2.2.0"}, {"introduced": "1.8.0"}, {"fixed": "1.30.0"}]}]}]},
        {"id": "SYN-2", "summary": "ends at the pin", "affected": [{"package": {"name": "mcp", "ecosystem": "PyPI"}, "ranges": [
            {"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "1.29.0"}, {"introduced": "1.29.0"}, {"fixed": "1.30.0"}]}]}]},
        {"id": "SYN-3", "summary": "a lower fix", "affected": [{"package": {"name": "mcp", "ecosystem": "PyPI"}, "ranges": [
            {"type": "ECOSYSTEM", "events": [{"introduced": "1.0.0"}, {"fixed": "1.29.5"}]}]}]},
    ]}

    def made_up(url: str, body: dict | None = None) -> dict:
        return osv if body is not None and body["package"]["name"] == "mcp" else recorded(url, body)

    lockfile = tmp_path / "requirements.txt"
    lockfile.write_text(MCP_LOCK, encoding="utf-8")
    assert advisory_facts.main(["--lockfile", str(lockfile), "mcp"], fetch=made_up) == 0
    out = " ".join(capsys.readouterr().out.split())
    assert "SYN-1: second interval; first fixed in 1.30.0" in out
    assert "SYN-2: ends at the pin; first fixed in 1.30.0" in out
    assert "SYN-3: a lower fix; first fixed in 1.29.5" in out
    assert "required by semgrep 1.179.0: mcp==1.29.0, refuses 1.30.0" in out


def test_without_a_release_that_clears_every_advisory_it_says_so(tmp_path, capsys):
    """A made-up pair on mcp 1.29.0: one fixed in 1.30.0, one still affecting 1.31.0 with no fix named."""
    osv = {"vulns": [
        {"id": "SYN-A", "summary": "fixed", "affected": [{"package": {"name": "mcp", "ecosystem": "PyPI"}, "ranges": [
            {"type": "ECOSYSTEM", "events": [{"introduced": "1.0.0"}, {"fixed": "1.30.0"}]}]}]},
        {"id": "SYN-B", "summary": "later", "affected": [{"package": {"name": "mcp", "ecosystem": "PyPI"}, "ranges": [
            {"type": "ECOSYSTEM", "events": [{"introduced": "1.0.0"}, {"last_affected": "1.31.0"}]}]}]},
    ]}

    def made_up(url: str, body: dict | None = None) -> dict:
        return osv if body is not None and body["package"]["name"] == "mcp" else recorded(url, body)

    lockfile = tmp_path / "requirements.txt"
    lockfile.write_text(MCP_LOCK, encoding="utf-8")
    assert advisory_facts.main(["--lockfile", str(lockfile), "mcp"], fetch=made_up) == 0
    out = " ".join(capsys.readouterr().out.split())
    assert "SYN-B: later; affected up to 1.31.0, no fixed release named" in out
    assert "no release named clears every advisory" in out
    assert "draft:" not in out and "refuses" not in out and "wheel of" not in out


@pytest.mark.parametrize("url", ["https://example.com/pypi/mcp/1.29.0/json", "http://pypi.org/pypi/mcp/1.29.0/json",
                                 "https://pypi.org.example.com/pypi/x/1/json", "file:///etc/passwd"])
def test_the_network_adapter_reads_only_osv_dev_and_pypi_over_https(url, monkeypatch):
    """tools/semgrep-triage.yaml accepts this file's urlopen because these two prefixes are the only URLs it opens. The
    urlopen it would reach answers `{}` without the network, so an adapter that opens the URL is met at pytest.raises."""
    monkeypatch.setattr(advisory_facts.urllib.request, "urlopen", lambda req, timeout: io.BytesIO(b"{}"))
    with pytest.raises(ValueError, match="only osv.dev and PyPI"):
        advisory_facts.fetch_json(url)


class Downloads:
    """A stand-in for the pip download --verify runs: each call's requirements line and target, and the answers given
    in turn (accepted once they run out)."""

    def __init__(self, *answers: tuple[bool, str]):
        self.answers = list(answers)
        self.calls: list[tuple[str, tuple[str, str, list[str]] | None]] = []

    def __call__(self, line: str, target: tuple[str, str, list[str]] | None) -> tuple[bool, str]:
        self.calls.append((line, target))
        return self.answers.pop(0) if self.answers else (True, "")


def verify(tmp_path: Path, lock: str, *packages: str, download, fetch=recorded) -> int:
    lockfile = tmp_path / "requirements.txt"
    lockfile.write_text(lock, encoding="utf-8")
    return advisory_facts.main(["--lockfile", str(lockfile), *packages, "--verify"], fetch=fetch, download=download)


LITELLM_FIX = "f6d4781771a209b74162d3f44ac7f894974ed61184702cdc5903442916869cf2"


def test_verify_accepts_the_fix_s_hash_and_refuses_it_with_one_digit_changed(tmp_path, capsys):
    """The fix's file is downloaded by its reported SHA-256, for the Python, ABI and platform of its tags, and again with
    one hex digit of that SHA-256 changed: the first accepted and the second refused is the one passing outcome."""
    download = Downloads((True, ""), (False, "ERROR: THESE PACKAGES DO NOT MATCH THE HASHES"))
    assert verify(tmp_path, LITELLM_LOCK, "litellm", download=download) == 0
    out = " ".join(capsys.readouterr().out.split())
    (line, target), (tampered, again) = download.calls
    assert line == f"litellm==1.101.3 --hash=sha256:{LITELLM_FIX}"
    assert target == again == ("3.10", "abi3", ["manylinux_2_28_x86_64"])
    digest = tampered.rsplit(":", 1)[1]
    assert tampered.startswith("litellm==1.101.3 --hash=sha256:") and len(digest) == 64
    assert all(c in "0123456789abcdef" for c in digest)
    assert sum(a != b for a, b in zip(digest, LITELLM_FIX, strict=True)) == 1
    assert ("verify litellm-1.101.3-cp310-abi3-manylinux_2_28_x86_64.whl: its SHA-256 accepted by pip --require-hashes, "
            "one digit changed refused (ERROR: THESE PACKAGES DO NOT MATCH THE HASHES)") in out


def test_verify_gives_a_universal_wheel_no_target(tmp_path, capsys):
    download = Downloads((True, ""), (False, "hash mismatch"))
    code = verify(tmp_path, LANGGRAPH_LOCK, "langgraph-sdk", download=download)
    assert [target for _, target in download.calls] == [None, None]
    assert code == 0


@pytest.mark.parametrize(("answers", "said"), [
    (((False, "ERROR: hash mismatch"), (False, "ERROR: hash mismatch")), "its SHA-256 refused (ERROR: hash mismatch)"),
    (((True, ""), (True, "")), "its SHA-256 accepted, one digit changed accepted"),
])
def test_verify_fails_when_the_hash_is_refused_or_a_changed_one_accepted(tmp_path, capsys, answers, said):
    assert verify(tmp_path, LITELLM_LOCK, "litellm", download=Downloads(*answers)) == 1
    out = " ".join(capsys.readouterr().out.split())
    assert f"verify litellm-1.101.3-cp310-abi3-manylinux_2_28_x86_64.whl: {said}" in out


def _release(files: list[tuple[str, str, str]]) -> dict:
    return {"info": {"requires_dist": []}, "urls": [{"filename": f, "packagetype": t, "digests": {"sha256": d}}
                                                     for f, t, d in files]}


SDIST_LOCK = "mcp==1.29.0 \\\n    --hash=sha256:" + "a" * 64 + "\n"


PP = "pp39-pypy39_pp73-manylinux_2_17_x86_64"


@pytest.mark.parametrize(("lock", "pinned", "fixed", "why"), [
    (LANGGRAPH_LOCK, None, None, "langchain: cannot verify, osv.dev lists no advisory on it"),
    (SDIST_LOCK, [("mcp-1.29.0.tar.gz", "sdist", "a" * 64)], [("mcp-1.30.0.tar.gz", "sdist", "b" * 64)],
     "mcp: cannot verify, the pinned file is an sdist"),
    (SDIST_LOCK, [("mcp-1.29.0-py3-none-any.whl", "bdist_wheel", "a" * 64)],
     [("mcp-1.30.0-cp312-cp312-win_amd64.whl", "bdist_wheel", "b" * 64)],
     "mcp: cannot verify, none with the tags of mcp-1.29.0-py3-none-any.whl"),
    (SDIST_LOCK, [("mcp-1.29.0-py3-none-any.whl", "bdist_wheel", "c" * 64)],
     [("mcp-1.30.0-py3-none-any.whl", "bdist_wheel", "b" * 64)],
     "mcp: cannot verify, the pinned hash matches no file of the pinned release on PyPI"),
    (SDIST_LOCK, [(f"mcp-1.29.0-{PP}.whl", "bdist_wheel", "a" * 64)], [(f"mcp-1.30.0-{PP}.whl", "bdist_wheel", "b" * 64)],
     f"mcp: cannot verify, mcp-1.30.0-{PP}.whl: pip download is given a CPython version, and pp39 is none"),
    (SDIST_LOCK, [("mcp-1.29.0-py3-none-any.whl", "bdist_wheel", "a" * 64)],
     [("mcp-1.30.0-py3-none-any.whl", "bdist_wheel", "b" * 32 + "\n--index-url https://example.com/" + "b" * 16)],
     "mcp: cannot verify, PyPI gives mcp-1.30.0-py3-none-any.whl no SHA-256 of 64 lowercase hex digits"),
])
def test_verify_fails_naming_a_package_it_cannot_check_and_downloads_nothing_for_it(tmp_path, capsys, lock, pinned,
                                                                                     fixed, why):
    """No advisory, a pinned sdist (pip would build it to download it), no file of the fix with the pinned file's tags,
    a pinned hash PyPI does not know, a wheel for a platform whose Python tag is no CPython version, or a SHA-256 that
    is not 64 lowercase hex digits (one with a line break would add a line to pip's requirements file)."""
    fix = {"vulns": [{"id": "SYN-1", "summary": "s", "affected": [{"package": {"name": "mcp", "ecosystem": "PyPI"},
                      "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "1.30.0"}]}]}]}]}

    def made_up(url: str, body: dict | None = None) -> dict:
        if pinned is None:
            return recorded(url, body)
        if body is not None:
            return fix
        return _release(pinned if "/1.29.0/" in url else fixed)

    download = Downloads()
    name = "langchain" if pinned is None else "mcp"
    code = verify(tmp_path, lock, name, download=download, fetch=made_up)
    assert download.calls == []
    assert why in " ".join(capsys.readouterr().out.split())
    assert code == 1


def test_verify_with_an_interpreter_that_has_no_pip_is_refused_before_anything_is_read(tmp_path, capsys, monkeypatch):
    reads: list[str] = []

    def counted(url: str, body: dict | None = None) -> dict:
        reads.append(url)
        return recorded(url, body)

    monkeypatch.setattr(advisory_facts, "pip_available", lambda: False)
    monkeypatch.setattr(advisory_facts, "pip_download", Downloads())  # so that no pip runs if the refusal is skipped
    lockfile = tmp_path / "requirements.txt"
    lockfile.write_text(LITELLM_LOCK, encoding="utf-8")
    assert advisory_facts.main(["--lockfile", str(lockfile), "litellm", "--verify"], fetch=counted) == 2
    captured = capsys.readouterr()
    assert "has no pip" in captured.err and "python3" in captured.err and captured.out == "" and reads == []


def test_the_pip_download_runs_pip_with_the_hash_into_a_directory_it_removes(tmp_path):
    """A stand-in for `<python> -m pip` records its argv and the requirements file it was given, and exits 0, or 1 with a
    line on stderr; the directory it was told to download into is gone afterwards."""
    fake = tmp_path / "python"
    record = tmp_path / "argv.json"
    fake.write_text(f"""#!{sys.executable}
import json, sys
argv = sys.argv[1:]
req = open(argv[argv.index("-r") + 1], encoding="utf-8").read()
json.dump({{"argv": argv, "req": req}}, open({str(record)!r}, "w", encoding="utf-8"))
if "0" * 64 in req:
    print("Using cached x-1-py3-none-any.whl")
    print("ERROR: THESE PACKAGES DO NOT MATCH THE HASHES FROM THE REQUIREMENTS FILE. If you have updated the package "
          "versions, please update the hashes.", file=sys.stderr)
    print("    x==1 from https://files.pythonhosted.org/x-1-py3-none-any.whl:", file=sys.stderr)
    print("        Expected sha256 " + "0" * 64, file=sys.stderr)
    sys.exit(1)
if "1" * 64 in req:
    print("Collecting x==1", file=sys.stderr)
    print("  No matching distribution found for x==1", file=sys.stderr)
    sys.exit(1)
""", encoding="utf-8")
    fake.chmod(0o755)
    line = "litellm==1.101.3 --hash=sha256:" + "f" * 64
    assert advisory_facts.pip_download(line, ("3.10", "abi3", ["manylinux_2_28_x86_64"]), python=str(fake)) == (True, "")
    seen = json.loads(record.read_text(encoding="utf-8"))
    argv = seen["argv"]
    assert seen["req"].strip() == line
    assert argv[:2] == ["-m", "pip"] and "download" in argv
    assert {"--no-deps", "--require-hashes", "--only-binary=:all:"} <= set(argv)
    assert argv[argv.index("--python-version") + 1] == "3.10" and argv[argv.index("--abi") + 1] == "abi3"
    assert [argv[i + 1] for i, a in enumerate(argv) if a == "--platform"] == ["manylinux_2_28_x86_64"]
    dest = Path(argv[argv.index("-d") + 1])
    assert not dest.exists() and not Path(argv[argv.index("-r") + 1]).exists()
    assert advisory_facts.pip_download("x==1 --hash=sha256:" + "0" * 64, None, python=str(fake)) == (
        False, "ERROR: THESE PACKAGES DO NOT MATCH THE HASHES FROM THE REQUIREMENTS FILE."), "the ERROR line's first sentence"
    argv = json.loads(record.read_text(encoding="utf-8"))["argv"]
    assert "--platform" not in argv and "--python-version" not in argv and "--abi" not in argv
    assert advisory_facts.pip_download("x==1 --hash=sha256:" + "1" * 64, None, python=str(fake)) == (
        False, "No matching distribution found for x==1"), "with no ERROR line, the last line of stderr"


def test_pip_is_given_a_cpython_wheel_s_version_abi_and_each_platform_and_nothing_for_one_of_any_platform():
    """A wheel tagged for several platforms (`a.b`) gives each; one of another Python than CPython cannot be asked for."""
    assert advisory_facts.pip_target("x-1-cp312-cp312-manylinux_2_17_x86_64.manylinux2014_x86_64.whl") == (
        "3.12", "cp312", ["manylinux_2_17_x86_64", "manylinux2014_x86_64"])
    assert advisory_facts.pip_target("x-1-py2.py3-none-any.whl") is None
    assert advisory_facts.pip_target("x-1.tar.gz") is None
    with pytest.raises(ValueError, match="pp39 is none"):
        advisory_facts.pip_target("x-1-pp39-pypy39_pp73-manylinux_2_17_x86_64.whl")


def test_the_changed_sha256_differs_from_any_sha256_in_its_last_hex_digit_alone():
    """tampered's docstring states it of every SHA-256: drawn from a fixed seed, each of the sixteen last digits
    included, the result is 64 lowercase hex digits, equal to the input but for its last, and that one the next."""
    rng = random.Random(820)
    hexdigits = "0123456789abcdef"
    for i in range(4000):
        digest = "".join(rng.choice(hexdigits) for _ in range(63)) + hexdigits[i % 16]
        changed = advisory_facts.tampered(digest)
        assert len(changed) == 64 and set(changed) <= set(hexdigits), digest
        assert changed[:63] == digest[:63], digest
        assert changed[63] == hexdigits[(hexdigits.index(digest[63]) + 1) % 16], digest

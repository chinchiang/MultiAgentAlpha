import json
import shutil

import pytest

from scripts import supply_bom as sb


def test_inventory_matches_lock_and_detects_replacement(tmp_path):
    baseline = json.loads((sb.ROOT / "sbom/tools.cdx.json").read_bytes())
    assert sb.inventory(sb.ROOT) == baseline
    shutil.copytree(sb.ROOT / "tools", tmp_path / "tools")
    shutil.copytree(sb.ROOT / ".github/workflows", tmp_path / ".github/workflows")
    lock = tmp_path / "tools/pip-requirements.txt"
    lock.write_text("pip==26.2.1 --hash=sha256:" + "0" * 64)
    assert sb.compare(baseline, sb.inventory(tmp_path)) == {"added": [], "removed": [], "changed": ["pip-requirements.txt/pip"]}
    workflow = tmp_path / ".github/workflows/untrusted.yml"
    workflow.write_text("jobs:\n  bad:\n    steps:\n      - uses: actions/checkout@main\n")
    with pytest.raises(ValueError, match="unlocked"):
        sb.inventory(tmp_path)


def test_reject_incomplete_and_ambiguous_locks(tmp_path):
    path = tmp_path / "lock"
    digest = " --hash=sha256:" + "1" * 64
    for text in ("", "x>=2" + digest, "x==1", "x==1" + digest + digest, "x==1" + digest + " --extra-index-url=test",
                 "foo-bar==1" + digest + "\nfoo_bar==1" + digest):
        path.write_text(text)
        with pytest.raises(ValueError):
            sb.packages(path)


def test_metadata_must_match_origin_identity_and_hash():
    artifact = {"url": "https://files.pythonhosted.org/file.whl", "yanked": False, "digests": {"sha256": "digest"}}
    meta = {"info": {"name": "A_b", "version": "1"}, "urls": [artifact]}
    sb.check_files("a-b", "1", {"digest"}, meta)
    for change in ({"url": "https://files.pythonhosted.org.example.org/a"}, {"yanked": True}, {"digests": {"sha256": "bad"}}):
        with pytest.raises(ValueError):
            sb.check_files("a-b", "1", {"digest"}, meta | {"urls": [artifact | change]})
    with pytest.raises(ValueError):
        sb.check_files("typo", "1", {"digest"}, meta)


def test_index_combines_all_locks_and_propagates_failure(monkeypatch, capsys):
    calls = []

    def fetch(url):
        calls.append(url)
        return {"info": {"name": "pkg", "version": "1"},
                "urls": [{"url": "https://files.pythonhosted.org/a", "digests": {"sha256": "a"}, "yanked": False}]}

    monkeypatch.setattr(sb, "fetch_json", fetch)
    row = {"type": "library", "name": "pkg", "version": "1", "hashes": [{"content": "a"}]}
    sb.verify_index({"components": [row, row, {"type": "application"}]})
    assert calls == ["https://pypi.org/pypi/pkg/1/json"] and "1/1" in capsys.readouterr().out
    with pytest.raises(ValueError, match="pkg 1"):
        sb.verify_index({"components": [row | {"hashes": [{"content": "b"}]}, row]})
    assert "0/1" in capsys.readouterr().out


def test_candidate_never_overwrites_baseline(tmp_path, monkeypatch):
    path = tmp_path / "bom.json"
    monkeypatch.setattr(sb.sys, "argv", ["sbom", "--out", str(path)])
    assert sb.main() == 0
    data = json.loads(path.read_bytes())
    data["components"].pop()
    path.write_text(json.dumps(data))
    monkeypatch.setattr(sb.sys, "argv", ["sbom", "--baseline", str(path)])
    assert sb.main() == 1
    monkeypatch.setattr(sb.sys, "argv", ["sbom", "--baseline", str(path), "--out", str(path)])
    with pytest.raises(ValueError, match="overwrite"):
        sb.main()
    assert json.loads(path.read_bytes()) == data
    path.write_text("{}")
    with pytest.raises(ValueError, match="invalid baseline"):
        sb.main()

"""Tests for the per-SIEM deployment pack builder (filesystem only)."""

from __future__ import annotations

import hashlib
import json
import sys
import zipfile
from pathlib import Path
from types import SimpleNamespace

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "scripts"))

from detection_rules import packs as core
from detection_rules.commands import pack as cmd

ROOT = Path(__file__).resolve().parents[1]


def write_file(root: Path, relative: str, content: str) -> Path:
    path = root / relative
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")
    return path


def make_repo(tmp_path: Path) -> Path:
    repo = tmp_path / "repo"
    write_file(
        repo,
        "sigma/windows/win_alpha.yml",
        """title: Alpha Rule
id: 11111111-1111-4111-8111-111111111111
status: experimental
description: Alpha
author: Test
date: 2026/11/01
logsource:
  product: windows
detection:
  selection:
    EventID: 1
  condition: selection
level: high
tags:
  - attack.t1059.001
""",
    )
    write_file(
        repo,
        "sigma/linux/lnx_beta.yml",
        """title: Beta Rule
id: 22222222-2222-4222-8222-222222222222
status: experimental
description: Beta
author: Test
date: 2026/11/01
logsource:
  product: linux
detection:
  selection:
    EventID: 2
  condition: selection
level: medium
tags:
  - attack.t1490
""",
    )
    write_file(
        repo,
        "elastic/endpoint/win_alpha.ndjson",
        '{"version":1,"type":"detection-rule","rule_id":"alpha-elastic","name":"Alpha Elastic",'
        '"query":"process.name:alpha.exe","index":["logs-*"],"language":"kuery",'
        '"tags":["MITRE:T1059.001"]}\n',
    )
    write_file(
        repo,
        "splunk/windows/win_alpha.spl",
        "# Title: Alpha SPL\nindex=main process_name=alpha.exe\n",
    )
    return repo


def build(repo: Path, out: Path, **overrides) -> dict:
    options = {"version": "1.2.3", "source_commit": "abc1234", "root": repo}
    options.update(overrides)
    return core.build_packs(out, **options)


# ---------------------------------------------------------------------------
# Build
# ---------------------------------------------------------------------------
def test_build_packs_manifest_and_checksums(tmp_path: Path):
    repo = make_repo(tmp_path)
    out = tmp_path / "packs"
    index = build(repo, out, platforms=["sigma", "elastic"])

    assert index["schema_version"] == core.PACK_SCHEMA_VERSION
    assert index["kind"] == "deployment-packs"
    assert index["version"] == "1.2.3"
    assert index["source_commit"] == "abc1234"
    assert [entry["platform"] for entry in index["platforms"]] == ["sigma", "elastic"]

    sigma_pack = out / "1.2.3" / "sigma"
    manifest = json.loads((sigma_pack / "manifest.json").read_text(encoding="utf-8"))
    assert manifest["schema_version"] == "1.0"
    assert manifest["kind"] == "deployment-pack"
    assert manifest["platform"] == "sigma"
    assert manifest["platform_label"] == "Sigma"
    assert manifest["version"] == "1.2.3"
    assert manifest["rule_count"] == 2
    assert manifest["techniques"] == ["T1059.001", "T1490"]
    assert manifest["source_commit"] == "abc1234"

    rule_files = [entry for entry in manifest["files"] if entry["kind"] == "rule"]
    assert [entry["path"] for entry in rule_files] == ["linux/lnx_beta.yml", "windows/win_alpha.yml"]
    for entry in rule_files:
        data = (sigma_pack / entry["path"]).read_bytes()
        assert entry["bytes"] == len(data)
        assert entry["sha256"] == hashlib.sha256(data).hexdigest()

    # SHA256SUMS covers every payload file (rules + README) with the same digests.
    sums = {}
    for line in (sigma_pack / "SHA256SUMS").read_text(encoding="utf-8").splitlines():
        digest, relative = line.split("  ", 1)
        sums[relative] = digest
    assert sums == {entry["path"]: entry["sha256"] for entry in manifest["files"]}

    # The generated README documents the target, version and verification steps.
    readme = (sigma_pack / "README.md").read_text(encoding="utf-8")
    assert "Sigma deployment pack" in readme
    assert "`1.2.3`" in readme
    assert "sha256sum -c SHA256SUMS" in readme

    assert core.verify_output(out) == []
    assert core.verify_pack_dir(sigma_pack) == []

    elastic_manifest = json.loads((out / "1.2.3" / "elastic" / "manifest.json").read_text(encoding="utf-8"))
    assert elastic_manifest["rule_count"] == 1
    elastic_rules = [entry for entry in elastic_manifest["files"] if entry["kind"] == "rule"]
    assert [entry["path"] for entry in elastic_rules] == ["endpoint/win_alpha.ndjson"]


def test_build_is_deterministic_and_archives_are_prefixed(tmp_path: Path):
    repo = make_repo(tmp_path)
    out_a = tmp_path / "packs-a"
    out_b = tmp_path / "packs-b"
    build(repo, out_a, platforms=["sigma"])
    build(repo, out_b, platforms=["sigma"])

    files_a = sorted(p.relative_to(out_a).as_posix() for p in out_a.rglob("*") if p.is_file())
    files_b = sorted(p.relative_to(out_b).as_posix() for p in out_b.rglob("*") if p.is_file())
    assert files_a == files_b
    for relative in files_a:
        assert (out_a / relative).read_bytes() == (out_b / relative).read_bytes(), relative

    archive = out_a / "1.2.3" / "detection-rules-1.2.3-sigma.zip"
    with zipfile.ZipFile(archive) as handle:
        names = sorted(handle.namelist())
    assert names == sorted(
        [
            "detection-rules-1.2.3-sigma/README.md",
            "detection-rules-1.2.3-sigma/SHA256SUMS",
            "detection-rules-1.2.3-sigma/linux/lnx_beta.yml",
            "detection-rules-1.2.3-sigma/manifest.json",
            "detection-rules-1.2.3-sigma/windows/win_alpha.yml",
        ]
    )


def test_build_platform_filter_and_invalid_inputs(tmp_path: Path):
    repo = make_repo(tmp_path)
    out = tmp_path / "packs"
    index = build(repo, out, platforms=["splunk"])
    assert [entry["platform"] for entry in index["platforms"]] == ["splunk"]
    assert index["platforms"][0]["rule_count"] == 1

    for bad_version in ("", "..", "../x", "a/b", "-1.0", "v 1"):
        with pytest.raises(ValueError):
            build(repo, out, version=bad_version, platforms=["sigma"])
    with pytest.raises(ValueError):
        build(repo, out, platforms=["unknown-platform"])
    assert core.verify_output(out) == []


def test_rebuild_removes_stale_files(tmp_path: Path):
    repo = make_repo(tmp_path)
    out = tmp_path / "packs"
    build(repo, out, platforms=["sigma"])
    stale = out / "1.2.3" / "sigma" / "windows" / "stale.yml"
    stale.write_text("stale", encoding="utf-8")
    assert core.verify_output(out) != []

    build(repo, out, platforms=["sigma"])
    assert not stale.exists()
    assert core.verify_output(out) == []


# ---------------------------------------------------------------------------
# Verification
# ---------------------------------------------------------------------------
def test_verify_detects_tampering_and_unexpected_files(tmp_path: Path):
    repo = make_repo(tmp_path)
    out = tmp_path / "packs"
    build(repo, out, platforms=["sigma"])
    pack_dir = out / "1.2.3" / "sigma"
    rule = pack_dir / "windows" / "win_alpha.yml"

    original = rule.read_bytes()
    rule.write_bytes(original + b"\n# tampered\n")
    errors = core.verify_output(out)
    assert any("sha256 mismatch" in error for error in errors)
    assert any("size mismatch" in error for error in errors)

    rule.write_bytes(original)
    (pack_dir / "extra.txt").write_text("unexpected", encoding="utf-8")
    errors = core.verify_output(out)
    assert any("unexpected file extra.txt" in error for error in errors)

    (pack_dir / "extra.txt").unlink()
    (pack_dir / "SHA256SUMS").unlink()
    errors = core.verify_output(out)
    assert any("missing SHA256SUMS" in error for error in errors)

    # Without manifest.json the pack directory is rejected.
    (pack_dir / "manifest.json").unlink()
    assert any("missing manifest.json" in error for error in core.verify_pack_dir(pack_dir))


def test_verify_detects_archive_tampering(tmp_path: Path):
    repo = make_repo(tmp_path)
    out = tmp_path / "packs"
    build(repo, out, platforms=["sigma"])
    archive = out / "1.2.3" / "detection-rules-1.2.3-sigma.zip"
    archive.write_bytes(archive.read_bytes() + b"tampered")
    errors = core.verify_output(out)
    assert any("archive" in error for error in errors)


def test_verify_supports_version_dir_and_single_pack(tmp_path: Path):
    repo = make_repo(tmp_path)
    out = tmp_path / "packs"
    build(repo, out, platforms=["sigma", "splunk"])
    assert core.verify_output(out / "1.2.3") == []
    assert core.verify_output(out / "1.2.3" / "sigma") == []
    assert core.verify_output(tmp_path / "missing") == ["{}: does not exist".format(tmp_path / "missing")]


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------
def _args(out: Path, **overrides) -> SimpleNamespace:
    values = {
        "platform": ["falco"],
        "out": str(out),
        "version": "0.0.0-test",
        "source_commit": "abc1234",
        "verify": None,
    }
    values.update(overrides)
    return SimpleNamespace(**values)


def test_cli_builds_and_verifies_real_pack(tmp_path: Path, capsys):
    out = tmp_path / "packs"
    assert cmd.run(_args(out)) == 0
    captured = capsys.readouterr().out
    assert "Built deployment packs for version 0.0.0-test" in captured
    assert "falco" in captured

    index = json.loads((out / "index.json").read_text(encoding="utf-8"))
    assert [entry["platform"] for entry in index["platforms"]] == ["falco"]
    assert index["platforms"][0]["rule_count"] > 0
    assert (out / "0.0.0-test" / "falco" / "manifest.json").is_file()

    assert cmd.run(_args(out, verify=str(out))) == 0
    assert "Verified deployment packs" in capsys.readouterr().out


def test_cli_rejects_invalid_version(tmp_path: Path, capsys):
    assert cmd.run(_args(tmp_path / "packs", version="../escape")) == 2
    assert "version must not contain" in capsys.readouterr().err

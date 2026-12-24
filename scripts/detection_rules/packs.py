"""Per-SIEM deployment pack builder.

Bundles the native rules for one or more platforms into versioned directories
and deterministic zip archives, each with:

- ``manifest.json`` — version, rule count, MITRE techniques, per-file sha256
- ``SHA256SUMS`` — ready for ``sha256sum -c``
- ``README.md`` — deployment hint for the target SIEM
- ``detection-rules-<version>-<platform>.zip`` — archive of the pack directory

``build_packs`` is pure filesystem work (no network, no git required) so it is
deterministic and testable; the CLI resolves the default source commit.
"""

from __future__ import annotations

import hashlib
import json
import shutil
import zipfile
from collections.abc import Iterable, Sequence
from pathlib import Path
from typing import Any

from .parsers import parse
from .paths import PLATFORM_GLOBS, ROOT

PACK_SCHEMA_VERSION = "1.0"
PACK_KIND = "deployment-packs"
MANIFEST_NAME = "manifest.json"
SUMS_NAME = "SHA256SUMS"
README_NAME = "README.md"
INDEX_NAME = "index.json"

PLATFORM_LABELS: dict[str, str] = {
    "sigma": "Sigma",
    "elastic": "Elastic Security",
    "splunk": "Splunk",
    "microsoft-sentinel": "Microsoft Sentinel",
    "wazuh": "Wazuh",
    "carbonblack": "VMware Carbon Black",
    "falcon": "CrowdStrike Falcon",
    "sentinelone": "SentinelOne",
    "falco": "Falco",
}

DEPLOY_HINTS: dict[str, str] = {
    "sigma": (
        "Convert with `sigma-cli` (for example `sigma convert -t lucene -p ecs_windows "
        "sigma/windows/`) or import the YAML into a Sigma-compatible pipeline."
    ),
    "elastic": (
        "Import the NDJSON saved objects through Kibana or the Detection Engine API; "
        "`scripts/deploy_rules.py --target elastic` wraps the Kibana import endpoint."
    ),
    "splunk": (
        "Create scheduled searches / correlation searches from the `.spl` files; "
        "`scripts/deploy_rules.py --target splunk` wraps the saved-search API."
    ),
    "microsoft-sentinel": (
        "Create scheduled analytics rules from the `.kql` files; "
        "`scripts/deploy_rules.py --target sentinel` wraps the Azure Sentinel API."
    ),
    "wazuh": "Copy `rules/*.xml` into `/var/ossec/etc/rules/` and restart `wazuh-manager`.",
    "carbonblack": "Import the JSON queries into Carbon Black EDR / Cloud.",
    "falcon": "Import the `.fql` queries into CrowdStrike Falcon / LogScale scheduled searches.",
    "sentinelone": "Import the `.s1ql` queries into SentinelOne Deep Visibility.",
    "falco": "Copy the `.yaml` rules into `/etc/falco/rules.d/` and restart Falco.",
}

# Fixed metadata keeps archives byte-identical across rebuilds.
ZIP_DATE_TIME = (2020, 1, 1, 0, 0, 0)
ZIP_FILE_MODE = 0o644


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------
def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _validate_version(version: str) -> str:
    text = str(version or "").strip()
    if not text or text in {".", ".."}:
        raise ValueError("version must be a non-empty identifier")
    if "/" in text or "\\" in text or ".." in text:
        raise ValueError("version must not contain path separators or '..'")
    allowed = set("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._-")
    if any(char not in allowed for char in text) or text[0] in ".-":
        raise ValueError("version may only contain letters, digits, '.', '_' and '-' (not leading)")
    return text


def platform_base(platform: str, root: Path) -> Path:
    base, _ = PLATFORM_GLOBS[platform]
    try:
        relative = base.relative_to(ROOT)
    except ValueError:
        relative = Path(base.name)
    return root / relative


def platform_rule_files(platform: str, root: Path | str | None = None) -> list[tuple[str, Path]]:
    """Return ``[(relative_to_platform_base, absolute_path), ...]`` sorted."""
    base_root = Path(root) if root is not None else ROOT
    _, pattern = PLATFORM_GLOBS[platform]
    search_root = platform_base(platform, base_root)
    if not search_root.exists():
        return []
    items: list[tuple[str, Path]] = []
    for path in sorted(search_root.glob(pattern)):
        items.append((path.relative_to(search_root).as_posix(), path))
    return items


def _pack_readme(
    platform: str,
    version: str,
    rule_count: int,
    techniques: Sequence[str],
    source_commit: str | None,
) -> str:
    label = PLATFORM_LABELS.get(platform, platform)
    lines = [
        f"# Detection Rules — {label} deployment pack",
        "",
        "| Field | Value |",
        "|---|---|",
        f"| Version | `{version}` |",
        f"| Platform | `{platform}` ({label}) |",
        f"| Rules | {rule_count} |",
        f"| MITRE ATT&CK techniques | {len(techniques)} |",
    ]
    if source_commit:
        lines.append(f"| Source commit | `{source_commit}` |")
    lines.extend(
        [
            "",
            "## Verify",
            "",
            "```bash",
            "# Per-file checksums (manifest.json is the machine-readable source of truth)",
            "sha256sum -c SHA256SUMS",
            "",
            "# Or verify every pack in the build output",
            "PYTHONPATH=scripts python3 -m detection_rules pack --verify dist/packs",
            "```",
            "",
            "## Deploy",
            "",
            DEPLOY_HINTS.get(platform, "Follow the platform's native import procedure."),
            "",
            "## Contents",
            "",
            (
                "The pack preserves the repository's platform-relative layout "
                "(for example `windows/rule.yml`). `manifest.json` records the sha256 and "
                "size of every payload file, the sorted technique list, and the pack version."
            ),
            "",
        ]
    )
    return "\n".join(lines)


def _zip_info(arcname: str) -> zipfile.ZipInfo:
    info = zipfile.ZipInfo(arcname, date_time=ZIP_DATE_TIME)
    info.compress_type = zipfile.ZIP_DEFLATED
    info.external_attr = (ZIP_FILE_MODE & 0xFFFF) << 16
    info.create_system = 3
    return info


def _write_archive(archive_path: Path, pack_dir: Path, version: str, platform: str) -> dict[str, Any]:
    prefix = f"detection-rules-{version}-{platform}"
    files = sorted(path for path in pack_dir.rglob("*") if path.is_file())
    with zipfile.ZipFile(archive_path, "w", compression=zipfile.ZIP_DEFLATED) as archive:
        for path in files:
            relative = path.relative_to(pack_dir).as_posix()
            archive.writestr(_zip_info(f"{prefix}/{relative}"), path.read_bytes())
    return {
        "file": archive_path.name,
        "sha256": _sha256_file(archive_path),
        "bytes": archive_path.stat().st_size,
    }


def _ensure_safe_dir(path: Path, out_root: Path) -> None:
    resolved = path.resolve()
    root = out_root.resolve()
    if resolved == root or root not in resolved.parents:
        raise ValueError(f"refusing to write outside output directory: {path}")


# ---------------------------------------------------------------------------
# Build
# ---------------------------------------------------------------------------
def build_packs(
    out: Path | str,
    *,
    version: str,
    platforms: Iterable[str] | None = None,
    source_commit: str | None = None,
    root: Path | str | None = None,
) -> dict[str, Any]:
    """Build deployment packs for the requested platforms and return the index."""
    safe_version = _validate_version(version)
    out_dir = Path(out)
    base_root = Path(root) if root is not None else ROOT
    chosen = list(platforms) if platforms else list(PLATFORM_GLOBS)
    unknown = [platform for platform in chosen if platform not in PLATFORM_GLOBS]
    if unknown:
        raise ValueError(f"unknown platform(s): {', '.join(unknown)}")
    # Preserve canonical order and drop duplicates.
    ordered = [platform for platform in PLATFORM_GLOBS if platform in set(chosen)]
    if not ordered:
        raise ValueError("at least one platform is required")

    out_dir.mkdir(parents=True, exist_ok=True)
    version_dir = out_dir / safe_version
    _ensure_safe_dir(version_dir, out_dir)
    version_dir.mkdir(parents=True, exist_ok=True)

    index_platforms: list[dict[str, Any]] = []
    for platform in ordered:
        pack_dir = version_dir / platform
        _ensure_safe_dir(pack_dir, out_dir)
        if pack_dir.exists():
            shutil.rmtree(pack_dir)
        pack_dir.mkdir(parents=True)

        rule_files = platform_rule_files(platform, base_root)
        techniques: set[str] = set()
        manifest_files: list[dict[str, Any]] = []
        rule_count = 0
        for relative, source in rule_files:
            data = source.read_bytes()
            target = pack_dir / relative
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(data)
            techniques.update(parse(platform, source).get("techniques") or ())
            manifest_files.append(
                {
                    "path": relative,
                    "sha256": _sha256_bytes(data),
                    "bytes": len(data),
                    "kind": "rule",
                }
            )
            rule_count += 1

        readme_bytes = _pack_readme(
            platform, safe_version, rule_count, sorted(techniques), source_commit
        ).encode("utf-8")
        (pack_dir / README_NAME).write_bytes(readme_bytes)
        manifest_files.append(
            {
                "path": README_NAME,
                "sha256": _sha256_bytes(readme_bytes),
                "bytes": len(readme_bytes),
                "kind": "readme",
            }
        )
        manifest_files.sort(key=lambda item: item["path"])

        manifest: dict[str, Any] = {
            "schema_version": PACK_SCHEMA_VERSION,
            "kind": "deployment-pack",
            "platform": platform,
            "platform_label": PLATFORM_LABELS.get(platform, platform),
            "version": safe_version,
            "rule_count": rule_count,
            "techniques": sorted(techniques),
            "files": manifest_files,
        }
        if source_commit:
            manifest["source_commit"] = source_commit
        (pack_dir / MANIFEST_NAME).write_text(
            json.dumps(manifest, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
        )

        checksum_lines = [
            f"{entry['sha256']}  {entry['path']}"
            for entry in manifest_files
        ]
        (pack_dir / SUMS_NAME).write_text("\n".join(checksum_lines) + "\n", encoding="utf-8")

        archive_path = version_dir / f"detection-rules-{safe_version}-{platform}.zip"
        if archive_path.exists():
            archive_path.unlink()
        archive_info = _write_archive(archive_path, pack_dir, safe_version, platform)

        index_platforms.append(
            {
                "platform": platform,
                "platform_label": PLATFORM_LABELS.get(platform, platform),
                "rule_count": rule_count,
                "techniques_count": len(techniques),
                "manifest": f"{safe_version}/{platform}/{MANIFEST_NAME}",
                "archive": {
                    "file": f"{safe_version}/{archive_info['file']}",
                    "sha256": archive_info["sha256"],
                    "bytes": archive_info["bytes"],
                },
            }
        )

    index: dict[str, Any] = {
        "schema_version": PACK_SCHEMA_VERSION,
        "kind": PACK_KIND,
        "version": safe_version,
        "platforms": index_platforms,
    }
    if source_commit:
        index["source_commit"] = source_commit
    (out_dir / INDEX_NAME).write_text(
        json.dumps(index, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
    )
    return index


# ---------------------------------------------------------------------------
# Verification
# ---------------------------------------------------------------------------
def _safe_pack_path(pack_dir: Path, relative: str) -> Path | None:
    if not relative or relative.startswith("/") or "\\" in relative:
        return None
    candidate = (pack_dir / relative).resolve()
    try:
        candidate.relative_to(pack_dir.resolve())
    except ValueError:
        return None
    return candidate


def verify_pack_dir(pack_dir: Path | str) -> list[str]:
    """Verify one unpacked platform pack against its manifest and SHA256SUMS."""
    directory = Path(pack_dir)
    errors: list[str] = []
    manifest_path = directory / MANIFEST_NAME
    if not manifest_path.is_file():
        return [f"{directory}: missing {MANIFEST_NAME}"]
    try:
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        return [f"{directory}: cannot read {MANIFEST_NAME}: {type(exc).__name__}"]
    if not isinstance(manifest, dict) or manifest.get("kind") != "deployment-pack":
        return [f"{directory}: invalid manifest kind"]
    files = manifest.get("files")
    if not isinstance(files, list):
        return [f"{directory}: manifest files must be a list"]

    listed: set[str] = set()
    rule_count = 0
    for entry in files:
        if not isinstance(entry, dict):
            errors.append(f"{directory}: invalid manifest file entry")
            continue
        relative = str(entry.get("path", ""))
        listed.add(relative)
        candidate = _safe_pack_path(directory, relative)
        if candidate is None:
            errors.append(f"{directory}: unsafe manifest path {relative!r}")
            continue
        if not candidate.is_file():
            errors.append(f"{directory}: missing file {relative}")
            continue
        data = candidate.read_bytes()
        if len(data) != entry.get("bytes"):
            errors.append(f"{directory}: size mismatch for {relative}")
        if _sha256_bytes(data) != entry.get("sha256"):
            errors.append(f"{directory}: sha256 mismatch for {relative}")
        if entry.get("kind") == "rule":
            rule_count += 1
    if manifest.get("rule_count") != rule_count:
        errors.append(
            f"{directory}: rule_count is {manifest.get('rule_count')} but manifest lists {rule_count} rule files"
        )

    allowed_extras = {MANIFEST_NAME, SUMS_NAME}
    for path in sorted(directory.rglob("*")):
        if not path.is_file():
            continue
        relative = path.relative_to(directory).as_posix()
        if relative in listed or relative in allowed_extras:
            continue
        errors.append(f"{directory}: unexpected file {relative}")

    sums_path = directory / SUMS_NAME
    if not sums_path.is_file():
        errors.append(f"{directory}: missing {SUMS_NAME}")
    else:
        expected = {entry["path"]: entry["sha256"] for entry in files if isinstance(entry, dict) and "path" in entry}
        seen: set[str] = set()
        for line_no, line in enumerate(sums_path.read_text(encoding="utf-8").splitlines(), start=1):
            if not line.strip():
                continue
            parts = line.split("  ", 1)
            if len(parts) != 2:
                errors.append(f"{directory}: malformed {SUMS_NAME} line {line_no}")
                continue
            digest, relative = parts
            seen.add(relative)
            if expected.get(relative) != digest:
                errors.append(f"{directory}: {SUMS_NAME} mismatch for {relative}")
        missing_sums = set(expected) - seen
        if missing_sums:
            errors.append(
                f"{directory}: {SUMS_NAME} missing entries: {', '.join(sorted(missing_sums))}"
            )
    return errors


def verify_output(target: Path | str) -> list[str]:
    """Verify either a build output directory or a single pack directory."""
    path = Path(target)
    if not path.exists():
        return [f"{path}: does not exist"]
    index_path = path / INDEX_NAME
    if index_path.is_file():
        try:
            index = json.loads(index_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            return [f"{path}: cannot read {INDEX_NAME}: {type(exc).__name__}"]
        if not isinstance(index, dict) or index.get("kind") != PACK_KIND:
            return [f"{path}: invalid {INDEX_NAME}"]
        errors: list[str] = []
        version = index.get("version")
        entries = index.get("platforms")
        if not isinstance(entries, list):
            return [f"{path}: {INDEX_NAME} platforms must be a list"]
        for entry in entries:
            manifest_rel = str(entry.get("manifest", ""))
            manifest_path = path / manifest_rel
            pack_dir = manifest_path.parent
            errors.extend(verify_pack_dir(pack_dir))
            manifest = None
            try:
                manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
            except (OSError, json.JSONDecodeError):
                # Missing or invalid manifests are already reported by verify_pack_dir.
                manifest = None
            if isinstance(manifest, dict) and manifest.get("version") != version:
                errors.append(
                    f"{pack_dir}: manifest version {manifest.get('version')} != index version {version}"
                )
            archive = entry.get("archive") if isinstance(entry, dict) else None
            if not isinstance(archive, dict):
                errors.append(f"{pack_dir}: index entry missing archive metadata")
                continue
            archive_path = path / str(archive.get("file", ""))
            if not archive_path.is_file():
                errors.append(f"{path}: missing archive {archive.get('file')}")
                continue
            if archive_path.stat().st_size != archive.get("bytes"):
                errors.append(f"{archive_path}: archive size mismatch")
            if _sha256_file(archive_path) != archive.get("sha256"):
                errors.append(f"{archive_path}: archive sha256 mismatch")
        return errors
    if (path / MANIFEST_NAME).is_file():
        return verify_pack_dir(path)
    errors = []
    manifests = sorted(path.glob(f"*/{MANIFEST_NAME}"))
    if not manifests:
        return [f"{path}: no {INDEX_NAME}, {MANIFEST_NAME}, or platform packs found"]
    for manifest in manifests:
        errors.extend(verify_pack_dir(manifest.parent))
    return errors

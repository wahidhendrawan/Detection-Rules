"""Build and verify per-SIEM deployment packs with manifests and checksums."""

from __future__ import annotations

import os
import subprocess
import sys
from argparse import ArgumentParser, Namespace
from pathlib import Path

from .. import __version__
from .. import packs as core
from ..paths import ROOT

DEFAULT_OUT = ROOT / "dist" / "packs"
PLATFORM_CHOICES = list(core.PLATFORM_LABELS)


def add_arguments(parser: ArgumentParser) -> None:
    parser.add_argument(
        "--platform",
        action="append",
        choices=PLATFORM_CHOICES,
        default=[],
        help="Platform to bundle (repeatable; default: all platforms).",
    )
    parser.add_argument(
        "--out",
        default=str(DEFAULT_OUT),
        help="Output directory for versioned packs (default: dist/packs).",
    )
    parser.add_argument(
        "--version",
        default=__version__,
        help="Pack version label, for example a release tag (default: package version).",
    )
    parser.add_argument(
        "--source-commit",
        default=None,
        help="Git commit recorded in the manifest (default: $GITHUB_SHA or local HEAD).",
    )
    parser.add_argument(
        "--verify",
        metavar="PATH",
        default=None,
        help="Verify an existing build output, version directory, or single pack instead of building.",
    )


def _resolve_source_commit(explicit: str | None) -> str | None:
    if explicit:
        return explicit.strip()
    env = os.environ.get("GITHUB_SHA", "").strip()
    if env:
        return env
    try:
        completed = subprocess.run(
            ["git", "rev-parse", "HEAD"],
            cwd=ROOT,
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return None
    commit = completed.stdout.strip()
    return commit if completed.returncode == 0 and commit else None


def run(args: Namespace) -> int:
    if args.verify:
        errors = core.verify_output(Path(args.verify))
        if errors:
            print(f"[!] Verification failed ({len(errors)} problem(s)):", file=sys.stderr)
            for error in errors:
                print(f"    - {error}", file=sys.stderr)
            return 1
        print(f"[+] Verified deployment packs: {args.verify}")
        return 0

    source_commit = _resolve_source_commit(args.source_commit)
    try:
        index = core.build_packs(
            args.out,
            version=args.version,
            platforms=args.platform or None,
            source_commit=source_commit,
        )
    except ValueError as exc:
        print(f"[!] {exc}", file=sys.stderr)
        return 2

    out_dir = Path(args.out)
    total_rules = sum(entry["rule_count"] for entry in index["platforms"])
    print(f"[+] Built deployment packs for version {index['version']}: {out_dir}")
    for entry in index["platforms"]:
        print(
            f"    - {entry['platform']:<18} {entry['rule_count']:>4} rules, "
            f"{entry['techniques_count']:>3} techniques -> {entry['archive']['file']}"
        )
    print(f"    total: {total_rules} rules across {len(index['platforms'])} platform(s)")
    if source_commit:
        print(f"    source commit: {source_commit}")
    print(f"    manifest index: {out_dir / core.INDEX_NAME}")
    return 0

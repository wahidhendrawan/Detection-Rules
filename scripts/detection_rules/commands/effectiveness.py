"""Score rule effectiveness from SOC triage feedback (TP/FP)."""

from __future__ import annotations

import sys
from argparse import ArgumentParser, Namespace
from pathlib import Path

from .. import effectiveness as core
from ..paths import ROOT

DEFAULT_FEEDBACK_DIR = ROOT / "effectiveness" / "feedback"
DEFAULT_OUT_JSON = ROOT / "effectiveness.json"
DEFAULT_OUT_MD = ROOT / "docs" / "effectiveness-report.md"
ADAPTERS = ("auto", "normalized", "threatdock", "golekthreat")


def add_arguments(parser: ArgumentParser) -> None:
    parser.add_argument(
        "--input",
        action="append",
        default=[],
        metavar="FILE",
        help=(
            "Feedback file to ingest (repeatable). Accepts normalised JSONL, "
            "ThreatDock exports (JSON/CSV/security-findings) and GolekThreat "
            "hunt session exports. Default: every *.jsonl/*.json/*.csv in --feedback-dir."
        ),
    )
    parser.add_argument(
        "--feedback-dir",
        default=str(DEFAULT_FEEDBACK_DIR),
        help="Directory scanned when --input is not given (default: effectiveness/feedback).",
    )
    parser.add_argument(
        "--adapter",
        choices=ADAPTERS,
        default="auto",
        help="Force a feedback adapter instead of auto-detecting per file.",
    )
    parser.add_argument("--out-json", default=str(DEFAULT_OUT_JSON))
    parser.add_argument("--out-md", default=str(DEFAULT_OUT_MD))
    parser.add_argument(
        "--window-days",
        type=int,
        default=core.DEFAULT_WINDOW_DAYS,
        help=(
            "Scoring window in days, ending at --as-of (default: latest observation). "
            "Use 0 to include all dated feedback regardless of age."
        ),
    )
    parser.add_argument(
        "--min-sample-size",
        type=int,
        default=core.DEFAULT_MIN_SAMPLE_SIZE,
        help="Alert volume needed before a rule is rated (default: 20).",
    )
    parser.add_argument(
        "--as-of",
        default=None,
        help="Window end (RFC 3339). Default: latest feedback observation (deterministic).",
    )
    parser.add_argument(
        "--no-technique-fallback",
        action="store_true",
        help="Do not attribute technique-only feedback to every rule covering that technique.",
    )
    parser.add_argument(
        "--strict",
        action="store_true",
        help="Exit non-zero on unresolved references, ambiguous matches, or malformed metadata.",
    )
    parser.add_argument(
        "--check",
        action="store_true",
        help=(
            "Validate feedback and verify that the committed JSON/Markdown artifacts are "
            "up to date. Implies --strict; writes nothing."
        ),
    )


def _load_files(args: Namespace) -> tuple[list[core.FeedbackRecord], list[dict], list[Path]]:
    if args.input:
        files = [Path(item) for item in args.input]
    else:
        files = core.discover_feedback_files(args.feedback_dir)
    records: list[core.FeedbackRecord] = []
    issues: list[dict] = []
    for path in files:
        file_records, file_issues = core.load_feedback_file(path, adapter=args.adapter)
        records.extend(file_records)
        issues.extend(file_issues)
    return records, issues, files


def _print_issues(payload: dict) -> None:
    issues = payload.get("issues", [])
    if issues:
        print(f"[!] {len(issues)} issue(s):", file=sys.stderr)
        for item in issues[:20]:
            print(
                f"    - {item.get('file', '')} {item.get('location', '')}: "
                f"{item.get('reason', '')}"
                + (f" ({item['identifier']})" if item.get("identifier") else ""),
                file=sys.stderr,
            )
        if len(issues) > 20:
            print(f"    ... and {len(issues) - 20} more", file=sys.stderr)
    unresolved = payload.get("unresolved", [])
    if unresolved:
        print(f"[!] {len(unresolved)} unresolved feedback record(s):", file=sys.stderr)
        for item in unresolved[:20]:
            tokens = ", ".join(item.get("tokens", [])) or "-"
            techniques = ", ".join(item.get("techniques", [])) or "-"
            print(
                f"    - {item['origin']} ({item['source']}, {item['verdict']}): "
                f"tokens=[{tokens}] techniques=[{techniques}]",
                file=sys.stderr,
            )
        if len(unresolved) > 20:
            print(f"    ... and {len(unresolved) - 20} more", file=sys.stderr)


def run(args: Namespace) -> int:
    if args.window_days < 0:
        print("[!] --window-days must be zero or greater", file=sys.stderr)
        return 2
    if args.min_sample_size < 1:
        print("[!] --min-sample-size must be at least 1", file=sys.stderr)
        return 2
    if args.as_of and core.parse_timestamp(args.as_of) is None:
        print(f"[!] --as-of is not a valid timestamp: {args.as_of}", file=sys.stderr)
        return 2

    records, load_issues, files = _load_files(args)
    catalog = core.build_catalog()

    payload = core.aggregate(
        catalog,
        records,
        min_sample_size=args.min_sample_size,
        window_days=args.window_days,
        as_of=args.as_of,
        allow_technique_fallback=not args.no_technique_fallback,
    )
    payload["issues"] = load_issues + payload["issues"]
    payload["summary"]["issues"] = len(payload["issues"])

    json_text = core.render_json(payload)
    md_text = core.render_markdown(payload)

    strict = args.strict or args.check
    failed = False
    unresolved = payload["unresolved"]
    issues = payload["issues"]
    if strict and (unresolved or issues):
        _print_issues(payload)
        failed = True

    summary = payload["summary"]
    if args.check:
        out_json = Path(args.out_json)
        out_md = Path(args.out_md)
        stale: list[str] = []
        for path, expected, label in (
            (out_json, json_text, "JSON"),
            (out_md, md_text, "Markdown"),
        ):
            if not path.exists():
                stale.append(f"{path} (missing)")
            elif path.read_text(encoding="utf-8") != expected:
                stale.append(f"{path} (out of date)")
        if stale:
            print("[!] Effectiveness artifacts are stale:", file=sys.stderr)
            for item in stale:
                print(f"    - {item}", file=sys.stderr)
            print(
                "    Regenerate with: PYTHONPATH=scripts python3 -m detection_rules effectiveness",
                file=sys.stderr,
            )
            failed = True
        if not failed:
            print(
                f"[+] Effectiveness check passed: {summary['records_parsed']} record(s), "
                f"{summary['rules_with_feedback']} rule(s) with feedback, "
                f"{summary['declared_metadata_rules']} declared metadata rule(s)"
            )
        return 1 if failed else 0

    out_json = Path(args.out_json)
    out_md = Path(args.out_md)
    out_json.parent.mkdir(parents=True, exist_ok=True)
    out_md.parent.mkdir(parents=True, exist_ok=True)
    out_json.write_text(json_text, encoding="utf-8")
    out_md.write_text(md_text, encoding="utf-8")

    source_count = len(files)
    print(f"[+] Wrote {out_json}")
    print(f"[+] Wrote {out_md}")
    print(
        f"    inputs: {source_count} file(s) | records: {summary['records_parsed']} | "
        f"scored: {summary['records_scored']} (TP={summary['tp']}, FP={summary['fp']}) | "
        f"rules with feedback: {summary['rules_with_feedback']} | "
        f"declared metadata: {summary['declared_metadata_rules']} | "
        f"unresolved: {summary['unresolved']}"
    )
    if summary["rules_with_feedback"] == 0 and source_count == 0:
        print("    no feedback files found; report reflects declared metadata only")
    return 1 if failed else 0

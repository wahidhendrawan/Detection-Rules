"""Tests for the rule effectiveness scoring pipeline (no network access)."""

from __future__ import annotations

import json
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "scripts"))

from detection_rules import effectiveness as core
from detection_rules.commands import effectiveness as cmd

ROOT = Path(__file__).resolve().parents[1]
EXAMPLES = ROOT / "effectiveness" / "examples"


# ---------------------------------------------------------------------------
# Fixtures / helpers
# ---------------------------------------------------------------------------
def write_sigma(
    root: Path,
    rel: str,
    *,
    title: str,
    rule_id: str,
    tags: tuple[str, ...] = ("attack.t1059.001",),
    custom: str = "",
) -> Path:
    path = root / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    tag_lines = "\n".join(f"  - {tag}" for tag in tags)
    path.write_text(
        f"""title: {title}
id: {rule_id}
status: experimental
description: Synthetic rule used by the effectiveness tests.
author: Test Author
date: 2026/11/01
logsource:
  product: windows
detection:
  selection:
    EventID: 1
  condition: selection
level: medium
{custom}tags:
{tag_lines}
""",
        encoding="utf-8",
    )
    return path


def normalized(rule: str, verdict: str, alert_id: str, observed_at: str, **extra) -> dict:
    return {
        "rule": rule,
        "verdict": verdict,
        "alert_id": alert_id,
        "observed_at": observed_at,
        **extra,
    }


def make_record(rule: str, verdict: str, alert_id: str, observed_at: str) -> core.FeedbackRecord:
    return core.FeedbackRecord(
        tokens=[rule],
        verdict=verdict,
        source="manual",
        alert_id=alert_id,
        observed_at=observed_at,
        origin="test",
    )


@pytest.fixture(scope="module")
def repo_catalog() -> core.Catalog:
    return core.build_catalog()


def single_rule_catalog(tmp_path: Path) -> core.Catalog:
    write_sigma(
        tmp_path,
        "sigma/windows/win_test_rule.yml",
        title="Test Rule",
        rule_id="123e4567-e89b-12d3-a456-426614174000",
    )
    return core.build_catalog(tmp_path)


# ---------------------------------------------------------------------------
# Catalogue resolution
# ---------------------------------------------------------------------------
def test_catalog_resolves_paths_uuids_titles_and_techniques(repo_catalog: core.Catalog):
    rule = repo_catalog.rule("sigma/windows/win_shadow_copies_deletion.yml")
    assert rule is not None
    assert rule.title == "Shadow Copies Deletion"
    assert rule.declared is not None
    assert rule.declared["effectiveness"] == 0.95

    for token in (
        "sigma/windows/win_shadow_copies_deletion.yml",
        "sigma/windows/win_shadow_copies_deletion",
        "9ad69c92-652b-4d0a-96ea-46dd429a8979",
        "Shadow Copies Deletion",
    ):
        paths, reason = repo_catalog.resolve_direct(token)
        assert reason is None, token
        assert paths == ["sigma/windows/win_shadow_copies_deletion.yml"], token

    # A bare stem shared by several platforms must not be guessed.
    paths, reason = repo_catalog.resolve_direct("win_shadow_copies_deletion")
    assert paths == []
    assert reason == "ambiguous"

    # Platform-relative paths are tolerated when unambiguous.
    paths, reason = repo_catalog.resolve_direct("windows/win_shadow_copies_deletion.yml")
    assert reason is None
    assert paths == ["sigma/windows/win_shadow_copies_deletion.yml"]


def test_catalog_reads_elastic_rule_ids(repo_catalog: core.Catalog):
    paths, reason = repo_catalog.resolve_direct("win_suspicious_certutil_download")
    assert reason == "ambiguous"  # several platforms / files share the name
    paths, reason = repo_catalog.resolve_direct("elastic/endpoint/windows/win_suspicious_certutil_download.ndjson")
    assert reason is None
    assert paths == ["elastic/endpoint/windows/win_suspicious_certutil_download.ndjson"]
    # Elastic detection-rule NDJSON stores the human title at the top level.
    paths, reason = repo_catalog.resolve_direct("Windows CertUtil Download")
    assert reason is None
    assert paths == ["elastic/endpoint/windows/win_suspicious_certutil_download.ndjson"]


def test_technique_resolution_includes_parent_and_children(tmp_path: Path):
    write_sigma(tmp_path, "sigma/windows/child.yml", title="Child", rule_id="11111111-1111-4111-8111-111111111111", tags=("attack.t1059.001",))
    write_sigma(tmp_path, "sigma/windows/parent.yml", title="Parent", rule_id="22222222-2222-4222-8222-222222222222", tags=("attack.t1059",))
    write_sigma(tmp_path, "sigma/windows/other.yml", title="Other", rule_id="33333333-3333-4333-8333-333333333333", tags=("attack.t1490",))
    catalog = core.build_catalog(tmp_path)

    assert catalog.rules_for_techniques(["T1059"]) == [
        "sigma/windows/child.yml",
        "sigma/windows/parent.yml",
    ]
    assert catalog.rules_for_techniques(["T1059.001"]) == ["sigma/windows/child.yml"]
    assert catalog.rules_for_techniques(["T1490"]) == ["sigma/windows/other.yml"]


def test_ambiguous_title_is_reported_not_guessed(tmp_path: Path):
    write_sigma(tmp_path, "sigma/windows/one.yml", title="Duplicate Title", rule_id="11111111-1111-4111-8111-111111111111")
    write_sigma(tmp_path, "sigma/windows/two.yml", title="Duplicate Title", rule_id="22222222-2222-4222-8222-222222222222")
    catalog = core.build_catalog(tmp_path)

    paths, reason = catalog.resolve_direct("Duplicate Title")
    assert paths == []
    assert reason == "ambiguous"


def test_declared_metadata_is_normalised_and_validated(tmp_path: Path):
    write_sigma(
        tmp_path,
        "sigma/windows/good.yml",
        title="Good",
        rule_id="123e4567-e89b-12d3-a456-426614174000",
        custom="custom:\n  effectiveness: 0.8\n  fp_rate: 0.2\n  last_tuned: 2026/04/20\n  alert_volume: low\n",
    )
    write_sigma(
        tmp_path,
        "sigma/windows/bad.yml",
        title="Bad",
        rule_id="223e4567-e89b-12d3-a456-426614174000",
        custom="custom:\n  effectiveness: 1.5\n",
    )
    catalog = core.build_catalog(tmp_path)

    good = catalog.rule("sigma/windows/good.yml")
    assert good.declared == {
        "effectiveness": 0.8,
        "fp_rate": 0.2,
        "last_tuned": "2026-04-20",
        "alert_volume": "low",
    }
    assert any(
        issue["file"] == "sigma/windows/bad.yml" and issue["location"] == "effectiveness"
        for issue in catalog.issues
    )


# ---------------------------------------------------------------------------
# Adapters (real example files)
# ---------------------------------------------------------------------------
def test_normalized_jsonl_adapter(repo_catalog: core.Catalog):
    records, issues = core.load_feedback_file(EXAMPLES / "normalized-feedback.jsonl")
    assert issues == []
    assert len(records) == 3
    assert {record.verdict for record in records} == {"tp", "fp", "ignore"}

    payload = core.aggregate(repo_catalog, records)
    assert payload["summary"]["records_parsed"] == 3
    assert payload["summary"]["tp"] == 1
    assert payload["summary"]["fp"] == 1
    assert payload["summary"]["ignored"] == 1
    assert payload["summary"]["unresolved"] == 0
    assert payload["as_of"] == "2026-11-20T08:30:00Z"

    by_rule = {item["rule"]: item for item in payload["rules"]}
    shadow = by_rule["sigma/windows/win_shadow_copies_deletion.yml"]
    assert shadow["tp"] == 1 and shadow["fp"] == 0
    assert shadow["effectiveness"] == 0.05  # 1 TP * min(1, 1/20)
    assert shadow["rating"] == "insufficient_data"
    powershell = by_rule["sigma/windows/win_powershell_suspicious_encoded_command.yml"]
    assert powershell["tp"] == 0 and powershell["fp"] == 1
    assert powershell["effectiveness"] == 0.0


def test_threatdock_raw_alert_export_adapter(repo_catalog: core.Catalog):
    records, issues = core.load_feedback_file(EXAMPLES / "threatdock-alerts.json")
    assert issues == []
    payload = core.aggregate(repo_catalog, records)

    # 5 rows: Resolved x2 -> tp, False Positive -> fp, Accepted Risk -> ignore,
    # In Progress -> skipped before becoming feedback.
    assert payload["summary"]["records_parsed"] == 4
    assert payload["summary"]["tp"] == 2
    assert payload["summary"]["fp"] == 1
    assert payload["summary"]["ignored"] == 1
    assert payload["summary"]["unresolved"] == 0
    by_rule = {item["rule"]: item for item in payload["rules"]}
    assert by_rule["sigma/windows/win_shadow_copies_deletion.yml"]["tp"] == 2
    assert by_rule["sigma/windows/win_powershell_suspicious_encoded_command.yml"]["fp"] == 1


def test_threatdock_security_findings_bundle_adapter(repo_catalog: core.Catalog):
    records, issues = core.load_feedback_file(EXAMPLES / "threatdock-security-findings.json")
    assert issues == []
    payload = core.aggregate(repo_catalog, records)

    assert payload["summary"]["records_parsed"] == 2
    assert payload["summary"]["tp"] == 1
    assert payload["summary"]["fp"] == 1
    assert payload["summary"]["unresolved"] == 0
    assert payload["as_of"] == "2026-11-19T15:30:00Z"


def test_threatdock_csv_adapter(repo_catalog: core.Catalog, tmp_path: Path):
    csv_path = tmp_path / "threatdock-alerts.csv"
    csv_path.write_text(
        "id,source,externalId,title,severity,status,updated_at,tags\n"
        '9001,elastic,elastic-9001,Shadow Copies Deletion,Critical,Resolved,2026-11-18T12:00:00Z,"rule:sigma/windows/win_shadow_copies_deletion.yml,attack.t1490"\n'
        '9002,elastic,elastic-9002,Unknown Alert,High,False Positive,2026-11-19T12:00:00Z,"rule:does/not/exist.yml"\n',
        encoding="utf-8",
    )
    records, issues = core.load_feedback_file(csv_path)
    assert issues == []
    assert len(records) == 2
    payload = core.aggregate(repo_catalog, records)
    assert payload["summary"]["tp"] == 1
    assert payload["summary"]["unresolved"] == 1


def test_golekthreat_session_adapter(repo_catalog: core.Catalog):
    records, issues = core.load_feedback_file(EXAMPLES / "golekthreat-sessions.json")
    assert issues == []
    payload = core.aggregate(repo_catalog, records)

    # 5 step outcomes: 2 evidence_found, 1 false_positive, 2 no_finding.
    assert payload["summary"]["records_parsed"] == 5
    assert payload["summary"]["tp"] == 2
    assert payload["summary"]["fp"] == 1
    assert payload["summary"]["ignored"] == 2
    assert payload["summary"]["unresolved"] == 0
    by_rule = {item["rule"]: item for item in payload["rules"]}
    assert by_rule["sigma/windows/win_shadow_copies_deletion.yml"]["tp"] == 2
    assert by_rule["sigma/windows/win_suspicious_certutil_download.yml"]["fp"] == 1
    assert by_rule["sigma/windows/win_shadow_copies_deletion.yml"]["attribution"] == {"direct": 2, "technique": 0}


def test_golekthreat_technique_fallback(tmp_path: Path):
    write_sigma(tmp_path, "sigma/windows/child.yml", title="Child", rule_id="11111111-1111-4111-8111-111111111111", tags=("attack.t1059.001",))
    write_sigma(tmp_path, "sigma/windows/parent.yml", title="Parent", rule_id="22222222-2222-4222-8222-222222222222", tags=("attack.t1059",))
    catalog = core.build_catalog(tmp_path)

    session = {
        "id": 7,
        "playbook": {"slug": "manual-hunt", "title": "Manual T1059 hunt", "technique_id": "T1059"},
        "started_at": "2026-11-21T10:00:00Z",
        "steps": [{"id": 1, "status": "evidence_found"}],
    }
    file_path = tmp_path / "sessions.json"
    file_path.write_text(json.dumps([session]), encoding="utf-8")
    records, issues = core.load_feedback_file(file_path, adapter="golekthreat")
    assert issues == []

    payload = core.aggregate(catalog, records)
    assert {item["rule"] for item in payload["rules"]} == {
        "sigma/windows/child.yml",
        "sigma/windows/parent.yml",
    }
    assert all(item["attribution"] == {"direct": 0, "technique": 1} for item in payload["rules"])

    payload_no_fallback = core.aggregate(catalog, records, allow_technique_fallback=False)
    assert payload_no_fallback["summary"]["rules_with_feedback"] == 0
    assert payload_no_fallback["summary"]["unresolved"] == 1


def test_ambiguous_title_falls_back_to_technique(tmp_path: Path):
    write_sigma(tmp_path, "sigma/windows/one.yml", title="Shared Title", rule_id="11111111-1111-4111-8111-111111111111", tags=("attack.t1059",))
    write_sigma(tmp_path, "sigma/windows/two.yml", title="Shared Title", rule_id="22222222-2222-4222-8222-222222222222", tags=("attack.t1059",))
    catalog = core.build_catalog(tmp_path)

    session = {
        "id": 8,
        "playbook": {"slug": "manual-hunt", "title": "Shared Title", "technique_id": "T1059"},
        "started_at": "2026-11-21T10:00:00Z",
        "steps": [{"id": 1, "status": "false_positive"}],
    }
    file_path = tmp_path / "sessions.json"
    file_path.write_text(json.dumps([session]), encoding="utf-8")
    records, issues = core.load_feedback_file(file_path, adapter="golekthreat")
    assert issues == []

    payload = core.aggregate(catalog, records)
    assert payload["summary"]["issues"] == 0
    assert payload["summary"]["unresolved"] == 0
    assert {item["rule"] for item in payload["rules"]} == {"sigma/windows/one.yml", "sigma/windows/two.yml"}


def test_jsonl_threatdock_export_is_auto_detected(tmp_path: Path):
    path = tmp_path / "alerts.jsonl"
    path.write_text(
        json.dumps(
            {
                "id": 1,
                "externalId": "a-1",
                "title": "Shadow Copies Deletion",
                "status": "Resolved",
                "updated_at": "2026-11-20T10:00:00Z",
            }
        )
        + "\n",
        encoding="utf-8",
    )
    records, issues = core.load_feedback_file(path)
    assert issues == []
    assert len(records) == 1
    assert records[0].source == "threatdock"
    assert records[0].verdict == "tp"


def test_ignored_verdict_does_not_require_resolution(tmp_path: Path):
    catalog = single_rule_catalog(tmp_path)
    records = [make_record("sigma/windows/does_not_exist.yml", "ignore", "x", "2026-11-20T10:00:00Z")]
    payload = core.aggregate(catalog, records)
    assert payload["summary"]["ignored"] == 1
    assert payload["summary"]["unresolved"] == 0
    assert payload["issues"] == []


# ---------------------------------------------------------------------------
# Scoring rules
# ---------------------------------------------------------------------------
@pytest.mark.parametrize(
    "tp, fp, expected_score, expected_rating",
    [
        (20, 0, 1.0, "excellent"),
        (16, 4, 0.8, "excellent"),
        (10, 10, 0.5, "acceptable"),
        (6, 14, 0.3, "poor"),
        (5, 15, 0.25, "critical"),
    ],
)
def test_scoring_formula_and_rating_thresholds(tmp_path: Path, tp: int, fp: int, expected_score: float, expected_rating: str):
    catalog = single_rule_catalog(tmp_path)
    records = []
    for index in range(tp):
        records.append(make_record("sigma/windows/win_test_rule.yml", "tp", f"tp-{index}", "2026-11-20T10:00:00Z"))
    for index in range(fp):
        records.append(make_record("sigma/windows/win_test_rule.yml", "fp", f"fp-{index}", "2026-11-20T10:00:00Z"))

    payload = core.aggregate(catalog, records, as_of="2026-11-21T00:00:00Z")
    item = payload["rules"][0]
    assert item["effectiveness"] == expected_score
    assert item["rating"] == expected_rating
    assert item["sample_sufficient"] is True
    assert item["fp_rate"] == round(fp / (tp + fp), 4)


def test_low_volume_is_insufficient_data(tmp_path: Path):
    catalog = single_rule_catalog(tmp_path)
    records = [make_record("sigma/windows/win_test_rule.yml", "tp", f"tp-{i}", "2026-11-20T10:00:00Z") for i in range(10)]
    payload = core.aggregate(catalog, records, min_sample_size=20, as_of="2026-11-21T00:00:00Z")
    item = payload["rules"][0]
    assert item["tp_rate"] == 1.0
    assert item["volume_weight"] == 0.5
    assert item["effectiveness"] == 0.5
    assert item["sample_sufficient"] is False
    assert item["rating"] == "insufficient_data"
    assert payload["summary"]["by_rating"]["insufficient_data"] == 1


def test_window_filters_old_and_future_feedback(tmp_path: Path):
    catalog = single_rule_catalog(tmp_path)
    records = [
        make_record("sigma/windows/win_test_rule.yml", "tp", "old", "2026-11-01T10:00:00Z"),
        make_record("sigma/windows/win_test_rule.yml", "fp", "recent", "2026-11-19T10:00:00Z"),
        make_record("sigma/windows/win_test_rule.yml", "fp", "future", "2026-11-25T10:00:00Z"),
    ]
    payload = core.aggregate(catalog, records, window_days=10, as_of="2026-11-21T00:00:00Z")
    assert payload["summary"]["out_of_window"] == 2
    item = payload["rules"][0]
    assert item["tp"] == 0 and item["fp"] == 1
    assert payload["window"] == {
        "days": 10,
        "start": "2026-11-11T00:00:00Z",
        "end": "2026-11-21T00:00:00Z",
    }

    all_time = core.aggregate(catalog, records, window_days=0, as_of="2026-11-21T00:00:00Z")
    assert all_time["summary"]["out_of_window"] == 1  # future record still excluded
    item = all_time["rules"][0]
    assert item["tp"] == 1 and item["fp"] == 1


def test_deduplication_keeps_latest_triage(tmp_path: Path):
    catalog = single_rule_catalog(tmp_path)
    records = [
        make_record("sigma/windows/win_test_rule.yml", "tp", "alert-1", "2026-11-20T10:00:00Z"),
        make_record("sigma/windows/win_test_rule.yml", "fp", "alert-1", "2026-11-20T12:00:00Z"),
        make_record("sigma/windows/win_test_rule.yml", "tp", "alert-2", "2026-11-20T10:00:00Z"),
        make_record("sigma/windows/win_test_rule.yml", "tp", "alert-2", "2026-11-20T11:00:00Z"),
    ]
    payload = core.aggregate(catalog, records, as_of="2026-11-21T00:00:00Z")
    assert payload["summary"]["superseded"] == 2
    item = payload["rules"][0]
    assert item["tp"] == 1 and item["fp"] == 1
    assert item["alerts"] == 2


def test_unresolved_and_strict_validation(tmp_path: Path):
    catalog = single_rule_catalog(tmp_path)
    records = [make_record("sigma/windows/does_not_exist.yml", "tp", "x", "2026-11-20T10:00:00Z")]
    payload = core.aggregate(catalog, records)
    assert payload["summary"]["unresolved"] == 1
    assert payload["summary"]["rules_with_feedback"] == 0
    assert payload["unresolved"][0]["tokens"] == ["sigma/windows/does_not_exist.yml"]


def test_malformed_feedback_is_reported(tmp_path: Path):
    path = tmp_path / "broken.jsonl"
    path.write_text(
        '{"rule": "sigma/windows/win_test_rule.yml", "verdict": "tp"}\n'
        "not-json\n"
        '{"verdict": "maybe"}\n',
        encoding="utf-8",
    )
    records, issues = core.load_feedback_file(path)
    assert len(records) == 1
    assert len(issues) == 2
    assert any("invalid JSON" in issue["reason"] for issue in issues)


# ---------------------------------------------------------------------------
# Rendering and CLI
# ---------------------------------------------------------------------------
def _args(tmp_path: Path, **overrides) -> SimpleNamespace:
    values = {
        "input": [],
        "feedback_dir": str(tmp_path / "feedback"),
        "adapter": "auto",
        "out_json": str(tmp_path / "effectiveness.json"),
        "out_md": str(tmp_path / "effectiveness.md"),
        "window_days": 30,
        "min_sample_size": 20,
        "as_of": None,
        "no_technique_fallback": False,
        "strict": False,
        "check": False,
    }
    values.update(overrides)
    return SimpleNamespace(**values)


def test_markdown_report_sections_and_determinism(repo_catalog: core.Catalog):
    records, _ = core.load_feedback_file(EXAMPLES / "threatdock-alerts.json")
    payload1 = core.aggregate(repo_catalog, records)
    payload2 = core.aggregate(repo_catalog, records)
    assert core.render_json(payload1) == core.render_json(payload2)
    assert core.render_markdown(payload1) == core.render_markdown(payload2)

    markdown = core.render_markdown(payload1)
    for section in (
        "# Rule Effectiveness Report",
        "## Summary",
        "## Rules with feedback",
        "## Declared metadata in rule files",
        "sigma/windows/win_shadow_copies_deletion.yml",
        "insufficient data",
    ):
        assert section in markdown


def test_cli_writes_artifacts_and_check_mode(tmp_path: Path):
    args = _args(tmp_path, input=[str(EXAMPLES / "normalized-feedback.jsonl")])
    assert cmd.run(args) == 0
    out_json = Path(args.out_json)
    out_md = Path(args.out_md)
    assert out_json.exists() and out_md.exists()
    payload = json.loads(out_json.read_text(encoding="utf-8"))
    assert payload["summary"]["rules_with_feedback"] == 2

    check_args = _args(
        tmp_path,
        input=[str(EXAMPLES / "normalized-feedback.jsonl")],
        check=True,
    )
    assert cmd.run(check_args) == 0

    # Tampered artifact makes the check fail.
    out_md.write_text(out_md.read_text(encoding="utf-8") + "\nstale\n", encoding="utf-8")
    assert cmd.run(check_args) == 1


def test_cli_strict_fails_on_unknown_rule_but_writes_report(tmp_path: Path):
    feedback_dir = tmp_path / "feedback"
    feedback_dir.mkdir()
    (feedback_dir / "unknown.jsonl").write_text(
        json.dumps(
            {
                "rule": "sigma/windows/not_a_rule.yml",
                "verdict": "tp",
                "alert_id": "x",
                "observed_at": "2026-11-20T10:00:00Z",
            }
        )
        + "\n",
        encoding="utf-8",
    )
    args = _args(tmp_path, strict=True)
    assert cmd.run(args) == 1
    assert Path(args.out_json).exists()
    payload = json.loads(Path(args.out_json).read_text(encoding="utf-8"))
    assert payload["summary"]["unresolved"] == 1

    relaxed = _args(tmp_path)
    assert cmd.run(relaxed) == 0


def test_cli_rejects_invalid_parameters(tmp_path: Path):
    assert cmd.run(_args(tmp_path, window_days=-1)) == 2
    assert cmd.run(_args(tmp_path, min_sample_size=0)) == 2
    assert cmd.run(_args(tmp_path, as_of="not-a-timestamp")) == 2

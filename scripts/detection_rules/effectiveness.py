"""Rule effectiveness scoring from SOC triage feedback.

This module implements the feedback loop described in
``docs/effectiveness-scoring.md``:

1. Collect TP / FP triage decisions from a SOC tool (normalised JSONL,
   ThreatDock alert exports, GolekThreat hunt sessions, or manual labels).
2. Resolve each record to one or more Detection-Rules rule files.
3. Recalculate the effectiveness score per rule and emit a deterministic
   JSON snapshot + Markdown report.

The public helpers are pure functions so the pipeline can be unit-tested
without network access or a SIEM.
"""

from __future__ import annotations

import csv
import io
import json
import re
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import date, datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from .parsers import parse
from .paths import PLATFORM_GLOBS, ROOT

SCHEMA_VERSION = "0.1"
DEFAULT_MIN_SAMPLE_SIZE = 20
DEFAULT_WINDOW_DAYS = 30

VERDICT_TP = "tp"
VERDICT_FP = "fp"
VERDICT_IGNORE = "ignore"
VERDICTS = (VERDICT_TP, VERDICT_FP, VERDICT_IGNORE)

VERDICT_ALIASES = {
    "tp": VERDICT_TP,
    "true_positive": VERDICT_TP,
    "true-positive": VERDICT_TP,
    "true positive": VERDICT_TP,
    "truepositive": VERDICT_TP,
    "fp": VERDICT_FP,
    "false_positive": VERDICT_FP,
    "false-positive": VERDICT_FP,
    "false positive": VERDICT_FP,
    "falsepositive": VERDICT_FP,
    "ignore": VERDICT_IGNORE,
    "ignored": VERDICT_IGNORE,
    "unknown": VERDICT_IGNORE,
    "accepted": VERDICT_IGNORE,
    "accepted_risk": VERDICT_IGNORE,
    "accepted risk": VERDICT_IGNORE,
}

# ThreatDock alert statuses -> effectiveness verdict.
# "Accepted Risk" is deliberately ignored: the alert is real but the risk was
# accepted, so it neither confirms nor refutes detection quality.
THREATDOCK_STATUS_TO_VERDICT = {
    "false positive": VERDICT_FP,
    "false_positive": VERDICT_FP,
    "resolved": VERDICT_TP,
    "accepted risk": VERDICT_IGNORE,
    "accepted": VERDICT_IGNORE,
}

# GolekThreat hunt-step statuses -> effectiveness verdict.
GOLEKTHREAT_STATUS_TO_VERDICT = {
    "evidence_found": VERDICT_TP,
    "false_positive": VERDICT_FP,
    "no_finding": VERDICT_IGNORE,
}

# Tags that carry an explicit rule reference. Example: "rule:sigma/windows/foo.yml".
RULE_TAG_PREFIXES = (
    "rule:",
    "rule_id:",
    "rule-id:",
    "rule_path:",
    "rule-path:",
    "detection_rule:",
    "detection-rule:",
    "detection_rule_id:",
    "detection-rule-id:",
)

TECHNIQUE_RE = re.compile(r"T\d{4}(?:\.\d{3})?", re.IGNORECASE)
DATE_ONLY_RE = re.compile(r"^\d{4}[-/]\d{2}[-/]\d{2}$")

DECLARED_FIELDS = (
    "effectiveness",
    "fp_rate",
    "tp_rate",
    "last_tuned",
    "last_validated",
    "alert_volume",
)


# ---------------------------------------------------------------------------
# Small helpers
# ---------------------------------------------------------------------------
def parse_tags(value: Any) -> list[str]:
    """Normalise a tags field that may be a list, JSON array, or CSV string."""
    if value is None:
        return []
    if isinstance(value, (list, tuple)):
        return [str(item).strip() for item in value if str(item).strip()]
    if isinstance(value, str):
        text = value.strip()
        if not text:
            return []
        if text.startswith("["):
            try:
                parsed = json.loads(text)
            except json.JSONDecodeError:
                parsed = None
            if isinstance(parsed, list):
                return [str(item).strip() for item in parsed if str(item).strip()]
        return [item.strip() for item in text.split(",") if item.strip()]
    return [str(value).strip()]


def normalize_verdict(value: Any) -> str | None:
    if value is None:
        return None
    raw = str(value).strip().lower().replace("_", " ")
    if raw in VERDICT_ALIASES:
        return VERDICT_ALIASES[raw]
    raw_underscored = raw.replace(" ", "_")
    return VERDICT_ALIASES.get(raw_underscored)


def parse_timestamp(value: Any) -> str | None:
    """Return a UTC ``YYYY-MM-DDTHH:MM:SSZ`` timestamp, or None if unparseable."""
    if value is None or value == "":
        return None
    if isinstance(value, datetime):
        dt = value
    elif isinstance(value, date):
        dt = datetime(value.year, value.month, value.day, tzinfo=timezone.utc)
    else:
        text = str(value).strip()
        if not text:
            return None
        if DATE_ONLY_RE.match(text):
            text = text.replace("/", "-")
        try:
            dt = datetime.fromisoformat(text.replace("Z", "+00:00"))
        except ValueError:
            return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def normalize_date(value: Any) -> str | None:
    """Normalise a YAML date such as ``2026/04/20`` to ``2026-04-20``."""
    if value is None or value == "":
        return None
    if isinstance(value, datetime):
        return value.date().isoformat()
    if isinstance(value, date):
        return value.isoformat()
    text = str(value).strip().replace("/", "-")
    try:
        return date.fromisoformat(text).isoformat()
    except ValueError:
        return None


def techniques_in(value: Any) -> list[str]:
    return sorted({match.group(0).upper() for match in TECHNIQUE_RE.finditer(str(value or ""))})


def _normalize_identifier(value: Any) -> str:
    text = str(value or "").strip().replace("\\", "/")
    while text.startswith("./"):
        text = text[2:]
    return text.casefold()


def _relative_to_repo(raw: str) -> str:
    """Convert an absolute path inside the repository to a relative POSIX path."""
    candidate = Path(raw)
    if not candidate.is_absolute():
        return raw
    try:
        return candidate.resolve().relative_to(ROOT.resolve()).as_posix()
    except (ValueError, OSError):
        # An absolute path outside the repository is kept as-is and reported
        # as an unresolved reference later.
        return raw


# ---------------------------------------------------------------------------
# Rule catalogue
# ---------------------------------------------------------------------------
@dataclass(frozen=True)
class RuleEntry:
    path: str
    platform: str
    title: str
    techniques: tuple[str, ...]
    direct_index: tuple[str, ...]
    declared: dict[str, Any] | None = None


@dataclass
class Catalog:
    rules: list[RuleEntry] = field(default_factory=list)
    issues: list[dict[str, Any]] = field(default_factory=list)
    _by_path: dict[str, RuleEntry] = field(default_factory=dict)
    _direct: dict[str, list[str]] = field(default_factory=dict)
    _technique: dict[str, list[str]] = field(default_factory=dict)
    _paths: list[str] = field(default_factory=list)

    def add(self, entry: RuleEntry) -> None:
        self.rules.append(entry)
        self._by_path[entry.path] = entry
        self._paths.append(entry.path)
        for token in entry.direct_index:
            if token:
                self._direct.setdefault(token, [])
                if entry.path not in self._direct[token]:
                    self._direct[token].append(entry.path)
        for technique in entry.techniques:
            self._technique.setdefault(technique, [])
            if entry.path not in self._technique[technique]:
                self._technique[technique].append(entry.path)

    def rule(self, path: str) -> RuleEntry | None:
        return self._by_path.get(path)

    def resolve_direct(self, token: Any) -> tuple[list[str], str | None]:
        """Resolve a direct identifier to rule paths.

        Returns ``(paths, reason)``. ``reason`` is ``None`` on a unique match,
        ``"ambiguous"`` when several rules share the token, and ``"unknown"``
        when no rule matches.
        """
        raw = str(token or "").strip()
        if not raw:
            return [], "unknown"
        candidates: list[str] = []
        for prefix in RULE_TAG_PREFIXES + ("rule ", "rule_id ", "rule_path ", "detection_rule "):
            if raw.lower().startswith(prefix):
                raw = raw[len(prefix):].strip()
                break
        raw = raw.replace("\\", "/")
        while raw.startswith("./"):
            raw = raw[2:]
        # Absolute paths inside the repository are accepted and converted.
        raw = _relative_to_repo(raw)
        candidates.append(_normalize_identifier(raw))
        if not raw.endswith((".yml", ".yaml")):
            candidates.append(_normalize_identifier(raw + ".yml"))

        for candidate in candidates:
            matches = self._direct.get(candidate)
            if matches:
                unique = sorted(matches)
                if len(unique) == 1:
                    return unique, None
                return [], "ambiguous"

        # Tolerate paths relative to a platform directory (e.g. "windows/foo.yml")
        # and bare file names, as long as the match is unique.
        normalized = _normalize_identifier(raw)
        suffix_matches = [
            path for path in self._paths
            if path.casefold().endswith("/" + normalized)
        ]
        if len(suffix_matches) == 1:
            return suffix_matches, None
        if len(suffix_matches) > 1:
            return [], "ambiguous"
        return [], "unknown"

    def rules_for_techniques(self, techniques: Iterable[str]) -> list[str]:
        """Return rules covering any of the given techniques.

        A parent technique (``T1059``) also matches rules tagged with one of its
        sub-techniques (``T1059.001``), mirroring MITRE ATT&CK semantics.
        """
        out: set[str] = set()
        for raw in techniques:
            for technique in techniques_in(raw):
                out.update(self._technique.get(technique, []))
                if "." not in technique:
                    prefix = technique + "."
                    for key, paths in self._technique.items():
                        if key.startswith(prefix):
                            out.update(paths)
        return sorted(out)


def _declared_fields(raw: Any, path: str, issues: list[dict[str, Any]]) -> dict[str, Any] | None:
    if not isinstance(raw, dict):
        return None
    block = raw.get("custom") if isinstance(raw.get("custom"), dict) else raw
    found: dict[str, Any] = {}
    for key in DECLARED_FIELDS:
        if key in block and block[key] not in (None, ""):
            found[key] = block[key]
    if not found:
        return None

    clean: dict[str, Any] = {}
    for key in ("effectiveness", "fp_rate", "tp_rate"):
        if key not in found:
            continue
        try:
            number = float(found[key])
        except (TypeError, ValueError):
            issues.append({"file": path, "location": key, "reason": "expected a number between 0 and 1"})
            continue
        if not 0.0 <= number <= 1.0:
            issues.append({"file": path, "location": key, "reason": "expected a number between 0 and 1"})
            continue
        clean[key] = round(number, 4)
    for key in ("last_tuned", "last_validated"):
        if key not in found:
            continue
        normalised = normalize_date(found[key])
        if normalised is None:
            issues.append({"file": path, "location": key, "reason": "expected a YYYY-MM-DD date"})
            continue
        clean[key] = normalised
    if "alert_volume" in found:
        clean["alert_volume"] = str(found["alert_volume"]).strip()
    return clean or None


def _iter_rule_files(root: Path) -> list[tuple[str, Path]]:
    items: list[tuple[str, Path]] = []
    for platform, (base, pattern) in PLATFORM_GLOBS.items():
        try:
            relative_base = base.relative_to(ROOT)
        except ValueError:
            relative_base = Path(base.name)
        search_root = root / relative_base
        if not search_root.exists():
            continue
        for path in sorted(search_root.glob(pattern)):
            items.append((platform, path))
    return items


def build_catalog(root: Path | str | None = None) -> Catalog:
    """Build the rule catalogue from the repository (or a test fixture root)."""
    base = Path(root) if root is not None else ROOT
    catalog = Catalog()
    for platform, path in _iter_rule_files(base):
        rel = path.relative_to(base).as_posix()
        try:
            parsed = parse(platform, path)
        except Exception as exc:  # noqa: BLE001  # pragma: no cover - defensive
            catalog.issues.append({"file": rel, "location": "parse", "reason": type(exc).__name__})
            continue
        title = str(parsed.get("title") or path.stem)
        techniques = tuple(sorted(parsed.get("techniques") or ()))
        declared = _declared_fields(parsed.get("raw"), rel, catalog.issues)

        # Elastic's NDJSON mixes saved-object and detection-rule shapes; the
        # shared parser only reads `attributes.name`, so pick up top-level
        # `name` here for title-based matching.
        raw = parsed.get("raw")
        if platform == "elastic" and isinstance(raw, list):
            for obj in raw:
                if not isinstance(obj, dict):
                    continue
                attrs = obj.get("attributes") if isinstance(obj.get("attributes"), dict) else {}
                candidate = attrs.get("name") or obj.get("name")
                if isinstance(candidate, str) and candidate.strip():
                    title = candidate.strip()
                    break

        tokens: set[str] = {
            _normalize_identifier(rel),
            _normalize_identifier(path.stem),
            _normalize_identifier(path.name),
            _normalize_identifier(title),
        }
        # Path without extension, useful for short references.
        if path.suffix:
            tokens.add(_normalize_identifier(rel[: -len(path.suffix)]))
        if platform == "sigma" and isinstance(raw, dict):
            if raw.get("id"):
                tokens.add(_normalize_identifier(raw["id"]))
        elif platform == "elastic" and isinstance(raw, list):
            for obj in raw:
                if not isinstance(obj, dict):
                    continue
                attrs = obj.get("attributes") if isinstance(obj.get("attributes"), dict) else {}
                for key in ("rule_id", "id"):
                    if obj.get(key):
                        tokens.add(_normalize_identifier(obj[key]))
                    if attrs.get(key):
                        tokens.add(_normalize_identifier(attrs[key]))
        elif isinstance(raw, dict):
            for key in ("id", "rule_id", "name"):
                if isinstance(raw.get(key), str) and raw[key].strip():
                    tokens.add(_normalize_identifier(raw[key]))

        catalog.add(
            RuleEntry(
                path=rel,
                platform=platform,
                title=title,
                techniques=techniques,
                direct_index=tuple(sorted(tokens)),
                declared=declared,
            )
        )
    catalog.issues.sort(key=lambda item: (item.get("file", ""), item.get("location", ""), item.get("reason", "")))
    return catalog


# ---------------------------------------------------------------------------
# Feedback records and adapters
# ---------------------------------------------------------------------------
@dataclass
class FeedbackRecord:
    tokens: list[str] = field(default_factory=list)
    techniques: list[str] = field(default_factory=list)
    verdict: str = VERDICT_IGNORE
    source: str = "manual"
    alert_id: str | None = None
    observed_at: str | None = None
    origin: str = ""
    order: int = 0


def _issue(file: str, location: str, reason: str, identifier: Any = None) -> dict[str, Any]:
    item: dict[str, Any] = {"file": file, "location": location, "reason": reason}
    if identifier is not None:
        item["identifier"] = str(identifier)
    return item


def _rule_tokens_from_tags(tags: Sequence[str]) -> list[str]:
    tokens: list[str] = []
    for tag in tags:
        lowered = tag.strip().lower()
        for prefix in RULE_TAG_PREFIXES:
            if lowered.startswith(prefix):
                value = tag.strip()[len(prefix):].strip()
                if value:
                    tokens.append(value)
                break
    return tokens


def _techniques_from_tags(tags: Sequence[str]) -> list[str]:
    techniques: set[str] = set()
    for tag in tags:
        cleaned = tag.strip()
        lowered = cleaned.lower()
        if lowered.startswith(
            ("mitre:", "mitre ", "attack.", "attack:", "technique:", "technique ")
        ) or TECHNIQUE_RE.fullmatch(cleaned):
            techniques.update(techniques_in(cleaned))
    return sorted(techniques)


def _first_text(*values: Any) -> str | None:
    for value in values:
        if value is None or isinstance(value, (dict, list, tuple, set)):
            continue
        text = str(value).strip()
        if text:
            return text
    return None


def _unique(values: Iterable[Any]) -> list[str]:
    seen: set[str] = set()
    out: list[str] = []
    for value in values:
        if value is None:
            continue
        text = str(value).strip()
        if not text:
            continue
        key = text.casefold()
        if key not in seen:
            seen.add(key)
            out.append(text)
    return out


def _extract_alert_tokens(alert: Mapping[str, Any]) -> tuple[list[str], list[str]]:
    """Return (direct rule tokens, techniques) from a ThreatDock-style alert."""
    tokens: list[str] = []
    techniques: list[str] = []
    for key in ("rule_id", "ruleId", "detection_rule_id", "detection_rule", "rule_path", "rule"):
        value = alert.get(key)
        if isinstance(value, (list, tuple)):
            tokens.extend(str(item) for item in value if item)
        elif value:
            tokens.append(str(value))
    for key in ("techniques", "mitre", "attack"):
        value = alert.get(key)
        if value:
            techniques.extend(techniques_in(value))
    tags = parse_tags(alert.get("tags"))
    tokens.extend(_rule_tokens_from_tags(tags))
    techniques.extend(_techniques_from_tags(tags))
    tokens.extend(_unique([alert.get("externalId"), alert.get("external_id"), alert.get("title")]))
    return _unique(tokens), sorted(set(techniques))


def _load_threatdock_alerts(data: Any, filename: str, issues: list[dict[str, Any]]) -> list[FeedbackRecord]:
    """Adapt ThreatDock ``GET /api/alerts/export?format=json`` rows."""
    if isinstance(data, dict):
        if "findings" in data:
            return _load_security_findings(data, filename, issues)
        if "alerts" in data:
            data = data["alerts"]
        elif "data" in data:
            data = data["data"]
    if not isinstance(data, list):
        issues.append(_issue(filename, "root", "expected a JSON array of alerts"))
        return []

    records: list[FeedbackRecord] = []
    for index, alert in enumerate(data):
        location = f"row[{index}]"
        if not isinstance(alert, dict):
            issues.append(_issue(filename, location, "alert is not a JSON object"))
            continue
        status = _first_text(alert.get("status"))
        verdict = THREATDOCK_STATUS_TO_VERDICT.get((status or "").strip().lower())
        if verdict is None:
            # Untriaged / unknown statuses are not feedback yet.
            continue
        tokens, techniques = _extract_alert_tokens(alert)
        alert_id = _first_text(alert.get("externalId"), alert.get("external_id"), alert.get("id"))
        observed = _first_text(
            alert.get("updated_at"), alert.get("updatedAt"), alert.get("date"), alert.get("created_at")
        )
        observed_at = parse_timestamp(observed)
        if observed and observed_at is None:
            issues.append(_issue(filename, location, "unparseable timestamp", observed))
        records.append(
            FeedbackRecord(
                tokens=tokens,
                techniques=techniques,
                verdict=verdict,
                source="threatdock",
                alert_id=alert_id,
                observed_at=observed_at,
                origin=f"{filename}#{location}",
            )
        )
    return records


def _load_security_findings(
    bundle: Mapping[str, Any], filename: str, issues: list[dict[str, Any]]
) -> list[FeedbackRecord]:
    """Adapt the default ThreatDock ``security-findings`` v0.1 export."""
    findings = bundle.get("findings")
    if not isinstance(findings, list):
        issues.append(_issue(filename, "findings", "expected a list of findings"))
        return []
    records: list[FeedbackRecord] = []
    for index, finding in enumerate(findings):
        location = f"findings[{index}]"
        if not isinstance(finding, dict):
            issues.append(_issue(filename, location, "finding is not a JSON object"))
            continue
        status = str(finding.get("status") or "").strip().lower()
        verdict = THREATDOCK_STATUS_TO_VERDICT.get(status)
        if verdict is None:
            continue
        identifiers = finding.get("identifiers") if isinstance(finding.get("identifiers"), dict) else {}
        attributes = finding.get("attributes") if isinstance(finding.get("attributes"), dict) else {}
        tokens: list[str] = []
        for key in ("rule_id", "ruleId", "detection_rule_id", "detection_rule", "rule_path", "rule"):
            for source in (identifiers, attributes):
                value = source.get(key)
                if isinstance(value, (list, tuple)):
                    tokens.extend(str(item) for item in value if item)
                elif value:
                    tokens.append(str(value))
        tags = parse_tags(attributes.get("tags"))
        tokens.extend(_rule_tokens_from_tags(tags))
        techniques = _techniques_from_tags(tags)
        for key in ("techniques", "mitre"):
            if attributes.get(key):
                techniques.extend(techniques_in(attributes[key]))
        tokens.extend(
            _unique(
                [
                    identifiers.get("alert_id"),
                    attributes.get("external_id"),
                    attributes.get("alert_id"),
                    finding.get("title"),
                ]
            )
        )
        alert_id = _first_text(
            identifiers.get("alert_id"), attributes.get("alert_id"), attributes.get("external_id"), finding.get("id")
        )
        observed = _first_text(finding.get("updated_at"), finding.get("created_at"), attributes.get("updated_at"))
        observed_at = parse_timestamp(observed)
        if observed and observed_at is None:
            issues.append(_issue(filename, location, "unparseable timestamp", observed))
        records.append(
            FeedbackRecord(
                tokens=_unique(tokens),
                techniques=sorted(set(techniques)),
                verdict=verdict,
                source="threatdock",
                alert_id=alert_id,
                observed_at=observed_at,
                origin=f"{filename}#{location}",
            )
        )
    return records


def _load_threatdock_csv(text: str, filename: str) -> list[FeedbackRecord]:
    reader = csv.DictReader(io.StringIO(text))
    if not reader.fieldnames:
        return []
    records: list[FeedbackRecord] = []
    for index, row in enumerate(reader):
        status = str(row.get("status") or "").strip().lower()
        verdict = THREATDOCK_STATUS_TO_VERDICT.get(status)
        if verdict is None:
            continue
        tags = parse_tags(row.get("tags"))
        tokens = _rule_tokens_from_tags(tags)
        for key in ("rule_id", "ruleId", "detection_rule_id", "detection_rule", "rule_path", "rule"):
            if row.get(key):
                tokens.append(row[key])
        tokens.extend(_unique([row.get("externalId"), row.get("title")]))
        observed_at = parse_timestamp(_first_text(row.get("updated_at"), row.get("date")))
        records.append(
            FeedbackRecord(
                tokens=_unique(tokens),
                techniques=_techniques_from_tags(tags),
                verdict=verdict,
                source="threatdock",
                alert_id=_first_text(row.get("externalId"), row.get("id")),
                observed_at=observed_at,
                origin=f"{filename}#row[{index}]",
            )
        )
    return records


def _load_golekthreat(data: Any, filename: str, issues: list[dict[str, Any]]) -> list[FeedbackRecord]:
    """Adapt GolekThreat ``GET /sessions`` hunt session exports."""
    if isinstance(data, dict):
        if "sessions" in data:
            data = data["sessions"]
        elif "findings" in data:
            # A security-findings bundle exported by a hunt workflow still carries
            # session metadata in attributes; handle it like ThreatDock findings.
            return _load_security_findings(data, filename, issues)
    if not isinstance(data, list):
        issues.append(_issue(filename, "root", "expected a JSON array of hunt sessions"))
        return []

    records: list[FeedbackRecord] = []
    for index, session in enumerate(data):
        location = f"sessions[{index}]"
        if not isinstance(session, dict):
            issues.append(_issue(filename, location, "session is not a JSON object"))
            continue
        playbook = session.get("playbook") if isinstance(session.get("playbook"), dict) else {}
        tokens: list[str] = []
        for key in ("rule_id", "ruleId", "detection_rule_id", "detection_rule", "rule_path", "rule"):
            for source in (session, playbook):
                value = source.get(key)
                if isinstance(value, (list, tuple)):
                    tokens.extend(str(item) for item in value if item)
                elif value:
                    tokens.append(str(value))
        slug = _first_text(playbook.get("slug"), session.get("playbook_slug"))
        title = _first_text(playbook.get("title"), session.get("playbook_title"))
        if slug:
            tokens.append(slug)
            if slug.lower().startswith("dr-"):
                tokens.append(slug[3:])
        if title:
            tokens.append(title)
        techniques: set[str] = set()
        for key in ("technique_id", "technique", "techniques"):
            for source in (playbook, session):
                if source.get(key):
                    techniques.update(techniques_in(source[key]))
        tags = parse_tags(playbook.get("tags")) + parse_tags(session.get("tags"))
        tokens.extend(_rule_tokens_from_tags(tags))
        techniques.update(_techniques_from_tags(tags))

        observed_at = parse_timestamp(
            _first_text(session.get("completed_at"), session.get("updated_at"), session.get("started_at"))
        )
        steps = session.get("steps") if isinstance(session.get("steps"), list) else []
        produced = False
        for step_index, step in enumerate(steps):
            if not isinstance(step, dict):
                continue
            status = str(step.get("status") or "").strip().lower()
            verdict = GOLEKTHREAT_STATUS_TO_VERDICT.get(status)
            if verdict is None:
                continue
            step_id = _first_text(step.get("id"), step.get("position"), str(step_index))
            alert_id = f"golekthreat:session:{session.get('id', index)}:step:{step_id}"
            records.append(
                FeedbackRecord(
                    tokens=_unique(tokens),
                    techniques=sorted(techniques),
                    verdict=verdict,
                    source="golekthreat",
                    alert_id=alert_id,
                    observed_at=observed_at,
                    origin=f"{filename}#{location}.steps[{step_index}]",
                )
            )
            produced = True
        if not produced:
            # Some exports only carry a session-level outcome.
            status = str(session.get("outcome") or session.get("verdict") or "").strip().lower()
            verdict = GOLEKTHREAT_STATUS_TO_VERDICT.get(status)
            if verdict is not None:
                records.append(
                    FeedbackRecord(
                        tokens=_unique(tokens),
                        techniques=sorted(techniques),
                        verdict=verdict,
                        source="golekthreat",
                        alert_id=f"golekthreat:session:{session.get('id', index)}",
                        observed_at=observed_at,
                        origin=f"{filename}#{location}",
                    )
                )
    return records


def _load_normalized(
    records_data: Any, filename: str, issues: list[dict[str, Any]]
) -> list[FeedbackRecord]:
    """Load canonical JSONL / JSON feedback records."""
    if isinstance(records_data, dict) and "records" in records_data:
        records_data = records_data["records"]
    if isinstance(records_data, dict):
        records_data = [records_data]
    if not isinstance(records_data, list):
        issues.append(_issue(filename, "root", "expected a list of feedback records"))
        return []

    records: list[FeedbackRecord] = []
    for index, item in enumerate(records_data):
        location = f"record[{index}]"
        if not isinstance(item, dict):
            issues.append(_issue(filename, location, "feedback record is not a JSON object"))
            continue
        verdict = normalize_verdict(
            item.get("verdict", item.get("label", item.get("classification")))
        )
        if verdict is None:
            issues.append(_issue(filename, location, "missing or invalid verdict", item.get("verdict")))
            continue
        tokens: list[str] = []
        for key in ("rule", "rule_id", "ruleId", "rule_path", "rulePath", "detection_rule", "detection_rule_id"):
            value = item.get(key)
            if isinstance(value, (list, tuple)):
                tokens.extend(str(part) for part in value if part)
            elif value:
                tokens.append(str(value))
        techniques = techniques_in(item.get("techniques", item.get("technique")))
        observed = _first_text(
            item.get("observed_at"), item.get("observedAt"), item.get("timestamp"), item.get("last_validated")
        )
        observed_at = parse_timestamp(observed)
        if observed and observed_at is None:
            issues.append(_issue(filename, location, "unparseable timestamp", observed))
        records.append(
            FeedbackRecord(
                tokens=_unique(tokens),
                techniques=techniques,
                verdict=verdict,
                source=_first_text(item.get("source"), item.get("tool")) or "manual",
                alert_id=_first_text(item.get("alert_id"), item.get("alertId"), item.get("id")),
                observed_at=observed_at,
                origin=f"{filename}#{location}",
            )
        )
    return records


def _detect_adapter(path: Path, data: Any) -> str:
    suffix = path.suffix.lower()
    if suffix == ".csv":
        return "threatdock"
    if isinstance(data, dict):
        if "findings" in data:
            return "threatdock"
        if "sessions" in data:
            return "golekthreat"
        if "alerts" in data:
            return "threatdock"
        if "records" in data:
            return "normalized"
        if "playbook" in data or "steps" in data:
            return "golekthreat"
        if "verdict" in data or "label" in data:
            return "normalized"
    if isinstance(data, list) and data:
        first = data[0]
        if isinstance(first, dict):
            if "playbook" in first or ("steps" in first and "status" in first):
                return "golekthreat"
            if "verdict" in first or "label" in first or "classification" in first:
                return "normalized"
            if "status" in first and ("externalId" in first or "title" in first):
                return "threatdock"
    return "normalized"


def load_feedback_file(
    path: Path | str, adapter: str = "auto"
) -> tuple[list[FeedbackRecord], list[dict[str, Any]]]:
    """Parse one feedback file into normalised records and issues."""
    file_path = Path(path)
    filename = file_path.name
    issues: list[dict[str, Any]] = []
    if not file_path.exists():
        issues.append(_issue(filename, "file", "file not found"))
        return [], issues
    text = file_path.read_text(encoding="utf-8", errors="replace")
    suffix = file_path.suffix.lower()

    if adapter == "auto" and suffix == ".csv":
        return _load_threatdock_csv(text, filename), issues

    if suffix == ".jsonl":
        items: list[Any] = []
        for line_no, line in enumerate(text.splitlines(), start=1):
            if not line.strip():
                continue
            try:
                items.append(json.loads(line))
            except json.JSONDecodeError:
                issues.append(_issue(filename, f"line {line_no}", "invalid JSON line"))
        data: Any = items
    else:
        try:
            data = json.loads(text)
        except json.JSONDecodeError as exc:
            issues.append(_issue(filename, "root", f"invalid JSON: {exc.msg}"))
            return [], issues

    chosen = adapter if adapter != "auto" else _detect_adapter(file_path, data)
    if chosen == "threatdock":
        if suffix == ".csv":
            return _load_threatdock_csv(text, filename), issues
        return _load_threatdock_alerts(data, filename, issues), issues
    if chosen == "golekthreat":
        return _load_golekthreat(data, filename, issues), issues
    if chosen == "normalized":
        return _load_normalized(data, filename, issues), issues
    issues.append(_issue(filename, "adapter", f"unknown adapter: {chosen}"))
    return [], issues


def discover_feedback_files(feedback_dir: Path | str) -> list[Path]:
    """Return feedback files in deterministic order, skipping docs/hidden files."""
    directory = Path(feedback_dir)
    if not directory.is_dir():
        return []
    out: list[Path] = []
    for path in sorted(directory.iterdir()):
        if not path.is_file():
            continue
        if path.name.startswith((".", "_")) or path.name.lower().startswith("readme"):
            continue
        if path.suffix.lower() in {".jsonl", ".json", ".csv"}:
            out.append(path)
    return out


# ---------------------------------------------------------------------------
# Scoring
# ---------------------------------------------------------------------------
def _rating(score: float | None, sample_sufficient: bool) -> str:
    if score is None:
        return "no_data"
    if not sample_sufficient:
        return "insufficient_data"
    if score >= 0.8:
        return "excellent"
    if score >= 0.5:
        return "acceptable"
    if score >= 0.3:
        return "poor"
    return "critical"


def aggregate(
    catalog: Catalog,
    records: Sequence[FeedbackRecord],
    *,
    min_sample_size: int = DEFAULT_MIN_SAMPLE_SIZE,
    window_days: int = DEFAULT_WINDOW_DAYS,
    as_of: str | None = None,
    allow_technique_fallback: bool = True,
) -> dict[str, Any]:
    """Resolve feedback to rules and compute deterministic effectiveness data."""
    issues: list[dict[str, Any]] = []
    unresolved: list[dict[str, Any]] = []
    events: list[dict[str, Any]] = []
    ignored = 0
    unresolved_count = 0

    for record in records:
        if record.verdict == VERDICT_IGNORE:
            ignored += 1
            continue
        resolved: list[tuple[str, str]] = []
        ambiguous: list[str] = []
        for token in record.tokens:
            paths, reason = catalog.resolve_direct(token)
            if paths:
                resolved = [(path, "direct") for path in paths]
                break
            if reason == "ambiguous":
                ambiguous.append(token)
        if not resolved and allow_technique_fallback and record.techniques:
            technique_paths = catalog.rules_for_techniques(record.techniques)
            resolved = [(path, "technique") for path in technique_paths]

        if not resolved:
            for token in ambiguous:
                issues.append(
                    {
                        "file": record.origin,
                        "location": "resolution",
                        "reason": "ambiguous rule reference",
                        "identifier": token,
                    }
                )
            unresolved_count += 1
            unresolved.append(
                {
                    "origin": record.origin,
                    "source": record.source,
                    "verdict": record.verdict,
                    "tokens": list(record.tokens),
                    "techniques": list(record.techniques),
                    "reason": "no rule matched explicit identifiers or techniques",
                }
            )
            continue

        for path, attribution in resolved:
            events.append(
                {
                    "rule": path,
                    "verdict": record.verdict,
                    "source": record.source,
                    "alert_id": record.alert_id,
                    "observed_at": record.observed_at,
                    "attribution": attribution,
                    "origin": record.origin,
                }
            )

    # Deduplicate: one alert/re-triage event per (source, alert_id, rule). A later
    # observation supersedes an earlier verdict for the same alert.
    deduped: dict[tuple[str, str, str], dict[str, Any]] = {}
    superseded = 0
    for event in events:
        if event["alert_id"]:
            key = (event["source"], str(event["alert_id"]), event["rule"])
        else:
            key = (event["source"], f"{event['origin']}:{event['verdict']}", event["rule"])
        previous = deduped.get(key)
        if previous is None:
            deduped[key] = event
            continue
        # Any duplicate (same source + alert + rule) collapses to one event; the
        # later observation wins when both carry timestamps.
        superseded += 1
        previous_time = previous.get("observed_at") or ""
        current_time = event.get("observed_at") or ""
        if current_time >= previous_time:
            deduped[key] = event
    events = list(deduped.values())

    # Deterministic window: ends at --as-of, else at the latest observation.
    as_of_iso = parse_timestamp(as_of) if as_of else None
    if as_of and as_of_iso is None:
        issues.append({"file": "", "location": "as_of", "reason": "unparseable --as-of", "identifier": str(as_of)})
    if as_of_iso is None:
        observed = [record.observed_at for record in records if record.observed_at]
        as_of_iso = max(observed) if observed else None

    window_start: str | None = None
    if as_of_iso and window_days > 0:
        end_dt = datetime.fromisoformat(as_of_iso.replace("Z", "+00:00"))
        window_start = (end_dt - timedelta(days=window_days)).strftime("%Y-%m-%dT%H:%M:%SZ")

    in_window: list[dict[str, Any]] = []
    out_of_window = 0
    undated = 0
    for event in events:
        observed = event["observed_at"]
        if observed is None:
            undated += 1
            in_window.append(event)
            continue
        if as_of_iso and observed > as_of_iso:
            out_of_window += 1
            continue
        if window_start and observed < window_start:
            out_of_window += 1
            continue
        in_window.append(event)

    per_rule: dict[str, dict[str, Any]] = {}
    for event in in_window:
        entry = per_rule.setdefault(
            event["rule"],
            {
                "tp": 0,
                "fp": 0,
                "sources": set(),
                "direct": 0,
                "technique": 0,
                "last_validated": None,
            },
        )
        if event["verdict"] == VERDICT_TP:
            entry["tp"] += 1
        elif event["verdict"] == VERDICT_FP:
            entry["fp"] += 1
        entry["sources"].add(event["source"])
        entry[event["attribution"]] += 1
        if event["observed_at"] and (
            entry["last_validated"] is None or event["observed_at"] > entry["last_validated"]
        ):
            entry["last_validated"] = event["observed_at"]

    rules_out: list[dict[str, Any]] = []
    by_rating: dict[str, int] = {
        "excellent": 0,
        "acceptable": 0,
        "poor": 0,
        "critical": 0,
        "insufficient_data": 0,
    }
    for path in sorted(per_rule):
        stats = per_rule[path]
        rule = catalog.rule(path)
        tp = stats["tp"]
        fp = stats["fp"]
        alerts = tp + fp
        if alerts == 0:
            continue
        tp_rate = tp / alerts
        fp_rate = fp / alerts
        volume_weight = min(1.0, alerts / min_sample_size) if min_sample_size > 0 else 1.0
        effectiveness = tp_rate * volume_weight
        sample_sufficient = alerts >= min_sample_size
        rating = _rating(effectiveness, sample_sufficient)
        if rating in by_rating:
            by_rating[rating] += 1
        rules_out.append(
            {
                "rule": path,
                "platform": rule.platform if rule else "unknown",
                "title": rule.title if rule else path,
                "techniques": list(rule.techniques) if rule else [],
                "tp": tp,
                "fp": fp,
                "alerts": alerts,
                "tp_rate": round(tp_rate, 4),
                "fp_rate": round(fp_rate, 4),
                "volume_weight": round(volume_weight, 4),
                "effectiveness": round(effectiveness, 4),
                "sample_sufficient": sample_sufficient,
                "rating": rating,
                "last_validated": stats["last_validated"],
                "sources": sorted(stats["sources"]),
                "attribution": {"direct": stats["direct"], "technique": stats["technique"]},
            }
        )

    declared_out: list[dict[str, Any]] = []
    for rule in sorted(catalog.rules, key=lambda item: item.path):
        if not rule.declared:
            continue
        declared_out.append(
            {
                "rule": rule.path,
                "platform": rule.platform,
                "title": rule.title,
                **rule.declared,
            }
        )

    unresolved.sort(key=lambda item: (item["origin"], item["source"], item["verdict"], tuple(item["tokens"])))
    issues.sort(key=lambda item: (item.get("file", ""), item.get("location", ""), item.get("reason", "")))
    payload: dict[str, Any] = {
        "schema_version": SCHEMA_VERSION,
        "as_of": as_of_iso,
        "window": {"days": window_days, "start": window_start, "end": as_of_iso},
        "parameters": {
            "min_sample_size": min_sample_size,
            "window_days": window_days,
            "technique_fallback": allow_technique_fallback,
        },
        "summary": {
            "records_parsed": len(records),
            "records_scored": len(in_window),
            "tp": sum(1 for event in in_window if event["verdict"] == VERDICT_TP),
            "fp": sum(1 for event in in_window if event["verdict"] == VERDICT_FP),
            "ignored": ignored,
            "unresolved": unresolved_count,
            "superseded": superseded,
            "out_of_window": out_of_window,
            "undated": undated,
            "rules_with_feedback": len(rules_out),
            "by_rating": by_rating,
            "declared_metadata_rules": len(declared_out),
            "issues": len(issues) + len(catalog.issues),
        },
        "rules": rules_out,
        "declared": declared_out,
        "unresolved": unresolved,
        "issues": catalog.issues + issues,
    }
    return payload


# ---------------------------------------------------------------------------
# Rendering
# ---------------------------------------------------------------------------
def _rating_label(rating: str) -> str:
    return {
        "excellent": "excellent",
        "acceptable": "acceptable",
        "poor": "poor",
        "critical": "critical",
        "insufficient_data": "insufficient data",
        "no_data": "no data",
    }.get(rating, rating)


def _fmt_declared(value: Any) -> str:
    if value is None:
        return "—"
    if isinstance(value, float):
        return f"{value:.2f}"
    return str(value)


def render_markdown(payload: Mapping[str, Any]) -> str:
    summary = payload["summary"]
    window = payload["window"]
    lines: list[str] = []
    lines.append("# Rule Effectiveness Report")
    lines.append("")
    lines.append(
        "> Auto-generated by `python -m detection_rules effectiveness`. "
        "**Do not edit manually.**"
    )
    lines.append("")
    lines.append(
        "Feedback is collected from SOC triage tools, resolved to repository rules, "
        "and scored with the formula in [`effectiveness-scoring.md`](effectiveness-scoring.md)."
    )
    lines.append("")
    lines.append("## Summary")
    lines.append("")
    lines.append(f"- Feedback records parsed        : **{summary['records_parsed']}**")
    lines.append(f"- Feedback records scored        : **{summary['records_scored']}** "
                 f"(TP={summary['tp']}, FP={summary['fp']})")
    lines.append(f"- Ignored verdicts               : **{summary['ignored']}**")
    lines.append(f"- Unresolved records             : **{summary['unresolved']}**")
    lines.append(f"- Superseded duplicates          : **{summary['superseded']}**")
    lines.append(f"- Outside scoring window         : **{summary['out_of_window']}**")
    lines.append(f"- Rules with feedback            : **{summary['rules_with_feedback']}**")
    lines.append(f"- Rules with declared metadata   : **{summary['declared_metadata_rules']}**")
    if window.get("end"):
        window_text = f"last {window['days']} days ending {window['end']}" if window["days"] > 0 else "all time"
        lines.append(f"- Scoring window                 : {window_text}")
    else:
        lines.append("- Scoring window                 : n/a (no dated feedback)")
    lines.append("")
    if summary["rules_with_feedback"] == 0:
        lines.append(
            "No feedback has been ingested yet. Add normalised JSONL or ThreatDock / "
            "GolekThreat exports under `effectiveness/feedback/` and re-run the command. "
            "See [`effectiveness-scoring.md`](effectiveness-scoring.md) for the input contract."
        )
        lines.append("")
    lines.append("## Rules with feedback")
    lines.append("")
    if payload["rules"]:
        lines.append("| Rule | TP | FP | TP rate | FP rate | Score | Sample | Rating | Last validated |")
        lines.append("|---|---:|---:|---:|---:|---:|---|---|---|")
        for item in payload["rules"]:
            sample = "sufficient" if item["sample_sufficient"] else "low"
            last = item["last_validated"] or "n/a"
            lines.append(
                f"| `{item['rule']}` | {item['tp']} | {item['fp']} | {item['tp_rate']:.2f} | "
                f"{item['fp_rate']:.2f} | {item['effectiveness']:.2f} | {sample} | "
                f"{_rating_label(item['rating'])} | {last} |"
            )
        lines.append("")
    else:
        lines.append("_No rules have feedback yet._")
        lines.append("")

    lines.append("## Declared metadata in rule files")
    lines.append("")
    if payload["declared"]:
        lines.append("| Rule | Effectiveness | FP rate | TP rate | Last tuned | Last validated | Alert volume |")
        lines.append("|---|---:|---:|---:|---|---|---|")
        for item in payload["declared"]:
            lines.append(
                f"| `{item['rule']}` | {_fmt_declared(item.get('effectiveness'))} | "
                f"{_fmt_declared(item.get('fp_rate'))} | {_fmt_declared(item.get('tp_rate'))} | "
                f"{_fmt_declared(item.get('last_tuned'))} | "
                f"{_fmt_declared(item.get('last_validated'))} | "
                f"{_fmt_declared(item.get('alert_volume'))} |"
            )
        lines.append("")
    else:
        lines.append("_No inline `custom.effectiveness` metadata found._")
        lines.append("")

    if payload["unresolved"]:
        lines.append("## Unresolved feedback")
        lines.append("")
        lines.append("| Origin | Source | Verdict | Identifiers | Techniques |")
        lines.append("|---|---|---|---|---|")
        for item in payload["unresolved"]:
            tokens = ", ".join(f"`{token}`" for token in item["tokens"]) or "—"
            techniques = ", ".join(f"`{tech}`" for tech in item["techniques"]) or "—"
            lines.append(
                f"| {item['origin']} | {item['source']} | {item['verdict']} | {tokens} | {techniques} |"
            )
        lines.append("")

    if payload["issues"]:
        lines.append("## Issues")
        lines.append("")
        lines.append("| File | Location | Reason | Identifier |")
        lines.append("|---|---|---|---|")
        for item in payload["issues"]:
            lines.append(
                f"| {item.get('file', '')} | {item.get('location', '')} | "
                f"{item.get('reason', '')} | {item.get('identifier', '—')} |"
            )
        lines.append("")

    lines.append("## Refresh")
    lines.append("")
    lines.append("```bash")
    lines.append("PYTHONPATH=scripts python3 -m detection_rules effectiveness")
    lines.append("# CI / pre-commit: fail when the committed report is stale or feedback is unresolved")
    lines.append("PYTHONPATH=scripts python3 -m detection_rules effectiveness --check --strict")
    lines.append("```")
    lines.append("")
    return "\n".join(lines)


def render_json(payload: Mapping[str, Any]) -> str:
    return json.dumps(payload, indent=2, ensure_ascii=False) + "\n"

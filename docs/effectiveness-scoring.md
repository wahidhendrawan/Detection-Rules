# Rule Effectiveness Scoring

## Overview

Every detection rule can receive an **effectiveness score** on a 0–1 scale
representing how reliably it produces true-positive alerts in production. A
score of `1.0` means every alert was confirmed malicious; `0.0` means every
alert was a false positive.

The pipeline is implemented by the `effectiveness` command:

```bash
# Recalculate effectiveness.json + docs/effectiveness-report.md from effectiveness/feedback/
PYTHONPATH=scripts python3 -m detection_rules effectiveness

# Verify the committed report is current and every reference resolves (used in CI)
PYTHONPATH=scripts python3 -m detection_rules effectiveness --check --strict
```

Input files live in [`effectiveness/feedback/`](../effectiveness/README.md);
synthetic examples used by the tests live in `effectiveness/examples/`.

## Quick start

1. Export triage decisions from ThreatDock and/or GolekThreat (or write
   normalised JSONL by hand).
2. Drop the files into `effectiveness/feedback/`.
3. Run `python -m detection_rules effectiveness`.
4. Review `effectiveness.json` and `docs/effectiveness-report.md`, then commit
   both together with the feedback files.

## Input formats

The command auto-detects the format of every `*.jsonl`, `*.json`, and `*.csv`
file (use `--adapter` to force one). Files starting with `_` or `.` and
`README*` are ignored.

### 1. Normalised JSONL (recommended for scripts and manual labels)

Each line is one triage decision:

```json
{"schema_version":"0.1","rule":"sigma/windows/win_shadow_copies_deletion.yml","verdict":"tp","source":"manual","alert_id":"manual-0001","observed_at":"2026-11-18T09:12:00Z"}
{"schema_version":"0.1","rule":"9ad69c92-652b-4d0a-96ea-46dd429a8979","verdict":"fp","source":"manual","alert_id":"manual-0002","observed_at":"2026-11-19T14:05:00Z"}
```

| Field | Required | Description |
|---|---|---|
| `rule` (or `rule_id`, `rule_path`, `detection_rule`, `detection_rule_id`) | yes | Rule path, Sigma UUID, Elastic `rule_id`, unique title, or filename (see [Rule resolution](#rule-resolution)). |
| `verdict` (or `label`, `classification`) | yes | `tp`, `fp`, or `ignore` (aliases: `true_positive`, `false_positive`, `unknown`, `accepted`). |
| `observed_at` (or `timestamp`, `date`) | recommended | RFC 3339 or `YYYY-MM-DD`. Undated records are always counted and ignored by the window filter. |
| `source` (or `tool`) | no | Defaults to `manual`; becomes `threatdock` / `golekthreat` when using an adapter. |
| `alert_id` (or `id`) | recommended | Used to deduplicate re-triage of the same alert. |
| `technique` / `techniques` | no | MITRE technique fallback when no direct rule token matches. |

A JSON array (or `{"records": [...]}`) is accepted as well as JSONL.

### 2. ThreatDock alert exports

ThreatDock's `GET /api/alerts/export` supports three formats and all three can
be ingested:

```bash
# Raw alert rows (JSON)
curl -s -H "Authorization: Bearer $THREATDOCK_TOKEN" \
  "http://localhost:5002/api/alerts/export?format=json&limit=5000" \
  > effectiveness/feedback/threatdock-alerts.json

# Raw alert rows (CSV) — tags are not included in CSV, so prefer JSON
curl -s -H "Authorization: Bearer $THREATDOCK_TOKEN" \
  "http://localhost:5002/api/alerts/export?format=csv&limit=5000" \
  > effectiveness/feedback/threatdock-alerts.csv

# Standard security-findings v0.1 bundle (the default export format)
curl -s -H "Authorization: Bearer $THREATDOCK_TOKEN" \
  "http://localhost:5002/api/alerts/export?limit=5000" \
  > effectiveness/feedback/threatdock-findings.json
```

Status mapping:

| ThreatDock status / finding status | Verdict |
|---|---|
| `Resolved` / `resolved` | `tp` |
| `False Positive` / `false_positive` | `fp` |
| `Accepted Risk` / `accepted` | `ignore` (real alert, risk accepted — not a detection-quality signal) |
| `Open`, `In Progress`, `triaged`, `in_progress` | skipped (not triaged yet) |

**Attributing an alert to a rule.** The adapter resolves, in order:

1. explicit fields `rule_id`, `ruleId`, `detection_rule_id`, `detection_rule`,
   `rule_path`, `rule` (also inside `identifiers` / `attributes` for a
   security-findings bundle);
2. tags with a rule prefix: `rule:sigma/windows/foo.yml`,
   `rule_id:<uuid>`, `rule_path:<path>`, `detection_rule:<id>`;
3. `externalId` (if it happens to contain a rule identifier);
4. the alert `title` (exact, case-insensitive match against a rule title);
5. MITRE technique tags (`attack.t1059.001`, `mitre:T1059.001`) as a fallback.

When forwarding Detection-Rules alerts into ThreatDock, store the rule path or
ID in a `rule:<id>` tag (or `identifiers.rule_id`) so attribution is exact.
Title matching is convenient but only resolves when the rule title is unique.

### 3. GolekThreat hunt sessions

GolekThreat hunts are playbook/technique based. Export sessions from the API:

```bash
curl -s -H "Authorization: Bearer $GOLEK_API_TOKEN" \
  "http://localhost:3000/api/sessions" \
  > effectiveness/feedback/golekthreat-sessions.json
```

Only playbooks synced from this repository (`scripts/sync_detection_rules.py`
in GolekThreat) carry the `dr-<sigma uuid>` slug, which the adapter resolves
directly to the Sigma rule. Other sessions fall back to the playbook title and
then to the playbook's `technique_id`.

Per-step outcome mapping:

| GolekThreat step status | Verdict |
|---|---|
| `evidence_found` | `tp` |
| `false_positive` | `fp` |
| `no_finding`, `pending`, `running` | `ignore` / skipped |

A session-level `outcome` / `verdict` is used when an export has no step
statuses. Each step becomes its own feedback event
(`golekthreat:session:<id>:step:<id>`), so re-exporting a session does not
double-count it.

## Rule resolution

The rule catalogue is built from the repository on every run (`iter_rules()`),
so feedback is always validated against the current rule files. A token is
matched against, in order: relative path (`sigma/windows/foo.yml`), path without
extension, platform-relative path, file name / stem, Sigma UUID, Elastic
`rule_id` or saved-object ID, and rule title. Matches are case-insensitive.

- A token shared by several rules (for example a bare stem used on multiple
  platforms) is reported as **ambiguous** rather than guessed.
- A token that matches nothing is reported as **unresolved**.
- Technique-only fallback expands a parent technique (`T1059`) to rules tagged
  with its sub-techniques (`T1059.001`), mirroring ATT&CK semantics. Disable it
  with `--no-technique-fallback`.

`--strict` exits non-zero on unresolved/ambiguous references, malformed input,
or malformed declared metadata. `--check` implies `--strict` and additionally
verifies that the committed JSON/Markdown artifacts match a fresh run.

## Scoring formula

```text
alerts        = tp + fp
tp_rate       = tp / alerts
fp_rate       = fp / alerts
volume_weight = min(1.0, alerts / minimum_sample_size)
effectiveness = tp_rate * volume_weight
```

- `tp` = true-positive labels inside the scoring window
- `fp` = false-positive labels inside the scoring window
- `minimum_sample_size` defaults to **20** alerts (`--min-sample-size`)
- `volume_weight` prevents one or two alerts from producing a confident score

The scoring window defaults to the **30 days ending at the latest feedback
observation** (`--window-days`, `--as-of`). Anchoring the window to the data
instead of "now" keeps local and CI runs deterministic. Use `--window-days 0`
to include all dated feedback, or pass `--as-of` to pin the end explicitly.

Records with the same `(source, alert_id, rule)` are deduplicated; a later
triage observation supersedes an earlier one, so re-triaging an alert is safe.

### Rating

| Rating | Condition | Meaning | Action |
|---|---|---|---|
| `excellent` | `effectiveness >= 0.8`, sufficient sample | Reliable | No action needed |
| `acceptable` | `0.5 <= effectiveness < 0.8`, sufficient sample | Works, some noise | Monitor, consider tuning |
| `poor` | `0.3 <= effectiveness < 0.5`, sufficient sample | Noisy | Schedule tuning |
| `critical` | `effectiveness < 0.3`, sufficient sample | Unreliable | Disable or rewrite |
| `insufficient_data` | fewer than `minimum_sample_size` alerts | Too little signal to judge | Keep monitoring; the raw score is still reported |

`insufficient_data` still exposes the raw score, `tp_rate`, `fp_rate`, and
`volume_weight`, so a low-volume rule is not mislabelled as critical.

### Declared metadata

Rule files may carry a `custom` block (the five existing Sigma rules do):

```yaml
custom:
  effectiveness: 0.95
  fp_rate: 0.05
  last_tuned: 2026/04/20
  alert_volume: low
```

`effectiveness`, `fp_rate`, and `tp_rate` must be numbers in `[0, 1]`;
`last_tuned` and `last_validated` must be dates (`YYYY/MM/DD` or `YYYY-MM-DD`);
`alert_volume` is free-form (`low`/`medium`/`high`). Top-level fields are also
accepted if a rule has no `custom` block. Declared values are reported
separately from feedback-derived scores — they are analyst annotations, not
computed from the feedback ledger.

## Outputs

| File | Contents |
|---|---|
| [`effectiveness.json`](../effectiveness.json) | Machine-readable snapshot: summary, window/parameters, per-rule TP/FP/score/rating, declared metadata, unresolved records, issues. |
| [`docs/effectiveness-report.md`](effectiveness-report.md) | Human-readable report generated from the same payload. |

Both files are committed and must be regenerated when feedback or declared
metadata changes. The CI `effectiveness` job runs `--check --strict`, so a
stale report or an unknown rule reference fails the build.

## Integration with ThreatDock and GolekThreat

- **ThreatDock** is the triage surface: analysts mark alerts as `Resolved` or
  `False Positive`, and the export feeds the ledger. For exact attribution add
  `rule:<Detection-Rules path or UUID>` to the alert tags (or set
  `identifiers.rule_id` in the security-findings bundle).
- **GolekThreat** is the hunting surface: playbooks generated by its
  `scripts/sync_detection_rules.py` map 1:1 to Sigma rules via the `dr-<uuid>`
  slug; step outcomes (`evidence_found` / `false_positive`) feed the ledger.
- Both tools export per-alert/per-session records; the adapter layer here owns
  the mapping so neither tool needs to know the scoring formula.

## Limitations

- Attribution is only as precise as the identifiers in the export. A
  title-only or technique-only match can be ambiguous; `--strict` surfaces
  those instead of silently inflating a score.
- The score measures triage precision weighted by volume, not recall. A rule
  that never fires has no feedback and is not scored; pair this report with
  Atomic / fixture validation (`docs/atomic-red-team.md`, `tests/`) to cover
  detection coverage.
- ThreatDock's CSV export omits tags; use JSON or the security-findings bundle
  for exact rule attribution.
- Declared metadata in rule files is not automatically rewritten by the
  command; update it only when the score and tuning decision are confirmed.

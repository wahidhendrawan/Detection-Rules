# Effectiveness Feedback Store

This directory feeds the rule effectiveness scoring pipeline
(`python -m detection_rules effectiveness`, see
[`docs/effectiveness-scoring.md`](../docs/effectiveness-scoring.md)).

- `feedback/` — production feedback files. Drop exports or normalised JSONL
  here and run the command. Files starting with `_` or `.` and `README*` are
  ignored; `*.jsonl`, `*.json` and `*.csv` are auto-detected.
- `examples/` — synthetic sample inputs used by the unit tests and docs. They
  are **not** ingested automatically.

The generated snapshot lives at `effectiveness.json` and the human report at
`docs/effectiveness-report.md`. Both are committed and checked in CI with:

```bash
PYTHONPATH=scripts python3 -m detection_rules effectiveness --check --strict
```

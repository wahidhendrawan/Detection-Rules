# Per-SIEM Deployment Packs

`python -m detection_rules pack` bundles the repository's native rules into
versioned, checksummed packs — one per SIEM / EDR platform — so a SOC can hand
a single artifact to the team that owns that platform and verify exactly what
was shipped.

```bash
# Build all nine platform packs for a release tag
PYTHONPATH=scripts python3 -m detection_rules pack --version v1.2.0

# Build only the platforms you need
PYTHONPATH=scripts python3 -m detection_rules pack \
  --platform elastic --platform splunk --version v1.2.0 --out dist/packs

# Verify an existing build (manifests, per-file hashes, archive hashes)
PYTHONPATH=scripts python3 -m detection_rules pack --verify dist/packs
```

The command is pure filesystem work — no network access and no SIEM
credentials are required. Output is deterministic: rebuilding the same commit
and version produces byte-identical manifests, checksums, and zip archives.

## Output layout

```text
dist/packs/
├─ index.json                                  # version + per-platform summary + archive hashes
└─ <version>/
   ├─ detection-rules-<version>-<platform>.zip # archive with the same layout as the pack dir
   └─ <platform>/
      ├─ manifest.json                         # version, rule_count, techniques, per-file sha256
      ├─ SHA256SUMS                            # sha256sum -c compatible
      ├─ README.md                             # deployment hint for this platform
      └─ <platform-relative rule paths>        # e.g. windows/win_...yml, endpoint/...ndjson
```

Rule paths keep the repository's platform-relative layout, so
`sigma/windows/foo.yml` becomes `windows/foo.yml` inside the
`<platform>/` pack directory. `index.json` records:

- `version`, and `source_commit` when available (`--source-commit`, `$GITHUB_SHA`,
  or local `git rev-parse HEAD`)
- per platform: `rule_count`, `techniques_count`, `manifest` path, and the
  archive `file` / `sha256` / `bytes`

`manifest.json` records `schema_version`, `kind: "deployment-pack"`, platform
label, rule count, the sorted MITRE technique list, and a `files` list with
`path`, `sha256`, `bytes`, and `kind` (`rule` or `readme`). `SHA256SUMS` covers
the same payload files (rules + README) and can be checked directly:

```bash
cd dist/packs/v1.2.0/elastic
sha256sum -c SHA256SUMS
```

## Platforms

| Platform | Label | Native artifact | Deploy hint |
|---|---|---|---|
| `sigma` | Sigma | `.yml` | `sigma convert -t <backend> ...` |
| `elastic` | Elastic Security | `.ndjson` | Kibana saved objects / Detection Engine API; `scripts/deploy_rules.py --target elastic` |
| `splunk` | Splunk | `.spl` | Saved / correlation searches; `scripts/deploy_rules.py --target splunk` |
| `microsoft-sentinel` | Microsoft Sentinel | `.kql` | Scheduled analytics rules; `scripts/deploy_rules.py --target sentinel` |
| `wazuh` | Wazuh | `.xml` | Copy to `/var/ossec/etc/rules/` and restart `wazuh-manager` |
| `carbonblack` | VMware Carbon Black | `.json` | Import into Carbon Black EDR / Cloud |
| `falcon` | CrowdStrike Falcon | `.fql` | Falcon / LogScale scheduled searches |
| `sentinelone` | SentinelOne | `.s1ql` | Deep Visibility queries |
| `falco` | Falco | `.yaml` | Copy to `/etc/falco/rules.d/` and restart Falco |

Each pack also gets a generated `README.md` with the same hint, the version,
and verification commands.

## CI and releases

The `deployment-packs` job in `.github/workflows/validate.yml` builds every
platform pack, verifies the output, rebuilds it to confirm determinism, and
uploads the artifacts. Packs are not a release gate for tags yet; a release
job can call the same command with `--version "${TAG}"` to publish the zips

```bash
PYTHONPATH=scripts python3 -m detection_rules pack --version "$TAG" --out dist/packs
```

and attach `dist/packs/*/detection-rules-*.zip` plus `dist/packs/index.json` to
the GitHub release. The existing release bundle (`release.yml`) remains the
full, single-file snapshot; the per-SIEM packs are the smaller, targeted
artifacts.

## Verify semantics

`--verify PATH` accepts any of:

- a build output directory containing `index.json` — verifies every manifest,
  every payload file, every archive hash, and that no unexpected files were
  added;
- a version directory (`dist/packs/v1.2.0`) — verifies every platform manifest
  below it;
- a single pack directory (`.../sigma`) — verifies its `manifest.json`,
  `SHA256SUMS`, and payload files.

Verification fails on a missing/extra file, a size or sha256 mismatch in
`manifest.json` or `SHA256SUMS`, a malformed manifest, a manifest/index version
mismatch, or a tampered archive.

## Limitations

- Packs contain the **native** rules only. Sigma → Elastic/Splunk/Kusto/
  CrowdStrike translation stays in the release pipeline (`sigma-cli`) and is not
  re-run here.
- The generator does not push to a SIEM. Deployment remains an explicit step
  through the platform API, `scripts/deploy_rules.py`, or the platform console;
  the pack + manifest is the auditable input to that step.
- `--version` defaults to the package version (`detection_rules.__version__`).
  Pass the release tag explicitly in release automation.
- Archives use a fixed zip timestamp (`2020-01-01`) and fixed file mode so
  archives are reproducible; the trade-off is that file mtimes are not
  preserved.

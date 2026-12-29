# Compatibility and Support Contract (1.x)

> **Current status:** Ferrum Migration is a stable `1.x` release (see
> [README Status](../README.md#status)). This compatibility contract is in
> effect starting with `1.0.0` (which targeted Ferrum Edge `v1.0.1`); `1.1.0` targeted
> Ferrum Edge `v1.1.0`, `1.2.0` targeted Ferrum Edge `v1.2.0`, and `1.4.0` targets Ferrum Edge
> `v1.4.0` (there is no `1.3.0`).

Ferrum Migration follows [Semantic Versioning 2.0.0](https://semver.org/spec/v2.0.0.html)
(`X.Y.Z`, with `__version__` in `src/ferrum_migration/__init__.py` as the single
source of truth).

## CLI contract

The `ferrum-migrate` console script and `python -m ferrum_migration` module
entrypoint provide the following stable surface throughout `1.x`:

### Subcommands

* `ferrum-migrate convert INPUT --from PLATFORM --out DIR [OPTIONS]`
* `ferrum-migrate check INPUT --from PLATFORM [OPTIONS]`
* `ferrum-migrate platforms`

### Flags

Within `1.x`, existing flags keep their names, argument types, defaults and
meanings; minor releases may add new flags:

* Global: `--version`
* `convert` and `check`: `--from` (`kong`, `nginx`, `traefik`, `envoy`, `istio`, `tyk`),
  `--input-format` (`auto`, `yaml`, `json`, `toml`, `nginx`), `--run-mode`
  (`file`, `database`, `cp`, `dp`), `--tls-only`,
  `--kubernetes-service-discovery`,
  `--assert-traefik-input-includes-effective-controls`, `--assert-kong-trusted-ips-empty`,
  `--assert-nginx-trusted-proxies-write-bare-addresses`, `--assert-tyk-clients-connect-directly`, `--strict`,
  `--max-input-bytes`. `tyk` and `--assert-tyk-clients-connect-directly` are not in release 1.4.0: they need an
  installation from a checkout. `ferrum-migrate platforms` lists the sources your installation has.
* `convert` only: `--out`, `--force`, `--include-secrets`,
  `--resources-format` (`yaml`, `json`)
* `check` only: `--json`
* Removed/refused flag: `--allow-insecure-backend-tls` remains explicitly
  refused with exit code `2` and writes nothing.

### Exit codes

Exit codes `0` through `5` are part of the `1.x` stability contract:

| Code | Meaning |
|---|---|
| `0` | Migrated; no error-level caveats (warnings allowed unless `--strict`). |
| `1` | Unexpected internal error. Exception text is never printed. Files are written individually by atomic rename, so an internal error before the write phase writes nothing, while an unexpected failure during or after it can leave already-renamed files behind. |
| `2` | Usage error (invalid CLI arguments or scoped flag used with wrong platform). |
| `3` | Input rejected (syntax, duplicate keys, size/node/depth/alias limits, unsupported shape, value unrepresentable in `ferrum.conf` or `ferrum.env`); nothing written. |
| `4` | Output written (or printed by `check`), but review is required: error-level caveats are present (or warnings when `--strict` is set). |
| `5` | Output could not be written safely (existing files without `--force`, conflicting `resources.yaml`/`resources.json`, symlinked or non-regular target, non-private directory with `--include-secrets`, I/O error during write, or a Ferrum resource size, event or regular-expression cap exceeded). Preflight checks run before any file is written, but a mid-write I/O or rename failure can leave already-published files behind (when plaintext credentials are emitted, `.gitignore` is published before the resources file). |

### Output files

`convert` writes a fixed set of files into `--out`:

* `resources.yaml` (or `resources.json` with `--resources-format json`)
* `ferrum.conf`
* `ferrum.env` (the same settings as environment variables; environment variables override `ferrum.conf`)
* `migration-report.json`
* `migration-report.md`
* `.gitignore` (only when plaintext credentials are emitted)

## `migration-report.json` schema (`schema_version: "1"`)

Machine consumers should parse `migration-report.json` (or
`ferrum-migrate check --json`) and exit codes, not human-readable stdout or
`migration-report.md`.

Every JSON report carries `"schema_version": "1"` (`ferrum_migration.REPORT_SCHEMA_VERSION`).
Top-level keys guaranteed under schema version `"1"`:

* `schema_version` (`string`, `"1"`)
* `tool` (`string`, `"ferrum-migration"`)
* `tool_version` (`string`, `X.Y.Z`)
* `ferrum_edge_reference_commit` (`string`, 40-hex commit SHA)
* `platform` (`string`, source platform name)
* `input` (`string`, sanitized input basename or `"stdin"`)
* `summary` (`object`, containing integer counts matching emitted resources,
  `tls_only` (`boolean`), `frontend_protocols` (`string`), and `run_mode`
  (`string`))
* `counts` (`object`, `error`, `warning`, `info` integer counts)
* `severity_meaning` (`object`, human explanations for each severity)
* `next_steps` (`array<string>`)
* `caveats` (`array<object>`, each with `severity`, `code`, `source`, `message`,
  and optional `action`)

### Additive compatibility guarantee

Within `schema_version: "1"`:

* Existing keys keep their names, types and semantics.
* Minor and patch releases may **add** new top-level keys, new `summary` fields,
  new caveat `code` values, and new optional fields on caveat objects. Parsers
  should ignore unknown keys.
* **Fail-closed safety fixes are never considered breaking changes.** If a
  translation is found to silently weaken or drop a source security control, a
  minor or patch release may tighten that case from migrated or warning to a
  fail-closed refusal (exit `4`) and record the change in `CHANGELOG.md`.
* Removing or renaming existing JSON keys, changing their types, or changing
  exit-code semantics requires bumping `schema_version` and releasing a new
  major version (`2.0.0`).

## Ferrum Edge target policy

Each `ferrum-migration` release pins and validates against **one** Ferrum Edge
release, recorded in `FERRUM_EDGE_REFERENCE_COMMIT`, `ferrum-migrate --version`,
and both migration reports. CI verifies every fixture against that exact pinned
Edge binary (`ferrum-edge validate` for both YAML and JSON resources, plus the
loopback runtime acceptance suite) and against that commit's source structs and
public settings inventory.

* **Within `1.x`:** minor releases (`1.y.0`) may advance the pinned target to a
  newer Ferrum Edge `1.x` release after re-verifying all mappings, schema checks
  and loopback runtime acceptance. Patch releases (`1.y.z`) keep the same target
  Ferrum Edge release.
* **Across Edge majors:** targeting a breaking Ferrum Edge `2.0` configuration
  schema requires a new major release (`2.0.0`) of `ferrum-migration`.

## Python and platform support policy

* **Python:** `>=3.11` (tested in CI on Python 3.11, 3.12 and 3.13). Support for
  a Python minor version is never dropped in a patch release and is only dropped
  after upstream Python end-of-life, with notice in `CHANGELOG.md`.
* **Operating systems:** Linux and macOS (POSIX permissions and atomic replace
  semantics are tested in CI on both). On Linux, filename input uses `O_PATH`
  followed by `/proc/self/fd/<fd>` to prevent special-file open races; in a
  minimal chroot or container without `/proc` mounted, pass `-` to read from
  `stdin` instead.
* **Runtime dependencies:** Python standard library plus `PyYAML>=6.0.1,<7`.
  `ferrum-migrate` performs no network I/O, spawns no subprocesses, and reads
  only the single configured local input file (or `stdin`).

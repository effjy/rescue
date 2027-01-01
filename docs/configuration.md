# Rescue configuration reference

Rescue optionally loads `/etc/rescue/rescue.conf`. Use `--config PATH` or `--no-config`. Unknown sections/keys, duplicates, malformed values, and out-of-range values are rejected.

Print exact defaults:

```bash
rescue --dump-default-config
```

`rescue.conf.example` is the authoritative packaged default configuration and the command above emits those exact bytes. The default-config heading is intentionally version-agnostic; it is not a config-schema/version marker.

During installation, an existing administrator-owned `/etc/rescue/rescue.conf` is preserved. The current package defaults are always refreshed separately at `/etc/rescue/rescue.conf.defaults`; compare them explicitly after upgrades with:

```bash
diff -u /etc/rescue/rescue.conf /etc/rescue/rescue.conf.defaults
```

Missing keys in an older config retain the current in-memory defaults unless another source overrides them. Rescue does not auto-merge or rewrite administrator configuration.

## `[monitor]`

Calibration and scan/refresh intervals.

## `[observations]`

Bounded live-ring retention and structured-JSON parser bounds. Full history is handled separately by `[archive]`.

## `[reports]`

- `directory`: report and default archive root.
- `include_structured_metadata`: include selected observation metadata.
- `recent_observation_rows`: bounded recent activity.
- `priority_observation_rows`: bounded HIGH/MEDIUM/lifecycle history.
- `persistence_rows`: persistence detail limit.
- `memory_map_rows`: executable-memory detail limit, default 500, range 0–100000.
- evidence key/directory/rotation settings.

## `[archive]`

Full-session private rotated gzip JSONL archive. It is operational history, not automatically signed evidence.

## `[persistence]`

Recursive inotify watch limit and periodic rebuild interval. Reports include bounded failed-path diagnostics.

## `[baseline]`

Baseline path/public key, strict fallback policy, and parser limits. Path and key must be supplied together.

## `[collector]`

Connection mode/socket/peer policy/frame limit, process/network event polling, loss resolution, and process reconciliation settings.

Executable-memory scan limits belong to the privileged collector process rather than the unprivileged config file. Optional service arguments are:

```text
--memory-map-process-limit N
--memory-map-record-limit N
--memory-map-per-process N
--memory-map-line-limit N
--memory-map-scan-ms N
```

Defaults are 4096 processes, 16384 retained mappings, 512 per process, 250000 lines, and 5000 ms. The collector also enforces fixed line/path byte bounds.

## `[correlation]`

- `max_cases`: bounded retained cases.
- `window_seconds`: lookback window.
- `resolve_seconds`: supporting findings must remain inactive for this interval before resolution.

Alpha2-and-later executable-memory/network case is bound to PID plus start-time ticks.

## `[ui]`

Terminal color toggle.

## Preflight

```bash
rescue doctor --collector socket --require-collector
```

Doctor checks report/archive destinations, baseline/evidence configuration, collector compatibility/credentials, event continuity, persistent watches, and executable-memory availability/coverage. It is read-only and does not start curses. When no explicit baseline/evidence paths are configured and the complete default operator profile created by `rescue baseline setup` is present, Doctor evaluates that same profile used by bare `rescue`.

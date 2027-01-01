# Rescue 0.3-alpha7 — Systemd Upgrade Integrity

## Field basis

Alpha6a correctly implemented socket activation and collector idle exit, but the owner's
first field test still showed the collector process alive. The effective process command
proved that a stale administrator drop-in at
`/etc/systemd/system/rescue-collector.service.d/override.conf` had replaced the packaged
`ExecStart` and omitted `--idle-exit-ms 1000`. Removing the stale drop-in made Alpha6a
behave correctly.

The defect was therefore not collector protocol or lease behavior. It was an installation
integrity gap: copying a new vendor unit did not prove that systemd would use it.

## Scope

Alpha7 adds one shared bounded parser used by:

- the installation/repair helper;
- `sudo make install` preflight and migration;
- `make verify-install` and `make repair-systemd`; and
- `rescue doctor` diagnostics.

No collector protocol, sensor, privilege, score, archive, evidence, baseline, observation,
watch, or attachment schema changes.

## Migration policy

The installer scans the effective service unit and regular `.conf` drop-ins under bounded
standard systemd locations. It recognizes only two exact historical Rescue command forms:

1. the old packaged collector command without idle exit; and
2. that same command plus the field-tested `16384/512` memory-map override.

A recognized legacy file is copied to a timestamped backup whose name no longer ends in
`.conf`. The active file is atomically rewritten with only its `ExecStart=` directives
removed. Comments and unrelated administrator hardening in the same drop-in are preserved.
A repeated migration is idempotent.

Unknown collector wrappers, alternate executables, malformed/unreadable files, symlinked
`.conf` entries, or other lifecycle replacements fail closed and are never modified.
Installation names the conflicting path and stops.

## Stable packaged command

The service command is intentionally minimal:

```ini
ExecStart=@BINDIR@/rescue-collector --idle-exit-ms 1000
```

Socket path, group, mode, network backend, and executable-memory limits already have
bounded built-in defaults or are owned by the socket unit. Avoiding copied defaults in
`ExecStart` reduces future stale-command drift.

## Post-install contract

A real root installation:

1. preflights existing effective configuration before copying files;
2. installs matching monitor/collector binaries and vendor units;
3. migrates only recognized legacy overrides;
4. runs `systemctl daemon-reload`;
5. stops old direct service enablement;
6. enables and starts `rescue-collector.socket`;
7. verifies the effective command and required idle option;
8. requires the socket active; and
9. requires the collector service inactive at rest after the grace interval.

Staged `DESTDIR` installation never changes host systemd state.

## Doctor behavior

Doctor reports one of:

- PASS: packaged binary and `--idle-exit-ms 1000` are effective;
- FAIL: the exact known legacy drop-in path;
- FAIL: the exact unknown conflicting drop-in path;
- FAIL: unexpected collector binary;
- FAIL: missing idle-exit option; or
- INFO: systemd checks were skipped for a non-default development socket/non-systemd tree.

## Security properties

- Unknown administrator intent is never overwritten automatically.
- Known migration is exact-command allowlisting, not fuzzy process-name matching.
- Symlinked or non-regular drop-ins fail closed.
- Only `ExecStart` directives are removed from recognized files.
- Original bytes are retained in a timestamped backup.
- Collector code remains shell-free and external-process-free; systemctl execution exists
  only in the root installation Makefile path.

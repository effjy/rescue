# Rescue Observation Schema Version 1

## Purpose

An observation records something Rescue directly saw or an operator action Rescue performed. It is separate from a `Finding`, which is a stateful heuristic conclusion that may remain active or later resolve.

## Canonical JSON shape

```json
{
  "schema_version": 1,
  "sequence": 42,
  "wall_time_unix_ms": 1785470400123,
  "monotonic_ns": 987654321,
  "type": "process",
  "severity": "MEDIUM",
  "source": "process",
  "message": "Suspicious executable path for PID 1234",
  "pid": 1234,
  "parent_pid": 12,
  "uid": 1000,
  "attributes": {
    "executable": "/tmp/tool",
    "reason": "writable_temporary_path"
  }
}
```

## Required fields

| Field | Type | Meaning |
|---|---|---|
| `schema_version` | integer | Must be `1` for this release. |
| `sequence` | non-negative integer | Monotonically increasing within a Rescue run. It is not reset when the visible history is cleared. |
| `wall_time_unix_ms` | signed integer | Unix epoch time in milliseconds. |
| `monotonic_ns` | non-negative integer | Nanoseconds since this Rescue process began. Useful when wall time changes. |
| `type` | string enum | Stable machine category. |
| `severity` | string enum | `INFO`, `LOW`, `MEDIUM`, or `HIGH`. Parsing is case-insensitive. |
| `source` | string | Human-oriented subsystem label shown in the dashboard. |
| `message` | string | Human-readable description. |

## Optional fields

| Field | Type | Meaning |
|---|---|---|
| `pid` | integer | Associated process ID. |
| `parent_pid` | integer | Associated parent process ID. |
| `uid` | integer | Associated Linux user ID. |
| `attributes` | object of string values | Additional typed-by-convention evidence. |

## Type values

- `lifecycle`
- `calibration`
- `configuration`
- `visibility`
- `filesystem`
- `process`
- `network`
- `kernel`
- `mount`
- `integrity`
- `heuristic`
- `ui`
- `report`
- `collector_health`
- `system`

## Compatibility

A schema-v1 parser ignores unknown object fields. This permits a later release to add optional fields without breaking earlier schema-v1 readers. It rejects:

- a schema version other than 1;
- a missing required field;
- duplicate object keys;
- unknown type or severity values;
- a non-string attribute value;
- malformed JSON;
- configured size or nesting-limit violations.

An incompatible semantic change must increment `schema_version`.

## Security properties and non-properties

The parser is bounded and strict, but the schema alone does not provide:

- a signature;
- encryption;
- append-only storage;
- trusted clock guarantees;
- cross-run global sequence identity;
- proof that the emitting host was uncompromised.

Those properties belong to future signed-baseline, collector-protocol, and evidence-store slices.

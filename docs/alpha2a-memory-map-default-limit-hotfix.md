# Rescue 0.3-alpha2a — executable-memory retention default hotfix

## Problem

The Alpha2 executable-memory collector was correct and explicit about incomplete coverage, but its default retention bounds were too small for the owner's real desktop workload. Doctor observed every process as readable while reporting `truncated=true`.

The first field result retained 8,123 of 8,439 executable mappings. Raising only the global limit did not clear truncation because one or more mapping-heavy processes still reached the 128-record per-process bound.

## Field-qualified defaults

A temporary collector-service override using:

```text
--memory-map-record-limit 16384
--memory-map-per-process 512
```

produced:

```text
processes=315/315
unreadable=0
retained=8446/8446
truncated=false
failures=0
warnings=0
```

Alpha2a therefore changes only the built-in defaults:

| Limit | Alpha2 | Alpha2a |
|---|---:|---:|
| Total retained executable mappings | 8,192 | 16,384 |
| Retained mappings per process | 128 | 512 |

Process count, line count, line/path byte bounds, scan interval, protocol v10, snapshot v8, and all detection semantics remain unchanged.

## Safety and behavior

The new defaults remain bounded. Truncation and unreadable-process coverage remain explicit. Operators may still choose lower or higher limits through the existing collector command-line options.

The hotfix does not add a sensor, expand privilege, read raw process memory, alter findings or scoring, or change any wire/file schema.

## Upgrade note

Install both Alpha2a binaries and reload/restart the collector. Any temporary Alpha2 systemd override may then be removed with `systemctl revert rescue-collector.service` so the packaged defaults are used.

# Rescue 0.3-alpha2b — JIT-aware executable-memory classification

## Field problem

Alpha2a completed executable-memory coverage on the owner's host, but Watch 12 showed that raw W+X policy was too noisy. The finalized field bundle contained 13 MEDIUM memory findings: nine Firefox `[anon:js-executable-memory]`, two Discord `[anon:v8]`, and two generic anonymous W+X mappings. There were no HIGH incidents, deleted executable files, executable memfd findings, collector failures, archive gaps, or coverage truncation.

The eleven Firefox/Discord findings represented expected JIT runtime behavior and reduced the report score despite being explicitly attributable to known runtimes. The two generic anonymous W+X mappings still warranted review.

Watch 12 bundle SHA-256:

```text
ee61e7b02c4f11cbcc6c8846e29ca54356305e5f7ac37a71b9ae9c053f5352cf
```

## Focused policy change

Alpha2b recognizes two narrow process-bound JIT labels:

- `[anon:js-executable-memory]` only for an exact Firefox executable basename;
- `[anon:v8]` only for an explicit bounded V8-runtime executable set, including Discord, Chromium/Chrome, Electron, Node, Code/Codium, and Slack.

Recognition additionally requires:

- writable and executable permissions;
- special mapping classification;
- exact PID and process start-time identity;
- a nonempty matching executable path.

A process cannot avoid an unexplained-W+X finding merely by naming an anonymous VMA `v8` or `js-executable-memory`. Unknown executables, identity mismatches, generic anonymous W+X, and deleted file-backed executable mappings retain the existing finding behavior.

## Surfaces

Expected JIT W+X remains visible as bounded INFO telemetry and is preserved in the archive with:

```text
memory_signal=expected_jit_writable_executable
memory_classification=expected_jit
```

The terminal, Doctor, and HTML report separate retained expected-JIT W+X from retained unexplained W+X. The report table includes an assessment column.

Expected JIT W+X creates no finding, score penalty, or executable-memory/network incident by itself. Unexplained W+X and deleted executable-file findings preserve their existing MEDIUM and identity-bound HIGH-correlation behavior.

## Compatibility and boundaries

Collector protocol v10 (`RSCA`), snapshot schema v8, all event/file schemas, collection limits, read-only privilege boundary, archive behavior, evidence behavior, and persistent-watch semantics are unchanged.

No raw memory reads, learned allowlist, package-signature trust, process remediation, eBPF, YARA, or container-policy change is included.

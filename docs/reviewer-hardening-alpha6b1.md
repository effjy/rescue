# Reviewer response — Rescue 0.2-alpha6b1

## 1 and 4: remove `popen()` / shell-based `/usr/bin/ps`

Completed more strongly than requested. The privileged collector no longer starts `/usr/bin/ps` by any mechanism. It contains no shell or child-process execution path. Process-view reconciliation uses `/proc` versus CN_PROC-derived state. The rule is enforced by `tests/audit_privileged_boundary.py`.

`/usr/bin/ps` may still appear in the ordinary critical-file fingerprint list; that is a read-only hash target and is never executed.

## 2: license and contribution/build documentation

Added MIT `LICENSE`, `CONTRIBUTING.md`, `BUILDING.md`, architecture/security updates, feature documentation, changelog, validation record, and mandatory `SAVEPOINT.md`.

## 3: `-Werror`, ASan/UBSan, and CI

Default compilation uses `-Werror`. `make release-check` runs strict checks, staged install, ASan/UBSan, unit tests, and pseudo-terminal integrations. GitHub Actions runs the GCC release gate and an independent Clang `make check` job.

## 5: persistence and package integrity

Added bounded direct filesystem inventory and Debian/Ubuntu dpkg-md5 verification without external commands. See `docs/persistence-package-integrity.md`.

## 6: signed chained evidence/report format

Added a small SHA-256 observation chain, retained-chain anchor, dropped count, report hash, and optional Ed25519 checkpoint signature. The format intentionally avoids importing unrelated orchestration complexity. See `docs/evidence-chain.md`.

## 7: network events and bounded correlation

Added a bounded cursor-based network delta event stream and deterministic evidence-linked correlation. The current source is `/proc/net` delta sampling, not eBPF; this limitation is explicit. A future kernel-originated backend can feed the same bounded event schema without changing report/correlation semantics.

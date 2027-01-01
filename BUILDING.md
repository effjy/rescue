# Building and validating Rescue 0.7.18

Rescue requires a C++17 compiler, OpenSSL development headers/libraries, zlib, ncurses and Python 3 for integration/audit tooling. Native PipeWire development headers are used when available; the documented fallback profile remains supported and must fail closed rather than invent capture coverage.

## Release scope

0.7.18 adds no runtime dependency and no collector authority. It retains Assessment Validity v1, collector-backed baseline symmetry, descriptor-bound regular-file/symlink fingerprinting, the 0.7.17 collector availability hardening and the 0.7.16 production ELF hardening contract. Configuration defaults now have one authoritative source: `rescue.conf.example` is embedded into the application through a deterministic generated header, and the shipped binary is required to dump those bytes exactly. Upgrade installation preserves the administrator config while refreshing `/etc/rescue/rescue.conf.defaults`.

Compiler warning policy remains unchanged:

```text
-std=c++17 -O2 -Wall -Wextra -Wpedantic -Wconversion -Wshadow -Werror
```

## Normal build

```bash
make
```

Interactive builds use the quiet progress UI. `make V=2` restores the full compiler/linker command echo without changing the underlying commands.

## Unit and integration gates

0.7.18 carries the inherited **45 C++ unit suites**, baseline collector-lease and collector-availability regressions, descriptor-bound file/symlink race tests, and `make production-hardening-test`. It adds `make configuration-consistency-test`, which requires `rescue --dump-default-config` to match `rescue.conf.example` byte-for-byte and rejects stale hard-coded Rescue version labels in that surface. The staged installation regression also locks config preservation plus sidecar refresh behavior.

Run the ordinary validation surface with:

```bash
make check
```

The hardening and documentation-only gates can be run directly with:

```bash
make production-hardening-test
make documentation-consistency-test
make configuration-consistency-test
```

The checker parses `VERSION` and current C++ schema constants, then verifies current/normative documentation markers. It intentionally excludes historical versioned design notes and `docs/validation-history/` from synchronization.

## Strict/release validation

```bash
make strict
make release-check
```

`release-check` includes package/audit checks, the documentation consistency gate, strict compilation, staged install coherence, sanitizers and the bounded soak. The protocol/fragmentation/collector gates remain mandatory because collector protocol v13 and snapshot v13 are live compatibility boundaries while 0.7.18 preserves their wire/schema values.

Native PipeWire and fallback compilation profiles remain CI contracts. The collector sandbox and privileged-boundary audit remain mandatory because 0.7.18 changes configuration/install surfaces only and claims no privilege-boundary expansion.

## Packaging rule

The release package includes the current `VALIDATION_RECORD_0.7.18.md`, current design/documentation files, historical approved validation records, and internal `SHA256SUMS`. `RESTORE.md` is private recovery state and **must not** be packaged. Field watches, keys, caches, binaries, objects, build trees, reviewer-only headers and runtime/session artifacts must also remain outside release archives.

# Rescue 0.3-alpha1a — Persistent-watch handshake portability hotfix

## Problem

The first `0.3-alpha1` source candidate ignored the return values of three one-byte
`write(2)` calls and one one-byte `read(2)` call used by the persistent-watch broker
startup handshake. On toolchains whose libc headers declare these functions with
`warn_unused_result`, the intentional casts to `void` still trigger
`-Werror=unused-result`, so the source does not compile.

## Fix

`0.3-alpha1a` keeps the feature and all wire/file schemas unchanged while routing the
startup handshake through bounded helpers that:

- consume and validate every return value;
- retry interrupted system calls on `EINTR`;
- reject EOF, short/incomplete handshakes, and other I/O failures;
- preserve the existing one-byte ready/failure protocol.

No warning is disabled and `-Werror` remains mandatory.

## Compatibility

The collector protocol remains v9 (`RSC9`), snapshot schema v7, process-event v4,
network-event v3, archive v1, baseline v2, observation v1, evidence v3, watch
descriptor v1, and local watch transport v1 (`RWS1`). Both binaries must still be
upgraded together.

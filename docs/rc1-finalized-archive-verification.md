# RC1 finalized observation archive verification

## Field basis

The owner-approved Beta2a qualification watch produced a finalized schema-v1 session containing 83,081 observations across 16 gzip segments. External review verified every manifest SHA-256, parsed every compressed JSONL record, and proved contiguous sequence coverage from 1 through 83,081. That audit was useful but not yet a native Rescue operation.

RC1 adds a bounded read-only verifier so the same acceptance check can be reproduced by the owner without custom scripts.

## Command

```bash
rescue archive verify SESSION_DIR
```

Exit status:

- `0`: finalized archive passed every verification check;
- `2`: archive is incomplete, unsafe, malformed, inconsistent, or unreadable;
- `1`: command-line/internal dispatch error.

## Verification model

The verifier requires a finalized session. Active sessions are intentionally rejected because the current segment and manifest are still mutable.

Validation proceeds in bounded streaming order:

1. reject a symlinked session directory, manifest, or segment;
2. require the session directory and all archive files to deny group/other access;
3. parse the bounded schema-v1 manifest, including JSON Unicode escapes, require unique segment entries, and require finalized state;
4. require zero write failures, no storage-limit stop, and an empty recorded error;
5. compare the exact manifest segment set with the event files on disk;
6. require canonical contiguous segment indexes and names;
7. compare compressed sizes and recompute SHA-256 for every segment;
8. stream-decompress each segment and validate its archive header;
9. parse each observation with the existing bounded observation parser;
10. compare record totals and prove exact contiguous sequence coverage within and across segments.

The verifier does not load a complete session into memory. Manifest and individual line sizes are bounded, while segment content is processed sequentially.

## Trust statement

A passing result establishes internal consistency between the supplied manifest and session files. It detects accidental corruption, incomplete copying, stale/active manifests, omitted or extra segments, altered compressed files, malformed records, and sequence discontinuity.

It is not a signature. An attacker able to replace both the archive and manifest can construct a different self-consistent session. Rescue's evidence chain and optional Ed25519 checkpoint signatures remain the authentication mechanism.

## Security boundary

Archive creation, inspection, verification, and querying remain in the unprivileged `rescue` binary. The privileged collector receives no archive-verification path, file-write authority, or private key.

## Regression requirements

- valid finalized multi-segment fixture, including a Rescue-generated JSON Unicode escape, passes;
- duplicate segment entries are explicitly rejected;
- appended segment data causes hash/size rejection;
- group/other-readable segment causes privacy rejection;
- active manifest causes finalized-state rejection;
- terminal integration creates, verifies, queries, and privately exports an archive;
- existing Beta2a protocol and loss-accounting tests remain unchanged and passing.

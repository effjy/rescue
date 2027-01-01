# Contributing to Rescue

Rescue is privileged defensive software. Changes must preserve least privilege, bounded resource use, explicit degraded states, and evidence traceability.

## Required workflow

1. Start from the latest owner-approved `SAVEPOINT.md` and archive.
2. Do not add shell or external-program execution to `rescue-collector`.
3. Add deterministic tests for every parser, protocol, evidence, or detection change.
4. Keep queues, payloads, traversals, reports, and incident counts bounded.
5. Run `make release-check` before requesting approval.
6. Update `CHANGELOG.md`, affected documentation, and `SAVEPOINT.md`.
7. Never package private keys, generated reports, or machine-specific baselines.

## Coding rules

- C++17, RAII, explicit error handling, and warnings-as-errors.
- No guessing when attribution or visibility is unavailable.
- No hidden downgrade from required collector/baseline policy.
- Privileged code must be read-only unless a future design receives explicit security review.
- New wire/evidence fields require round-trip, malformed-input, bounds, and compatibility tests.
- Detection/correlation rules must expose their exact evidence and remain understandable to an operator.
- Same-host evidence must never be described as proof that the kernel is clean.

## Review checklist

- Does the change increase collector privilege or attack surface?
- Can malformed kernel/filesystem/protocol data exhaust memory or CPU?
- Is loss, truncation, or fallback visible?
- Can a report or signature be misinterpreted as stronger proof than it is?
- Are test fixtures independent of the developer's machine?
- Is the handover complete enough for another maintainer to continue safely?

## Security reports

Do not publish exploitable details before coordination. Include the affected release, build options, reproduction, privilege requirements, and whether evidence integrity is affected. See `SECURITY.md`.

## Refresh the checkout checksums

The repository manifest covers tracked files except the manifest itself.
Review and stage your intended changes first. From the repository root,
with no unstaged changes to tracked files, run the following commands on Linux.

```bash
git diff --exit-code
git ls-files -z -- ':!SHA256SUMS' | LC_ALL=C sort -z | xargs -0 sha256sum > SHA256SUMS
sha256sum --quiet -c SHA256SUMS
git add SHA256SUMS
```

The original 0.7.18 release archive carries its own manifest. Keep those
published bytes intact when preparing changes to this checkout.

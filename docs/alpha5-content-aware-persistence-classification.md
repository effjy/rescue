# Alpha5 — Content-Aware Persistence Classification

## Field origin

Owner Watch 22 observed the normal Chrome maintenance job atomically replacing
`google-chrome.sources` and `google-chrome.gpg`. SHA-256, size, owner, group, mode, and
file type were unchanged; only timestamp/replacement metadata changed. Alpha4 correctly
recorded the filesystem activity but created MEDIUM persistence findings and reduced the
score. Alpha5 refines that interpretation without trusting the writer.

## Exact classification

For an inventory key present in both baseline and current snapshots, Alpha5 parses the
existing fingerprint. It emits `content-equivalent-rewrite` only when both sides are
complete and all security-relevant fields match:

- regular file versus symlink type;
- regular-file SHA-256 or symlink target;
- size;
- UID and GID;
- permission mode;
- persistence category;
- setuid/setgid state; and
- file capability bytes.

A differing mtime is recorded as the changed non-security field. The event is INFO,
creates no `Finding`, and therefore creates no integrity-score penalty or
finding-activated persistence correlation.

## Fail-closed rules

No downgrade occurs for:

- appeared or removed entries;
- content/target, type, size, owner/group, mode, category, special-bit, or capability
  differences;
- missing, unreadable, malformed, or non-64-hex hashes;
- duplicate or unknown fields or persistence categories;
- malformed or out-of-range required values;
- non-regular/non-symlink entries; or
- any unavailable baseline/current comparison.

Writer process identity is context only. No executable, package, service, cron job, UID,
or cgroup is an allowlist.

## Presentation

- Dashboard telemetry includes `Peq=N`.
- A first transition produces one bounded INFO observation with both fingerprints,
  classification, changed fields, comparison completeness, and `score_penalty=false`.
- Reports show a bounded current equivalent-rewrite table.
- Archives and Alpha4 evidence bundles preserve the observation unchanged.

## Compatibility and exclusions

No collector, protocol, snapshot, archive, baseline, observation, Evidence, evidence-index,
watch, or attachment schema changes. Alpha5 does not add remediation, content allowlists,
package trust, remote policy, or writer suppression.

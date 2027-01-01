# Persistence and package-integrity telemetry

## Persistence coverage

Rescue inventories systemd system/user/vendor units and drop-ins, cron, SSH and authorized keys, shell startup, desktop autostart, loader/PAM/NSS configuration, APT sources/trust metadata, setuid/setgid files, and executable capabilities. Traversal and retained results are bounded.

Alpha8 adds a recursive bounded inotify tree for these paths. Queue overflow, ignored watches, add failures, truncation, and rebuilds are explicit; snapshots reconcile persistent state.

## Dpkg consistency

Rescue launches no package utility. It directly parses:

- `/var/lib/dpkg/status` for package version, architecture, and installation status;
- `.md5sums` for packaged file consistency;
- `.conffiles` for configuration ownership and hashes when available;
- `.list` for ownership of files without a recorded checksum.

States include `ok`, `missing`, `mismatch`, `owned-unverified`, and `unowned`. `owned-unverified` is deliberately not presented as cryptographic verification.

## Signed policy and maintenance

Baseline schema v2 signs persistence/package maps. Use `baseline diff` before deciding whether a legitimate upgrade should be accepted. Use `baseline update` to create an unsigned candidate plus diff, then inspect and approve separately.

## Limits

Dpkg MD5 is consistency evidence, not modern upstream provenance. APT source/keyring/Release hashes are operator-approved local state; Rescue does not independently validate repository OpenPGP trust in alpha8.

## Alpha8a alarm semantics

Only `mismatch` and `missing` are checksum failures and create HIGH `package-integrity` findings. `owned-unverified` and `unowned` remain visible as coverage/inventory states and do not affect the integrity score by themselves. Differences from a signed baseline are reported separately as `package-policy` drift. Unknown state encodings or an unavailable metadata backend create only aggregate LOW `package-coverage` findings.

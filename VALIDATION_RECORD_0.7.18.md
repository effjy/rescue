# Rescue 0.7.18 validation record — Configuration Upgrade Consistency v1

## Release state

- Parent: exact owner-approved/canonical/immutable Rescue0.7.17 tar.gz, 1,363,741 bytes, SHA-256 `d2f85571c1c7ddd0a9f00ebd8fac67d194c0d6f0a19b29cb4bd9d48e77c0dac5`.
- Candidate: Rescue0.7.18 — Configuration Upgrade Consistency v1.
- State at record freeze: source qualification complete; deterministic package/replay must still pass before handoff; owner native-Ubuntu field approval remains required before promotion.
- Exact0.7.17 remains the sole approved development parent until explicit owner approval of frozen0.7.18 bytes.

## Field/review motivation

A reviewer observed an installed `/etc/rescue/rescue.conf` still identifying itself as `0.2-alpha4` while the installed application was Rescue0.7.17. Owner comparison against `rescue --dump-default-config` showed the preserved historical file lacked newer report/archive/persistence/collector/coverage/correlation keys, while the keys present in both files retained default-equivalent values. The owner backed up the file, replaced it with the current generated defaults, verified byte equality, `root:root 0644` metadata and `rescue doctor --collector socket --require-collector` with failures=0/warnings=0.

Source review confirmed the existing installer intentionally preserved an existing `/etc/rescue/rescue.conf`, so the stale file was not a failed copy operation. Source review also confirmed the two current default surfaces had independently drifted labels: packaged `rescue.conf.example` said0.4.3 while `defaultConfigText()` said0.4.1. Missing config keys overlay onto the current in-memory `Options` defaults rather than reverting the running binary to historical behavior.

## Narrow implementation

- `rescue.conf.example` is the one authoritative default-config source.
- `tools/embed_default_config.py` deterministically embeds those exact UTF-8 bytes into a generated build header consumed by `src/config.cpp`; the hand-maintained C++ default string is removed.
- `tests/check_config_consistency.py` requires `rescue --dump-default-config` to be byte-identical to `rescue.conf.example` and rejects a stale `# Rescue <number>` heading.
- The default-config heading is version-agnostic and documents upgrade preservation/current-default sidecar behavior.
- `make install` still preserves an existing administrator-owned `/etc/rescue/rescue.conf`, but always refreshes package-owned `/etc/rescue/rescue.conf.defaults`. When preserving the active config it prints the preserved path, current-default path and a direct `diff -u` command.
- `make uninstall` removes the package-owned defaults sidecar but preserves `/etc/rescue/rescue.conf`.
- staged install/upgrade/uninstall regression locks first-install equality, administrator-config preservation, sidecar refresh, explicit upgrade messaging and package-owned sidecar removal.
- Doctor now applies the same complete default baseline/public-key/evidence-private-key operator profile as bare Monitor when no explicit paths override it.
- `UPGRADING.md` is current/version-agnostic and documents preserved config/current-default comparison; the documentation-consistency checker locks that contract.

No automatic config merge/rewrite or config-schema/version field is introduced. Collector protocol/schema, privileges/sandbox, observation semantics, baseline/Evidence formats, scoring/detection/remediation behavior,0.7.17 client availability and0.7.16 production ELF hardening are unchanged.

Exact production-source delta against approved0.7.17 is confined to `src/config.cpp` and `src/options.cpp`; `src/collector_protocol.cpp` remains byte-identical at SHA-256 `e89cc0d6f89e84c77a07f710fad81e4ea50a677dae050d5cdb67e628c8633715`, and `packaging/systemd/rescue-collector.service` remains byte-identical at SHA-256 `7f4ced1c1e2237ec6fd9a65c2aaff83be26fe2f1eae80e8e57758acbb2b9aad4`. Final pre-freeze hashes include `src/config.cpp` `6674f4bbe743975bd7ee5cd98f8f72ee652c45bb7fe3de0eb00da3380ce77ec7`, `src/options.cpp` `a09abc865dedd4c7a6e500b568fcbbd3059c0d3e1603dfee8cb362930cef27ac`, and authoritative `rescue.conf.example` `014028701af26339090acbaee757ab18b1052aa8628893037561916a56c3b56a`.

## Focused and inherited qualification observed so far

- parent tar/ZIP/external-checksum identities: verified before extraction;
- built-in default config parses: PASS;
- options/default-operator-profile unit tests, including Doctor parity: PASS;
- documentation/schema consistency for Rescue0.7.18 plus version-agnostic `UPGRADING.md`: PASS;
- default-config binary/example byte parity: PASS;
- stale hard-coded default-config release-label rejection: PASS;
- full production application/collector build under fatal warnings and inherited hardening: PASS using reviewer-only external ncurses compatibility declarations and PipeWire fallback; the external shim is not part of source/release bytes;
- final ELF production hardening gate: PASS for `rescue` and `rescue-collector`;
- inherited C++ suite: **45/45 PASS**;
- staged install/upgrade/uninstall config preservation/current-default sidecar contract (`make install-check`): PASS;
- release-readiness staged install/upgrade/uninstall regression: PASS;
- Operational Doctor integration: PASS; a new default-profile integration creates a signed complete operator profile under a temporary HOME and confirms Doctor reports a PASSed signed baseline rather than the old ephemeral-calibration message. The first version of that new assertion expected non-portable wording while the fixture correctly reported a portable signed baseline; that test-only false negative receives zero PASS credit, the assertion was corrected, and the independent rerun passed.
-0.7.17 collector client-availability regression: PASS (`silent≈0.16ms`, `fragmented≈0.09ms`, `nonreader≈0.06ms` in observed run);
- baseline collector lease/short-idle lifecycle: PASS;
- fragmented collector transport: PASS (~980,964 bytes /20 packets observed);
- collector watch-lease idle exit/reactivation: PASS;
- collector restart/session resynchronization: PASS;
- pseudo-terminal and signed-baseline integration: PASS;
- periodic Evidence rotation/chain: PASS;
- Watch detach/resume: first grouped invocation terminated by runner ceiling and receives zero PASS credit; independent rerun PASS;
- collector protocol integration: PASS.

Reviewer environment does not provide native ncurses development headers or PipeWire development metadata. Validation-only ncurses declarations plus installed `libncursesw.so.6`/`libtinfo.so.6` runtime libraries and the existing PipeWire fallback profile are used where a full application build is required. Initial full-build attempts that stopped only because the external shim lacked `flushinp`/`ACS_*` declarations receive zero build credit; after extending only the external shim to match symbols already present in the runtime library, the same source tree built cleanly. None of that validation plumbing may enter release archives.

## Focused sanitizer / static security qualification

A clean validation-only copy built `test-config` and `test-options` with ASan+UBSan, fatal warnings and `-fno-omit-frame-pointer`. Both suites passed with no sanitizer diagnostics. This is intentionally focused on the two runtime source areas changed by0.7.18; a full-project sanitizer marathon is not claimed.

Privileged-boundary audit: PASS. Collector sandbox static/unit contract plus runtime-classifier self-test: PASS. Systemd installation-integrity and systemd-upgrade integration: PASS. Release-readiness staged install regression: PASS.

## Residual/nonclaims

-0.7.18 does not automatically merge historical administrator config files. It preserves them and exposes the current package defaults for explicit review.
- The same-UID signing-key custody limitation and authenticated/root-private installation-intake hardening remain separate architectural/security work. `sudo make install` still executes the selected build tree as root.
- The external reviewer’s GCC13.3 ignored-`symlink()` warning in a test fixture remains a separate portability cleanup; this slice does not weaken warning policy or bundle unrelated test maintenance.
- Collector client CPU/work flooding, valid expensive Snapshot computation, protocol/schema, privileges, evidence semantics and detector/scoring behavior are unchanged.

## Post-freeze delivery gates

After this record is frozen, the cleaned source tree must receive a regenerated internal SHA-256 manifest, deterministic A/B ZIP/tar construction, exact ZIP↔tar path/type/mode/content parity, leakage checks, exact-final-ZIP fresh-extraction rebuild + ELF +45/45 + configuration/install/Doctor regressions, and independent tar static replay. Those post-package identities/results are recorded in the separate private `RESTORE.md` so the packaged validation ledger does not create a circular last-minute source mutation.

## Owner field gate

Owner native-Ubuntu field qualification should install exact frozen0.7.18 over the existing0.7.17 installation with a deliberately preserved `/etc/rescue/rescue.conf`, then verify:

1. the active config is not overwritten;
2. `/etc/rescue/rescue.conf.defaults` is refreshed and equals `rescue --dump-default-config`;
3. install output clearly names both files and a diff command;
4. `rescue doctor --collector socket --require-collector` reports the effective default signed operator profile when the complete default profile exists;
5. normal bare `rescue`/collector operation remains healthy.

Then explicitly APPROVE exact0.7.18 or report DEFECT. No0.7.19/later source mutation is authorized while the frozen candidate is field-pending.

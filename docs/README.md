# Rescue documentation index

Current release: **Rescue 0.7.18**

Current/normative documentation: [`../ARCHITECTURE.md`](../ARCHITECTURE.md), [`../SECURITY.md`](../SECURITY.md), [`../UPGRADING.md`](../UPGRADING.md), [`current-contract.md`](current-contract.md), and [`collector-protocol.md`](collector-protocol.md). `tests/check_documentation_consistency.py` compares these current markers with `VERSION` and source schema constants.

Historical documents retain their original version/schema statements; they are evidence of the contracts that existed when those releases were produced and are intentionally not rewritten to match the current release.

- [`0.7.18-configuration-upgrade-consistency.md`](0.7.18-configuration-upgrade-consistency.md) — one authoritative default-config source, preserved administrator config, refreshed package-default sidecar, and Monitor/Doctor default-profile consistency.
- [`0.7.17-collector-client-availability.md`](0.7.17-collector-client-availability.md) — bounded nonblocking collector client states, absolute I/O deadlines, and regressions for silent/slow/non-reading peers.
- [`0.7.16-production-binary-hardening.md`](0.7.16-production-binary-hardening.md) — explicit production compiler/linker mitigations plus deterministic verification of the final shipped ELF binaries.
- [`0.7.15-descriptor-bound-symlink-inspection.md`](0.7.15-descriptor-bound-symlink-inspection.md) — descriptor-bound symlink metadata/target binding with fail-closed unstable semantics.
- [`0.7.14-documentation-schema-consistency.md`](0.7.14-documentation-schema-consistency.md) — current-document synchronization and machine-checked release/schema consistency gate.
- [`0.7.7-unexpected-listener-explanation-obligation.md`](0.7.7-unexpected-listener-explanation-obligation.md) — narrow observer-only obligation for TCP listeners outside the approved runtime baseline; soft unexplainedness debt, fail-closed suspension, and no authorization/enforcement claim.
- [`0.6-exact-identity-release-contract-hardening.md`](0.6-exact-identity-release-contract-hardening.md) — exact PID/start race closure, live Pong/schema validation, version coherence, and CI/check-contract hardening.
- [`0.5.9a-persistence-coverage-contract-hotfix.md`](0.5.9a-persistence-coverage-contract-hotfix.md) — focused machine-readable checkpoint-key correction with historical 0.5.9 evidence compatibility.
- [`0.5.9-persistence-surface-coverage-ledger.md`](0.5.9-persistence-surface-coverage-ledger.md) — explicit inventory/watcher persistence coverage states, fail-closed access gaps, and no-absence semantics.
- [`0.5.7-provenance-bound-proof-capsules.md`](0.5.7-provenance-bound-proof-capsules.md) — Proof Capsule v3 exact-principal provenance-epoch binding with explicit unavailable semantics and historical v1/v2 replay.
- [`0.5.6-evidence-integrity-edge-case-hardening.md`](0.5.6-evidence-integrity-edge-case-hardening.md) — review-driven fail-closed/evidence-integrity hardening for PipeWire coverage, relation uniqueness, report publication, key-pair replacement, PID generation, and canonical signatures.
- [`0.5.5c-epoch-local-memory-coverage-hotfix.md`](0.5.5c-epoch-local-memory-coverage-hotfix.md) — focused epoch-noise correction separating global executable-memory inventory completeness from exact-principal relation-local evaluability.
- [`0.5.5b-pipewire-system-header-hotfix.md`](0.5.5b-pipewire-system-header-hotfix.md) — narrow native PipeWire build correction: vendor PipeWire/SPA include paths are compiler system headers while Rescue warnings remain strict.
- [`0.5.5a-build-portability-hotfix.md`](0.5.5a-build-portability-hotfix.md) — narrow build-portability correction making the PipeWire development interface optional and fail-closed.
- [`0.5.5-sensor-to-principal-continuity.md`](0.5.5-sensor-to-principal-continuity.md) — observer-only active PipeWire capture graph to exact process/provenance-epoch continuity with direct ALSA/V4L2 bypass coverage.
- [`0.5.4-execution-provenance-epoch.md`](0.5.4-execution-provenance-epoch.md) — boot-scoped exact-principal provenance epochs, fail-closed epoch rotation, and future SICAR binding semantics.
- [`0.5.3-executable-memory-provenance-continuity.md`](0.5.3-executable-memory-provenance-continuity.md) — exact-identity suspicious executable-memory provenance coherence, fail-closed boundaries, and no-benignity semantics.
- [`0.5.2-process-socket-ownership-continuity.md`](0.5.2-process-socket-ownership-continuity.md) — exact PID/start socket ownership continuity, bounded transitions, and network-causality boundary.
- [`0.5.1-persistence-transition-coherence.md`](0.5.1-persistence-transition-coherence.md) — conservative systemd ExecStart/runtime executable-object coherence without writer causality.
- [`0.5-temporal-consistency-graph.md`](0.5-temporal-consistency-graph.md) — bounded temporal graph, provenance-labelled executable-object relationships, and first Cross-View Seam invariant.
- [`0.4.5-executable-identity-continuity.md`](0.4.5-executable-identity-continuity.md) — exact-identity executable mapping/path object continuity, bounded drift evidence, and `K`/`F` live-help consistency.
- [`0.4.4-trust-posture-sensor-epoch.md`](0.4.4-trust-posture-sensor-epoch.md) — evidence-linked Trust Posture / Sensor Epoch, bounded RESCUE self-integrity facts, and Proof Capsule v2 context.

- [`0.4.3-filesystem-challenge-robust-calibration.md`](0.4.3-filesystem-challenge-robust-calibration.md) — independent tmpfs/inotify coverage challenge and robust per-template race/grace calibration.
- [`0.4.2-claim-dependency-proof-capsules.md`](0.4.2-claim-dependency-proof-capsules.md) — structured claim dependencies, deterministic Proof Capsule export, source replay, and optional Evidence-index binding.
- [`0.4.1a-active-coverage-challenges.md`](0.4.1a-active-coverage-challenges.md) — unprivileged bounded Active Coverage Challenges and sensor-trust calibration.
- [`0.4-coverage-ledger-provable-answers.md`](0.4-coverage-ledger-provable-answers.md) — Coverage Ledger v1 and bounded Provable Answers.

- `alpha6a-on-demand-collector-lifecycle.md` — systemd socket activation, protocol-v11 watch leases, idle exit, and automatic reactivation.

- `alpha6-finalized-investigation.md` — bounded exact-identity investigation of verified finalized observation archives.
- `alpha2-executable-memory-visibility.md` — bounded `/proc` executable-map visibility, coverage semantics, findings, and identity-bound correlation.
- `alpha1-persistent-watch-resume.md` — approved persistent watch, detach, exact-ID resume, and terminal attachment design.
- `collector-protocol.md` — protocol v13, snapshot v9 persistence-surface coverage metadata, network-event v4 exact owner identity, and watch leases.
- `beta2a-ring-eviction-accounting-hotfix.md` — focused correction separating harmless ring eviction from exact cursor loss.
- `beta2-tiered-retention-field-hardening.md` — field-derived retention redesign, archive/query model, loss diagnostics, watcher details, and noise fixes.
- `beta1-stability-session-upgrade.md` — collector sessions, doctor preflight, restart continuity, lifecycle, and soak gate.
- `alpha9-task-aware-process-reconciliation.md` — Alpha9 field finding, task/TGID fix, identity model, and severity policy.
- `process-event-telemetry.md` — CN_PROC schema v4 and synchronized reconciliation.
- `baseline-management.md` — schema-v2 policy, diff, and unsigned update workflow.
- `configuration.md` — configuration, process reconciliation, evidence rotation, and watch limits.
- `observation-schema.md` — structured observation schema v1.
- `network-attribution.md` — socket ownership joins.
- `network-events-correlation.md` — conntrack, fallback, loss, and replayable cases.
- `persistence-package-integrity.md` — persistence watches and direct dpkg metadata.
- `evidence-chain.md` — schema-v3 session binding, rotation, and verification.
- `alpha8a-package-classification-hotfix.md` — approved package-state hotfix history.
- `alpha8-reviewable-policy-evidence-rotation.md` — Alpha8 implementation history.
- `alpha7-signed-policy-conntrack.md` — historical Alpha7 implementation boundary.
- `reviewer-hardening-alpha6b1.md` — historical reviewer-response checkpoint.

- `alpha5-content-aware-persistence-classification.md` — fail-closed identical-content persistence rewrite classification.

- `alpha8-correlation-noise-reduction.md` — current 0.3-alpha8 exact-identity/browser fan-out correlation boundary.

- [`0.3-final-release-promotion.md`](0.3-final-release-promotion.md) — stable 0.3 behavior-preserving promotion from approved RC1.

# Rescue 0.7.12a Field Review

State: **OWNER-APPROVED / canonical / immutable**

Exact 0.7.12a was approved by the owner on 2026-08-26 after native Ubuntu validation. The formal field artifact was `watch2.tar.gz`, 538,848 bytes, SHA-256 `12f8f667b7ef2541bb28cf8d26b1a82aa8821d3bba3a5d294a3d362dff62253c`.

The finalized watch contained 1,795 contiguous observations across two archive segments with one rotation and zero write failures. Evidence contained 1,793 records, one segment, zero omissions, and exact report binding. The report SHA-256 was `9e963aff6a99f360d6c0f619315d9863bd75f74fab58b2736738fd53850704c4`; Evidence segment SHA-256 `0c30a5957d3a8352c457e842a6d77adc1478283ba20095d6f63f214a07368b07`; Evidence-index SHA-256 `7dbbf6f34ed49978dcec87bb3d5ea061f392107d9a52a0c6822ee94cbc4715ed`; final record hash `535ef154f71d1659a250d6caa1c0f520dc69e21f6cdb8c44be09dd9c83f0d882`; final checkpoint `e9a30603b00e30c28dbdc4bb1b534391c243c48e0b405eb82dc5d4349a577e00`; Evidence-index payload SHA-256 `eac9f2a298af89ba14264eba24e16123ad01ad325be3358a629d670f9b260130`.

The approved baseline was SIGNED/VALID. The failed 0.7.12 false baseline-visibility drift did not recur: no bogus critical-file, persistence, mount, or package-policy drift was present. Triage signal was 90/100 with ten MEDIUM memory findings and zero incidents. Collector restarts/reconnects were 0/0; process/network true loss was 0; socket object continuity was 23/23 bound; ownership 23/23 coherent; executable-memory provenance 10/10 coherent; Effect Ledger 33/33 reconciled with zero debt. Assessment Validity remained DEGRADED only because selected persistence watcher coverage was incomplete.

The Evidence chain, checkpoint, index payload, report hash and archive/Evidence observation equality were independently recomputed. Ed25519 signature structures were present; independent public-key authenticity replay was not claimed because the evidence public key was not included in the bundle.

On 2026-08-27 the owner performed a controlled post-approval long Watch after an earlier session-directory disappearance. Normal archive rotation was observed through `events-000000.jsonl.gz`, `events-000001.jsonl.gz`, `events-000002.jsonl.gz`, and `events-000003.jsonl.gz`. The earlier segment-open incident did not reproduce and is treated as likely external/human directory deletion, not a confirmed RESCUE defect. No finalized bundle was supplied for that post-approval run, so no additional archive-integrity claims are made from it.

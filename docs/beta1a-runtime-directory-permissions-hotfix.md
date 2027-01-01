# Rescue 0.3-beta1a — Runtime Directory Permissions Hotfix

## Field defect

The first Beta1 field preflight on 2026-08-10 showed a real installation/lifecycle defect:

- `rescue-collector.socket` was configured as `root:rescue` mode `0660`;
- the current user was already a member of the `rescue` group; but
- systemd had created `/run/rescue` as `root:root` mode `0750`.

Because group members could not traverse the parent directory, both `rescue doctor --collector
socket --require-collector` and a required socket-mode watch failed with `Permission denied` before
they could reach the collector socket. Manually changing `/run/rescue` to `root:rescue 0750`
immediately restored access, proving the root cause.

Beta1 is immutable, unapproved, and superseded. Beta1a is rebuilt from the exact owner-approved
Alpha9 archive; the reviewed Beta1 stabilization-only delta is reapplied as a reference delta rather
than using unapproved Beta1 as a parent.

## Fix

Beta1a packages `packaging/tmpfiles/rescue.conf`:

```text
d /run/rescue 0750 root rescue -
```

The socket unit explicitly orders activation after `systemd-tmpfiles-setup.service`. A real root
installation:

1. requires the administrator-created `rescue` system group to exist before modifying the host;
2. installs the tmpfiles rule under `/usr/lib/tmpfiles.d` by default;
3. runs `systemd-tmpfiles --create` before enabling the collector socket;
4. verifies `/run/rescue` is exactly root-owned, rescue-group, mode `0750`;
5. enables the socket and verifies `/run/rescue/collector.sock` is a direct UNIX socket with
   root ownership, rescue group, and mode `0660`; and
6. preserves the existing Alpha7 effective-ExecStart and idle-exit verification.

`make repair-systemd` reapplies the tmpfiles rule before socket activation. `make verify-install`
checks the live directory and socket metadata as part of its normal gate.

The installer intentionally does **not** add users to the `rescue` group. Membership grants access
to privileged collector telemetry and remains an explicit administrator trust decision.

## Doctor diagnostics

For the default socket path in installed/socket operation, Doctor now checks the actual runtime DAC
path before attempting collector RPC. It distinguishes:

- missing `rescue` group;
- current user not being a member of `rescue`;
- missing/non-directory/symlinked `/run/rescue`;
- wrong `/run/rescue` owner/group/mode;
- a runtime directory not searchable by the current process;
- missing/non-socket/symlinked collector socket; and
- wrong collector-socket owner/group/mode.

The expected live state is:

```text
/run/rescue                 root:rescue 0750
/run/rescue/collector.sock  root:rescue 0660
```

## Regression gates

- `test-beta-stability-contract` now locks the tmpfiles rule, `DirectoryMode=0750`, and socket
  ordering after tmpfiles setup.
- `integration_doctor.py` accepts a correct runtime fixture and rejects the wrong-directory mode
  fixture before collector use.
- `integration_tmpfiles_runtime.py` reproduces the field state `root:root 0750` in a private fake
  root, runs the real `systemd-tmpfiles`, requires repair to `root:rescue 0750`, and verifies a
  second application is idempotent.
- staged installation must include `/usr/lib/tmpfiles.d/rescue.conf` while leaving host systemd and
  `/run` untouched.

## Compatibility

Collector protocol v11, snapshot v8, process v4, network v3, archive v1, baseline v2, observation
v1, Evidence v3, evidence-index v1, watch descriptor v1, and RWS1 v1 remain unchanged. No sensor,
correlation, score, finding, remediation, raw-memory, archive/evidence semantic, or collector
privilege change is introduced.

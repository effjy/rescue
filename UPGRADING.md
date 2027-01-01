# Upgrading Rescue

Upgrade `rescue` and `rescue-collector` together. They share a live collector protocol/snapshot compatibility boundary and should come from the same exact release package.

## Configuration preservation

System installation deliberately preserves an existing administrator-owned `/etc/rescue/rescue.conf`; upgrades do **not** auto-merge or overwrite it.

Every install refreshes the current package defaults at:

```text
/etc/rescue/rescue.conf.defaults
```

After an upgrade, review any local differences explicitly:

```bash
diff -u /etc/rescue/rescue.conf /etc/rescue/rescue.conf.defaults
```

`rescue.conf.example` is the authoritative packaged default configuration and `rescue --dump-default-config` emits the same bytes. Missing keys in an older config retain the current in-memory defaults unless another source overrides them.

## Operational verification

After installation, run:

```bash
rescue doctor --collector socket --require-collector
```

If the complete default operator profile created by `rescue baseline setup` exists and no explicit baseline/evidence paths override it, Doctor evaluates the same signed baseline/public-key/evidence-private-key profile used by bare `rescue`.

## Current compatibility boundary

Collector protocol remains v13 and collector snapshot schema remains v13. Upgrade application and collector together; do not mix binaries from different releases. Existing signed baseline/Evidence formats and the read-only collector privilege boundary remain governed by the current release documentation and `docs/current-contract.md`.

`sudo make install` still executes build-tree code as root; strengthening that installation trust boundary is a separate planned hardening slice and is not claimed solved by configuration upgrade consistency.

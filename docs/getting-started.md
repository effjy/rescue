# Your first RESCUE watch

This guide uses Ubuntu 24.04 with systemd. You can build RESCUE and read the
defaults before deciding whether to install the collector.

## Build without installing

Install the dependencies once. Run the remaining build commands as your regular user.

```bash
sudo apt update
sudo apt install git build-essential pkg-config python3 libssl-dev zlib1g-dev libncurses-dev libpipewire-0.3-dev
git clone https://github.com/effjy/rescue.git
cd rescue
sha256sum --quiet -c SHA256SUMS
make -j4
./rescue --help
./rescue --dump-default-config
```

The two executables are `rescue` (the terminal application) and
`rescue-collector` (the read-only collector). Keep them on the same version.
Without the PipeWire development package, the build uses the fallback profile
and native PipeWire observations are unavailable.

To exercise the installer in a temporary staging directory without changing
host services, run `make install-check`. See [Building](../BUILDING.md) for
the unit, integration and release checks.

## Install the collector

The system install runs code from the build directory as root. Review the
[Makefile](../Makefile), [service policy](../packaging/systemd/rescue-collector.service)
and [upgrade notes](../UPGRADING.md) first. Use a checkout you trust and
keep it under your control throughout the installation.

The `rescue` group grants access to privileged observations. Check that any
existing group with this name has the intended membership. On a first
installation, create the group if needed and add only the operator account.

```bash
getent group rescue || sudo groupadd --system rescue
sudo usermod -aG rescue "$(id -un)"
make build/rescue-systemd-upgrade
sudo make install
sudo make verify-install
```

The default install puts the programs in `/usr/local/bin`, configures the
socket at `/run/rescue/collector.sock` and enables socket activation. It is
normal for the service to exit when idle while the socket remains active.

**Sign out and back in** after changing group membership. Run the monitor
and baseline commands as the operator so they use that account's home directory.

## Choose your reference state

Reports default to the current directory. Work in a private directory outside
the checkout.

```bash
id -nG
install -d -m 700 "$HOME/rescue-watches"
cd "$HOME/rescue-watches"
rescue doctor --collector socket --require-collector
```

Check that `rescue` appears in your groups. Doctor exits with `0` when ready,
`2` for warnings or degraded conditions, and `3` for failed preflight checks.
Read the messages and resolve collector or permission errors before proceeding.

When you know what should be running on the machine, capture a candidate.

```bash
rescue baseline setup
```

Review the inventory in the terminal. Type `APPROVE` only if the candidate
represents the state you want to trust. Any other answer cancels before
creating keys or replacing an existing baseline. Signing a compromised state
would preserve it as your reference.

The guided setup uses `~/approved.baseline`, a baseline signing pair and a
separate evidence signing pair. Keep the private keys, baseline, session
archives and reports out of public issues and source control.

## Start, detach and resume

Check the signing profile and collector, then start a watch.

```bash
rescue doctor --collector socket --require-collector
rescue
```

Press **i** to investigate a process, **R** to save a report or **h** for help.
Press **d** to leave the watch running in the background. List the active
sessions with `rescue --resume`, then replace `SESSION_ID` with the listed ID.

```bash
rescue --resume SESSION_ID
```

Press **q** and choose the stop option to finish the watch. A detached watch
continues collecting. Review the [assessment state](0.7.12-assessment-validity.md)
alongside any findings, especially when required coverage is incomplete.

## Upgrade or remove

After upgrading both binaries, compare your active settings with the current defaults.

```bash
diff -u /etc/rescue/rescue.conf /etc/rescue/rescue.conf.defaults
```

To remove the system installation, finish active watches and run
`sudo make uninstall` from the trusted source directory. The active
configuration, operator keys, baseline and saved evidence remain yours to manage.

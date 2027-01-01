<p align="center">
  <img src="rescue.svg" width="88" alt="">
</p>
<h1 align="center">RESCUE</h1>
<p align="center"><strong>A live Linux integrity monitor for the terminal</strong></p>
<p align="center">
  <a href="https://github.com/effjy/rescue/releases/tag/v0.7.18-r1">0.7.18-r1</a> &nbsp;·&nbsp;
  C++17 &nbsp;·&nbsp; ncurses &nbsp;·&nbsp; systemd &nbsp;·&nbsp;
  <a href="../LICENSE">MIT</a>
</p>
<p align="center">
  <a href="#build-and-inspect">Build</a> &nbsp;·&nbsp;
  <a href="../docs/getting-started.md">First watch</a> &nbsp;·&nbsp;
  <a href="../ARCHITECTURE.md">Architecture</a> &nbsp;·&nbsp;
  <a href="../SECURITY.md">Security</a> &nbsp;·&nbsp;
  <a href="../docs/README.md">Documentation</a>
</p>

**A new port opens on your machine. Which process owns it? Was it listening
when you approved the baseline?** RESCUE brings those observations together
and shows where the evidence runs out.

Watch processes, network sockets, executable memory, startup entries and
critical files as they change. Investigate signs of malware, spyware or
remote access, then save an HTML report while monitoring continues.

## Follow a new listener

Suppose a service starts listening on TCP port 8080 after calibration.

| Question | What RESCUE can show |
| --- | --- |
| Was it expected? | A listener absent from the runtime baseline is flagged for review. A legitimate service update can explain the change. |
| Who owns the socket? | When visible, the socket is matched to a PID **and process start time** so a reused PID cannot silently inherit the previous owner’s history. |
| What else changed? | Inspect the process and its executable mappings alongside recent changes to files and startup entries. |
| Can I rely on this observation? | The coverage record shows where a sensor, missing event or incomplete view limits the assessment. |

The terminal runs as your user. A separate, read-only collector provides
privileged observations over a local socket. RESCUE leaves decisions about
stopping processes, quarantining files and blocking traffic to you.

## Build and inspect

**[Download 0.7.18-r1 (.tar.gz)](https://github.com/effjy/rescue/releases/download/v0.7.18-r1/rescue-0.7.18-main-f6ad08d.tar.gz)** · [SHA-256 checksum](https://github.com/effjy/rescue/releases/download/v0.7.18-r1/rescue-0.7.18-main-f6ad08d.tar.gz.sha256)

To build the same release with Git on Ubuntu 24.04, run these commands as your normal user.

```bash
sudo apt update
sudo apt install git build-essential pkg-config python3 libssl-dev zlib1g-dev libncurses-dev libpipewire-0.3-dev
git clone --branch v0.7.18-r1 --depth 1 https://github.com/effjy/rescue.git
cd rescue
sha256sum --quiet -c SHA256SUMS
make -j4
./rescue --help
./rescue --dump-default-config
```

These commands leave the collector uninstalled and your baseline untouched.
Follow the [first watch guide](../docs/getting-started.md) to install the
socket, review a baseline and start monitoring. For an existing installation,
read [Upgrading](../UPGRADING.md) before changing your configuration.

## At the terminal

| Key | During a watch |
| --- | --- |
| <kbd>i</kbd> | Investigate a process. Press again or use the arrow keys to cycle. |
| <kbd>R</kbd> | Write a full HTML report and keep watching. |
| <kbd>p</kbd> | Pause the scrolling list. Collection continues. |
| <kbd>d</kbd> | Detach the terminal. List active watches with `rescue --resume`. |
| <kbd>q</kbd> | Choose whether to detach or stop. |
| <kbd>h</kbd> | Show the full help panel. |

**Read the assessment before the score.** During calibration the assessment
is `INADMISSIBLE`. A gap in required coverage can leave it `DEGRADED` even
when the score looks reassuring. `VALIDATED` means the required checks passed.
No score or state can certify a clean host.

## Inside 0.7.18-r1

Revision `r1` fixes Clang builds of the Linux Netlink and PipeWire code and
makes the watch and evidence tests more reliable. RESCUE still reports
`0.7.18` because `r1` identifies the source package revision.

The built-in defaults now come directly from [rescue.conf.example](../rescue.conf.example).
Upgrades preserve your active configuration and refresh a separate file for
comparison. Doctor and Monitor use the same complete default signing profile.

[Release notes](https://github.com/effjy/rescue/releases/tag/v0.7.18-r1) · [Changelog](../CHANGELOG.md) · [Build and test](../BUILDING.md) · [Assessment states](../docs/0.7.12-assessment-validity.md) · [Contributing](../CONTRIBUTING.md)

[![Build and tests](https://github.com/effjy/rescue/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/effjy/rescue/actions/workflows/ci.yml)

[Jean-François Lachance-Caumartin](https://github.com/effjy) · [MIT license](../LICENSE) · [Copyright notices](../NOTICE)

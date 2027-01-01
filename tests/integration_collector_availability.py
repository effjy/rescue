#!/usr/bin/env python3
"""Verify slow/silent collector clients cannot monopolize the main event loop."""

from __future__ import annotations

import grp
import os
from pathlib import Path
import select
import socket
import struct
import subprocess
import sys
import tempfile
import time

MAGIC = 0x52534341
PROTOCOL = 13
HEADER = struct.Struct("!IHHQII")
FRAGMENT = 0x80000000
PACKET_PAYLOAD = 48 * 1024
PING_REQUEST = 1
SNAPSHOT_REQUEST = 2
PONG_RESPONSE = 101
ERROR_RESPONSE = 199


def frame(message_type: int, sequence: int, payload: bytes = b"{}", *,
          flags: int = 0, total: int | None = None) -> bytes:
    logical = len(payload) if total is None else total
    return HEADER.pack(MAGIC, PROTOCOL, message_type, sequence, logical, flags) + payload


def receive_frame(client: socket.socket) -> tuple[int, int, bytes, int, int]:
    packet = client.recv(65536)
    if len(packet) < HEADER.size:
        raise RuntimeError("collector availability response was truncated")
    magic, version, message_type, sequence, total, flags = HEADER.unpack(packet[: HEADER.size])
    if magic != MAGIC or version != PROTOCOL:
        raise RuntimeError("collector availability response identity was invalid")
    return message_type, sequence, packet[HEADER.size :], flags, total


def timed_ping(path: str, sequence: int) -> float:
    client = socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET)
    client.settimeout(1.0)
    try:
        client.connect(path)
        started = time.monotonic()
        client.sendall(frame(PING_REQUEST, sequence))
        message_type, response_sequence, payload, flags, total = receive_frame(client)
        elapsed = time.monotonic() - started
        if (
            message_type != PONG_RESPONSE
            or response_sequence != sequence
            or flags != 0
            or total != len(payload)
        ):
            raise RuntimeError("collector availability ping returned an invalid response")
        return elapsed
    finally:
        client.close()


def wait_for_socket(path: Path, process: subprocess.Popen[str]) -> None:
    deadline = time.monotonic() + 5.0
    while time.monotonic() < deadline:
        if process.poll() is not None:
            stdout, stderr = process.communicate()
            raise RuntimeError(f"collector exited before publishing socket: {stdout} {stderr}")
        if path.exists():
            time.sleep(0.05)
            return
        time.sleep(0.01)
    raise RuntimeError("collector did not publish its socket")


def require_fast(label: str, elapsed: float, limit: float = 0.75) -> None:
    if elapsed >= limit:
        raise RuntimeError(f"{label} delayed a valid ping for {elapsed:.3f}s")


def main() -> int:
    if len(sys.argv) != 2:
        print(f"Usage: {sys.argv[0]} ./rescue-collector", file=sys.stderr)
        return 2
    collector_binary = str(Path(sys.argv[1]).resolve())

    fixture: Path | None = None
    home = Path.home()
    if home == Path("/root") or Path("/home") in home.parents:
        fixture = home / ".config/systemd/user" / f"rescue-availability-test-{os.getpid()}"
        fixture.mkdir(parents=True, exist_ok=False)
        for index in range(1400):
            (fixture / f"fixture-{index:04d}.service").write_text(
                "[Unit]\nDescription=" + "x" * 96 + str(index)
                + "\n[Service]\nExecStart=/bin/true\n",
                encoding="utf-8",
            )

    collector: subprocess.Popen[str] | None = None
    silent: socket.socket | None = None
    slow: socket.socket | None = None
    nonreader: socket.socket | None = None
    try:
        with tempfile.TemporaryDirectory(prefix="rescue-collector-availability-") as directory:
            socket_path = Path(directory) / "collector.sock"
            collector = subprocess.Popen(
                [
                    collector_binary,
                    "--allow-non-root",
                    "--socket",
                    str(socket_path),
                    "--socket-group",
                    grp.getgrgid(os.getegid()).gr_name,
                    "--no-process-events",
                    "--no-network-events",
                    "--idle-exit-ms",
                    "0",
                ],
                text=True,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
            )
            wait_for_socket(socket_path, collector)

            # Reproduce the external review's confirmed geometry: one connected client
            # sends nothing while a second valid ping must still complete promptly.
            silent = socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET)
            silent.connect(str(socket_path))
            time.sleep(0.10)
            silent_ping = timed_ping(str(socket_path), 11)
            require_fast("silent client", silent_ping)

            # A request fragmented across multiple transport packets may pause between
            # fragments without monopolizing unrelated clients. The oversized Ping
            # payload is intentionally invalid only after complete reassembly.
            slow = socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET)
            slow.settimeout(1.0)
            slow.connect(str(socket_path))
            total = PACKET_PAYLOAD + 1
            slow.sendall(frame(
                PING_REQUEST, 22, b"x" * PACKET_PAYLOAD, flags=FRAGMENT, total=total
            ))
            fragmented_ping = timed_ping(str(socket_path), 12)
            require_fast("paused fragmented client", fragmented_ping)
            time.sleep(0.20)
            slow.sendall(frame(
                PING_REQUEST, 22, b"y", flags=FRAGMENT | PACKET_PAYLOAD, total=total
            ))
            message_type, response_sequence, _payload, _flags, _total = receive_frame(slow)
            if message_type != ERROR_RESPONSE or response_sequence != 22:
                raise RuntimeError("collector did not finish the delayed fragmented request")
            slow.close()
            slow = None

            # A client that requests a large snapshot and then refuses to read must not
            # hold the server inside a blocking send. Wait until at least one response
            # packet is queued without consuming it; this isolates response backpressure
            # from snapshot-generation time (which is intentionally much slower under
            # ASan/UBSan instrumentation). The bounded receive buffer ensures the full
            # multi-packet response cannot be absorbed while the client remains unread.
            nonreader = socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET)
            nonreader.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 64 * 1024)
            nonreader.connect(str(socket_path))
            nonreader.sendall(frame(SNAPSHOT_REQUEST, 33))
            readable, _, _ = select.select([nonreader], [], [], 10.0)
            if not readable:
                raise RuntimeError("collector did not begin the non-reading snapshot response")
            nonreader_ping = timed_ping(str(socket_path), 13)
            require_fast("non-reading response client", nonreader_ping)

            print(
                "Collector client-availability regression passed: "
                f"silent={silent_ping * 1000:.2f}ms; "
                f"fragmented={fragmented_ping * 1000:.2f}ms; "
                f"nonreader={nonreader_ping * 1000:.2f}ms."
            )
    except (OSError, RuntimeError, subprocess.SubprocessError) as error:
        print(f"Collector client-availability integration failed: {error}", file=sys.stderr)
        return 1
    finally:
        for client in (silent, slow, nonreader):
            if client is not None:
                try:
                    client.close()
                except OSError:
                    pass
        if collector is not None and collector.poll() is None:
            collector.terminate()
            try:
                collector.communicate(timeout=3)
            except subprocess.TimeoutExpired:
                collector.kill()
                collector.communicate()
        if fixture is not None:
            for child in fixture.iterdir():
                child.unlink()
            fixture.rmdir()

    return 0


if __name__ == "__main__":
    raise SystemExit(main())

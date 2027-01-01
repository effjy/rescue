#!/usr/bin/env python3
"""Verify watch leases, idle exit, and systemd-style socket reactivation."""

from __future__ import annotations

import grp
import os
from pathlib import Path
import socket
import struct
import subprocess
import sys
import tempfile
import time

MAGIC = 0x52534341
PROTOCOL = 13
WATCH_LEASE_REQUEST = 5
WATCH_LEASE_RESPONSE = 105
HEADER = struct.Struct("!IHHQII")


def frame(message_type: int, sequence: int, payload: bytes) -> bytes:
    return HEADER.pack(MAGIC, PROTOCOL, message_type, sequence, len(payload), 0) + payload


def receive_frame(client: socket.socket) -> tuple[int, int, bytes]:
    packet = client.recv(65536)
    if len(packet) < HEADER.size:
        raise RuntimeError("collector lifecycle response was truncated")
    magic, version, message_type, sequence, length, flags = HEADER.unpack(packet[: HEADER.size])
    payload = packet[HEADER.size :]
    if magic != MAGIC or version != PROTOCOL or flags != 0 or len(payload) != length:
        raise RuntimeError("collector lifecycle response header was invalid")
    return message_type, sequence, payload


def acquire_lease(path: str, sequence: int = 1, existing: socket.socket | None = None) -> socket.socket:
    client = existing or socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET)
    client.settimeout(5)
    if existing is None:
        client.connect(path)
    client.sendall(frame(WATCH_LEASE_REQUEST, sequence, b"{}"))
    message_type, response_sequence, payload = receive_frame(client)
    if message_type != WATCH_LEASE_RESPONSE or response_sequence != sequence or payload != b'{"status":"leased"}':
        raise RuntimeError("collector did not acknowledge the watch lease")
    return client


def wait_for_path(path: Path, process: subprocess.Popen[str], timeout: float = 5.0) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if path.exists():
            return
        if process.poll() is not None:
            stdout, stderr = process.communicate()
            raise RuntimeError(f"collector exited before publishing socket: {stdout} {stderr}")
        time.sleep(0.02)
    raise RuntimeError("collector did not publish its socket")


def wait_for_clean_exit(process: subprocess.Popen[str], timeout: float = 5.0) -> tuple[str, str]:
    try:
        return process.communicate(timeout=timeout)
    except subprocess.TimeoutExpired as error:
        process.kill()
        process.communicate()
        raise RuntimeError("collector did not exit after the final watch lease closed") from error


def collector_args(binary: str, socket_path: str) -> list[str]:
    return [
        binary,
        "--allow-non-root",
        "--socket",
        socket_path,
        "--socket-group",
        grp.getgrgid(os.getegid()).gr_name,
        "--no-process-events",
        "--no-network-events",
        "--idle-exit-ms",
        "300",
    ]


def start_activated(binary: str, socket_path: str, listener_fd: int) -> subprocess.Popen[str]:
    wrapper = r'''
import os
import sys
source = int(sys.argv[1])
if source != 3:
    os.dup2(source, 3, inheritable=True)
    os.close(source)
else:
    os.set_inheritable(3, True)
os.environ["LISTEN_PID"] = str(os.getpid())
os.environ["LISTEN_FDS"] = "1"
os.environ.pop("LISTEN_FDNAMES", None)
os.execv(sys.argv[2], sys.argv[2:])
'''
    return subprocess.Popen(
        [sys.executable, "-c", wrapper, str(listener_fd), *collector_args(binary, socket_path)],
        pass_fds=(listener_fd,),
        text=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )


def main() -> int:
    if len(sys.argv) != 2:
        print("usage: integration_collector_lifecycle.py RESCUE_COLLECTOR", file=sys.stderr)
        return 2
    binary = os.path.abspath(sys.argv[1])

    try:
        with tempfile.TemporaryDirectory(prefix="rescue-collector-lifecycle-") as root:
            root_path = Path(root)

            # A normal self-bound collector must stay alive while a watch lease is open,
            # then exit normally and remove its owned socket after the lease closes.
            self_path = root_path / "self.sock"
            self_process = subprocess.Popen(
                collector_args(binary, str(self_path)),
                text=True,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
            )
            wait_for_path(self_path, self_process)
            lease = acquire_lease(str(self_path))
            time.sleep(0.8)
            if self_process.poll() is not None:
                raise RuntimeError("collector exited while an active watch lease remained open")
            lease.close()
            stdout, stderr = wait_for_clean_exit(self_process)
            if self_process.returncode != 0 or "idle watch-lease timeout" not in stdout or stderr:
                raise RuntimeError(f"self-bound collector idle exit failed: {stdout} {stderr}")
            if self_path.exists():
                raise RuntimeError("self-bound collector did not remove its owned socket")

            # Simulate systemd holding the activation socket. The collector must inherit
            # fd 3, exit after its lease closes without unlinking the socket, and be able
            # to reactivate for a connection queued while no collector process exists.
            activated_path = root_path / "activated.sock"
            listener = socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET)
            listener.bind(str(activated_path))
            listener.listen(16)
            try:
                first = start_activated(binary, str(activated_path), listener.fileno())
                first_lease = acquire_lease(str(activated_path), 11)
                first_lease.close()
                stdout, stderr = wait_for_clean_exit(first)
                if first.returncode != 0 or "activation=systemd-socket" not in stdout or stderr:
                    raise RuntimeError(f"first activated collector failed: {stdout} {stderr}")
                if not activated_path.exists():
                    raise RuntimeError("activated collector unlinked the manager-owned socket")

                queued = socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET)
                queued.settimeout(5)
                queued.connect(str(activated_path))
                second = start_activated(binary, str(activated_path), listener.fileno())
                second_lease = acquire_lease(str(activated_path), 22, queued)
                second_lease.close()
                stdout, stderr = wait_for_clean_exit(second)
                if second.returncode != 0 or "activation=systemd-socket" not in stdout or stderr:
                    raise RuntimeError(f"reactivated collector failed: {stdout} {stderr}")
            finally:
                listener.close()
                try:
                    activated_path.unlink()
                except FileNotFoundError:
                    pass
    except (OSError, RuntimeError, subprocess.SubprocessError) as error:
        print(f"Collector lifecycle integration failed: {error}", file=sys.stderr)
        return 1

    print("Collector watch-lease idle exit and socket reactivation integration passed.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

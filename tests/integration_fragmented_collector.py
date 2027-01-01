#!/usr/bin/env python3
"""Exercise a real collector snapshot that must cross multiple SOCK_SEQPACKET packets."""

from __future__ import annotations

import json
import os
from pathlib import Path
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
import time

MAGIC = 0x52534341
PROTOCOL = 13
HEADER = struct.Struct(">IHHQII")
FRAGMENT = 0x80000000
OFFSET_MASK = 0x7FFFFFFF
SNAPSHOT_REQUEST = 2
SNAPSHOT_RESPONSE = 102
ERROR_RESPONSE = 199


def fail(message: str, collector: subprocess.Popen[str] | None = None) -> None:
    if collector is not None:
        collector.terminate()
        try:
            stdout, stderr = collector.communicate(timeout=3)
        except subprocess.TimeoutExpired:
            collector.kill()
            stdout, stderr = collector.communicate()
        if stdout:
            print(stdout, file=sys.stderr)
        if stderr:
            print(stderr, file=sys.stderr)
    raise RuntimeError(message)


def receive_logical_frame(connection: socket.socket) -> tuple[int, int, bytes, int]:
    output = bytearray()
    expected_offset = 0
    expected_type: int | None = None
    expected_sequence: int | None = None
    expected_total: int | None = None
    packets = 0

    while True:
        packet = connection.recv(65536)
        packets += 1
        if not packet:
            raise RuntimeError("collector closed before completing fragmented response")
        if len(packet) < HEADER.size:
            raise RuntimeError("collector returned a truncated transport packet")
        magic, version, message_type, sequence, total_length, flags = HEADER.unpack(
            packet[: HEADER.size]
        )
        payload = packet[HEADER.size :]
        if magic != MAGIC or version != PROTOCOL:
            raise RuntimeError("collector returned unexpected protocol identity")

        if flags == 0:
            if packets != 1 or len(payload) != total_length:
                raise RuntimeError("invalid unfragmented collector frame")
            return message_type, sequence, payload, packets

        if not flags & FRAGMENT:
            raise RuntimeError("collector used unsupported transport flags")
        offset = flags & OFFSET_MASK
        if offset != expected_offset:
            raise RuntimeError("collector fragments are not contiguous")
        if expected_type is None:
            expected_type = message_type
            expected_sequence = sequence
            expected_total = total_length
        elif (
            message_type != expected_type
            or sequence != expected_sequence
            or total_length != expected_total
        ):
            raise RuntimeError("collector fragment metadata changed mid-frame")
        output.extend(payload)
        expected_offset += len(payload)
        if expected_total is not None and expected_offset == expected_total:
            return expected_type, expected_sequence or 0, bytes(output), packets
        if expected_total is not None and expected_offset > expected_total:
            raise RuntimeError("collector fragment data exceeds declared length")


def main() -> int:
    if len(sys.argv) != 2:
        print(f"Usage: {sys.argv[0]} ./rescue-collector", file=sys.stderr)
        return 2
    collector_binary = str(Path(sys.argv[1]).resolve())

    home = Path.home()
    if home != Path("/root") and Path("/home") not in home.parents:
        print("Fragmented collector integration skipped: home is outside /root and /home")
        return 0

    fixture = home / ".config/systemd/user" / f"rescue-fragment-test-{os.getpid()}"
    fixture.mkdir(parents=True, exist_ok=False)
    try:
        for index in range(1400):
            (fixture / f"fixture-{index:04d}.service").write_text(
                "[Unit]\nDescription=" + "x" * 96 + str(index)
                + "\n[Service]\nExecStart=/bin/true\n",
                encoding="utf-8",
            )

        with tempfile.TemporaryDirectory(prefix="rescue-fragment-") as directory:
            socket_path = str(Path(directory) / "collector.sock")
            collector = subprocess.Popen(
                [
                    collector_binary,
                    "--allow-non-root",
                    "--socket",
                    socket_path,
                    "--socket-group",
                    "",
                    "--socket-mode",
                    "0600",
                    "--no-process-events",
                    "--no-network-events",
                ],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
            )
            deadline = time.monotonic() + 5
            while not Path(socket_path).exists():
                if collector.poll() is not None:
                    fail("collector exited before creating its socket", collector)
                if time.monotonic() >= deadline:
                    fail("collector socket did not appear", collector)
                time.sleep(0.02)

            with socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET) as connection:
                connection.settimeout(30)
                connection.connect(socket_path)
                request_payload = b"{}"
                connection.sendall(
                    HEADER.pack(
                        MAGIC,
                        PROTOCOL,
                        SNAPSHOT_REQUEST,
                        1,
                        len(request_payload),
                        0,
                    )
                    + request_payload
                )
                message_type, sequence, payload, packets = receive_logical_frame(connection)

            collector.terminate()
            stdout, stderr = collector.communicate(timeout=5)
            if message_type == ERROR_RESPONSE:
                fail("collector returned error: " + payload.decode("utf-8", "replace"))
            if message_type != SNAPSHOT_RESPONSE or sequence != 1:
                fail("collector returned the wrong logical response")
            if packets < 2:
                fail("large snapshot did not exercise fragmented transport")
            document = json.loads(payload)
            if document.get("schema_version") != 13:
                fail("fragmented snapshot did not decode as schema v13")
            if "memory_maps_b64" not in document:
                fail("fragmented snapshot omitted executable-memory inventory")
            if len(payload) <= 64 * 1024:
                fail("snapshot fixture was unexpectedly too small")
            if collector.returncode not in (0, -15):
                print(stdout, file=sys.stderr)
                print(stderr, file=sys.stderr)
                fail(f"collector exited with status {collector.returncode}")
            print(
                f"Fragmented collector integration passed: {len(payload)} bytes "
                f"across {packets} packets."
            )
    finally:
        shutil.rmtree(fixture, ignore_errors=True)
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except Exception as error:  # noqa: BLE001 - test harness needs one clear failure
        print(f"FAIL: {error}", file=sys.stderr)
        raise SystemExit(1)

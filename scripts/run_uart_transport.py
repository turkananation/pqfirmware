#!/usr/bin/env python3
"""Drives one framed request through the RV32 UART command transport.

Host-side development tool, not firmware. It starts qemu with a unix-socket
chardev attached to the 16550, waits for the firmware's "transport: listening"
marker, sends one framed request (quote command by default), collects the
UART output, and validates the response frame: magic, version, kind, sequence,
payload length, CRC-32C, the quote body fields and the LMS signature length.

The LMS signature itself is verified on target before it is sent (the BSP sign
hook does sign-then-verify with the same LMS verifier secure boot uses), so
this script checks framing and quote contents, not the signature.

Usage:
  scripts/run_uart_transport.py --qemu qemu-system-riscv32 \
      --elf build-pqfw/rv32/pqfw_firmware_rv32.elf
"""

import argparse
import errno
import os
import socket
import struct
import subprocess
import sys
import tempfile
import time

FRAME_MAGIC = 0x5046
FRAME_VERSION = 1
FRAME_KIND_REQUEST = 1
FRAME_KIND_RESPONSE = 2
HEADER_BYTES = 12
CRC_BYTES = 4
MAX_PAYLOAD = 4096

CMD_ATTEST_QUOTE = 0x0003
QUOTE_BODY_BYTES = 80
LMS_H5_SIGNATURE_BYTES = 1292


def crc32c(data):
    crc = 0xFFFFFFFF
    for byte in data:
        crc ^= byte
        for _ in range(8):
            crc = (crc >> 1) ^ (0x82F63B78 if crc & 1 else 0)
    return crc ^ 0xFFFFFFFF


def build_frame(kind, sequence, payload):
    header = struct.pack(">HBB I H H", FRAME_MAGIC, FRAME_VERSION, kind,
                         sequence, len(payload), 0)
    body = header + payload
    return body + struct.pack(">I", crc32c(body))


def parse_frames(data):
    """Returns every valid frame found by scanning the byte stream."""
    frames = []
    offset = 0
    while offset + HEADER_BYTES + CRC_BYTES <= len(data):
        magic, version, kind, sequence, length, reserved = struct.unpack(
            ">HBB I H H", data[offset:offset + HEADER_BYTES])
        if (magic != FRAME_MAGIC or version != FRAME_VERSION or
                kind not in (1, 2, 3, 4) or reserved != 0 or
                length > MAX_PAYLOAD or
                offset + HEADER_BYTES + length + CRC_BYTES > len(data)):
            offset += 1
            continue
        end = offset + HEADER_BYTES + length
        crc = struct.unpack(">I", data[end:end + CRC_BYTES])[0]
        if crc != crc32c(data[offset:end]):
            offset += 1
            continue
        frames.append({
            "kind": kind,
            "sequence": sequence,
            "payload": data[offset + HEADER_BYTES:end],
            "raw": data[offset:end + CRC_BYTES],
        })
        offset = end + CRC_BYTES
    return frames


def connect(path, deadline):
    while time.monotonic() < deadline:
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        try:
            sock.connect(path)
            return sock
        except OSError as error:
            sock.close()
            if error.errno not in (errno.ENOENT, errno.ECONNREFUSED):
                raise
            time.sleep(0.05)
    return None


def read_until(sock, marker, deadline):
    data = b""
    sock.settimeout(0.2)
    while marker not in data and time.monotonic() < deadline:
        try:
            chunk = sock.recv(4096)
        except socket.timeout:
            continue
        except ConnectionResetError:
            break
        if not chunk:
            break
        data += chunk
    return data


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--qemu", default="qemu-system-riscv32")
    parser.add_argument("--elf", default="build-pqfw/rv32/pqfw_firmware_rv32.elf")
    parser.add_argument("--svn", type=int, default=3)
    parser.add_argument("--nonce", default="000102030405060708090a0b0c0d0e0f"
                                     "101112131415161718191a1b1c1d1e1f")
    parser.add_argument("--timeout", type=float, default=120.0)
    args = parser.parse_args()

    nonce = bytes.fromhex(args.nonce)
    if len(nonce) != 32:
        parser.error("--nonce must be 32 bytes of hex")
    request = build_frame(
        FRAME_KIND_REQUEST, 7,
        struct.pack(">H", CMD_ATTEST_QUOTE) + nonce)

    with tempfile.TemporaryDirectory(prefix="pqfw-uart-") as workdir:
        sock_path = os.path.join(workdir, "serial.sock")
        command = [
            args.qemu, "-machine", "virt", "-bios", "none", "-kernel",
            args.elf, "-display", "none", "-monitor", "none",
            "-chardev",
            f"socket,id=ser0,path={sock_path},server=on,wait=on",
            "-serial", "chardev:ser0",
        ]
        qemu = subprocess.Popen(command, stdin=subprocess.DEVNULL,
                                stdout=subprocess.DEVNULL,
                                stderr=subprocess.DEVNULL)
        deadline = time.monotonic() + args.timeout
        output = b""
        try:
            sock = connect(sock_path, deadline)
            if sock is None:
                print("FAIL: could not connect to the qemu serial socket")
                qemu.kill()
                return 1
            output = read_until(sock, b"transport: listening", deadline)
            if b"transport: listening" not in output:
                print("FAIL: firmware never reached the transport marker")
                return 1
            sock.sendall(request)
            sock.settimeout(0.5)
            while time.monotonic() < deadline:
                try:
                    chunk = sock.recv(4096)
                except socket.timeout:
                    continue
                except ConnectionResetError:
                    break
                if not chunk:
                    break
                output += chunk
            sock.close()
        finally:
            try:
                exit_code = qemu.wait(timeout=args.timeout)
            except subprocess.TimeoutExpired:
                qemu.kill()
                exit_code = -1

    text = output.decode("latin-1")
    for line in text.splitlines():
        if line.startswith(("secure boot", "transport", "boot:", "stack")):
            print(line)

    frames = parse_frames(output)
    responses = [frame for frame in frames
                 if frame["kind"] == FRAME_KIND_RESPONSE and
                 frame["sequence"] == 7]
    if not responses:
        print("FAIL: no response frame with sequence 7")
        return 1
    payload = responses[0]["payload"]
    if len(payload) < QUOTE_BODY_BYTES:
        print(f"FAIL: quote payload too short ({len(payload)} bytes)")
        return 1
    version, svn, stages, algorithm = struct.unpack(">IIII",
                                                    payload[:16])
    quote_nonce = payload[16:48]
    signature = payload[QUOTE_BODY_BYTES:]
    checks = {
        "quote version": version == 1,
        "quote svn": svn == args.svn,
        "stage count": stages >= 1,
        "algorithm is LMS": algorithm == 3,
        "nonce echoed": quote_nonce == nonce,
        "LMS h=5 signature length": len(signature) == LMS_H5_SIGNATURE_BYTES,
        "firmware passed": "boot: PASS" in text,
        "qemu exit 0": exit_code == 0,
    }
    failed = [name for name, ok in checks.items() if not ok]
    for name, ok in checks.items():
        print(f"  {'PASS' if ok else 'FAIL'}  {name}")
    print(f"quote measurement: {payload[48:80].hex()}")
    if failed:
        print(f"RESULT: FAIL ({', '.join(failed)})")
        return 1
    print("RESULT: PASS (framed UART request answered with a verified LMS quote)")
    return 0


if __name__ == "__main__":
    sys.exit(main())

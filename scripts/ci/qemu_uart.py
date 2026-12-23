#!/usr/bin/env python3
"""Boots a qemu image with a unix-socket UART and exchanges raw bytes.

Shared by the protocol-conformance and attestation jobs. It starts qemu with a
socket chardev attached to the 16550, waits for the firmware's
"transport: listening" marker, sends one request blob, collects everything the
firmware writes until qemu exits, and returns the raw byte stream (console text
and binary frames interleaved - callers parse frames out of it).

Emulation only: qemu is not the PQForge device.
"""

from __future__ import annotations

import errno
import os
import socket
import subprocess
import tempfile
import time


def _connect(path, deadline):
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


def _read_until(sock, marker, deadline):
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


def exchange(qemu, elf, request, timeout=180.0, marker=b"transport: listening"):
    """Returns (raw_output, qemu_exit_code)."""
    with tempfile.TemporaryDirectory(prefix="pqfw-uart-") as workdir:
        sock_path = os.path.join(workdir, "serial.sock")
        command = [
            qemu, "-machine", "virt", "-bios", "none", "-kernel", elf,
            "-display", "none", "-monitor", "none",
            "-chardev", f"socket,id=ser0,path={sock_path},server=on,wait=on",
            "-serial", "chardev:ser0",
        ]
        process = subprocess.Popen(
            command, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL)
        deadline = time.monotonic() + timeout
        output = b""
        try:
            sock = _connect(sock_path, deadline)
            if sock is None:
                process.kill()
                return output, -1
            output = _read_until(sock, marker, deadline)
            if marker not in output:
                sock.close()
                process.kill()
                return output, -1
            sock.sendall(request)
            sock.settimeout(0.5)
            while time.monotonic() < deadline:
                try:
                    chunk = sock.recv(4096)
                except socket.timeout:
                    if process.poll() is not None:
                        break
                    continue
                except ConnectionResetError:
                    break
                if not chunk:
                    break
                output += chunk
            sock.close()
        finally:
            try:
                code = process.wait(timeout=30)
            except subprocess.TimeoutExpired:
                process.kill()
                code = -1
    return output, code

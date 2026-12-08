"""
protocol.py - Shared networking constants and helper functions for LAN Study Hub.

Concepts demonstrated:
1. Dual-Channel Architecture (inspired by FTP):
   - CONTROL_PORT (5000): TCP port for authentication, chat, DMs, and FTP commands.
   - DATA_PORT    (5001): TCP port strictly for raw binary file transfers.
2. Application-Layer Framing:
   - TCP is a byte stream (not message-based), so JSON control messages are
     terminated with a newline ('\\n') to clearly separate each message.
3. Data Integrity:
   - SHA-256 hashing checks that uploaded/downloaded files are not corrupted.
"""

import hashlib
import json
import socket

CONTROL_PORT = 5000
DATA_PORT = 5001
BUFFER_SIZE = 4096


def get_local_ip() -> str:
    """Return this machine's LAN/Wi-Fi IPv4 address (falls back to 127.0.0.1)."""
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        # UDP connect() does not send packets; it only asks the OS which
        # local network interface would be used to reach an external IP.
        sock.connect(("8.8.8.8", 80))
        return sock.getsockname()[0]
    except OSError:
        return "127.0.0.1"
    finally:
        sock.close()


def send_json(sock: socket.socket, payload: dict) -> None:
    """Serialize a Python dict to newline-delimited JSON and send over TCP."""
    raw = (json.dumps(payload) + "\n").encode("utf-8")
    sock.sendall(raw)


def recv_json(sock: socket.socket, rx_buffer: bytearray) -> dict | None:
    """
    Read one complete newline-terminated JSON message from a TCP socket.
    Returns None if the remote peer closed the connection cleanly.
    """
    while True:
        newline_index = rx_buffer.find(b"\n")
        if newline_index != -1:
            line = bytes(rx_buffer[:newline_index]).decode("utf-8")
            del rx_buffer[: newline_index + 1]
            if line.strip():
                return json.loads(line)
            continue

        chunk = sock.recv(BUFFER_SIZE)
        if not chunk:
            return None
        rx_buffer.extend(chunk)


def compute_sha256(filepath: str) -> str:
    """Compute the SHA-256 checksum of a file in 4096-byte chunks."""
    digest = hashlib.sha256()
    with open(filepath, "rb") as file_obj:
        while True:
            chunk = file_obj.read(BUFFER_SIZE)
            if not chunk:
                break
            digest.update(chunk)
    return digest.hexdigest()


def format_size(num_bytes: int) -> str:
    """Format byte counts into human-readable sizes (B, KB, MB)."""
    if num_bytes < 1024:
        return f"{num_bytes} B"
    if num_bytes < 1024 * 1024:
        return f"{num_bytes / 1024:.1f} KB"
    return f"{num_bytes / (1024 * 1024):.2f} MB"

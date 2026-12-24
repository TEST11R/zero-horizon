"""Framed Unix-domain IPC matching the Mini Horizon runtime protocol."""

from __future__ import annotations

import json
import socket
import struct
from typing import Any

MAGIC = b"ZHIP"
VERSION = 1
MAX_FRAME = 64 * 1024


class IpcError(RuntimeError):
    """The runtime rejected or could not complete an IPC call."""


def write_frame(sock: socket.socket, payload: bytes) -> None:
    if len(payload) > MAX_FRAME:
        raise IpcError("frame too large")
    header = MAGIC + bytes([VERSION, 0]) + struct.pack(">I", len(payload))
    sock.sendall(header + payload)


def read_frame(sock: socket.socket) -> bytes:
    header = _read_exact(sock, 10)
    if header[:4] != MAGIC or header[4] != VERSION:
        raise IpcError("bad frame")
    (length,) = struct.unpack(">I", header[6:10])
    if length > MAX_FRAME:
        raise IpcError("frame too large")
    return _read_exact(sock, length)


def _read_exact(sock: socket.socket, size: int) -> bytes:
    chunks = bytearray()
    while len(chunks) < size:
        piece = sock.recv(size - len(chunks))
        if not piece:
            raise IpcError("connection closed")
        chunks.extend(piece)
    return bytes(chunks)


def encode_request(fields: dict[str, Any]) -> bytes:
    payload = {
        "op": "",
        "tenant": "",
        "app": "",
        "publisher": "",
        "action": "",
        "module": "",
        "capability": "",
        "operation": "",
        "idempotency_key": 0,
        "task_id": 0,
        "input": "",
        "signature": "",
        "public_key": "",
        "patch": 0,
        "digest": "",
        "package_signature": "",
    }
    payload.update(fields)
    return json.dumps(payload, separators=(",", ":")).encode("utf-8")


def decode_response(payload: bytes) -> dict[str, Any]:
    data = json.loads(payload.decode("utf-8"))
    if not isinstance(data, dict):
        raise IpcError("malformed response")
    return data

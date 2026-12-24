"""Authenticated Mini Horizon client. Identity comes from enrolled keys."""

from __future__ import annotations

import hashlib
import socket
from pathlib import Path
from typing import Any

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from .ipc import IpcError, decode_response, encode_request, read_frame, write_frame


def _handshake_message(nonce: bytes, tenant: str, app: str, publisher: str) -> bytes:
    hasher = hashlib.sha256()
    hasher.update(b"zh-handshake-v1")
    hasher.update(nonce)
    hasher.update(tenant.encode())
    hasher.update(app.encode())
    hasher.update(publisher.encode())
    return hasher.digest()


class MiniHorizonClient:
    def __init__(
        self,
        socket_path: str | Path,
        seed: bytes,
        tenant: str,
        app: str,
        publisher: str,
    ) -> None:
        if len(seed) != 32:
            raise IpcError("app seed must be 32 bytes")
        self.socket_path = str(socket_path)
        self.seed = seed
        self.tenant = tenant
        self.app = app
        self.publisher = publisher
        self._sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self._sock.settimeout(5)
        self._sock.connect(self.socket_path)
        challenge = decode_response(read_frame(self._sock))
        if not challenge.get("ok"):
            raise IpcError(challenge.get("error", "challenge denied"))
        nonce = bytes.fromhex(str(challenge.get("nonce", "")))
        key = Ed25519PrivateKey.from_private_bytes(seed)
        signature = key.sign(_handshake_message(nonce, tenant, app, publisher)).hex()
        response = self.call(
            {
                "op": "handshake",
                "signature": signature,
            }
        )
        if not response.get("ok"):
            raise IpcError(response.get("error", "handshake denied"))

    def call(self, fields: dict[str, Any]) -> dict[str, Any]:
        request = {
            "tenant": self.tenant,
            "app": self.app,
            "publisher": self.publisher,
        }
        request.update(fields)
        write_frame(self._sock, encode_request(request))
        return decode_response(read_frame(self._sock))

    def register_action(self, action: str, capability: str, module: str = "") -> dict[str, Any]:
        return self.call(
            {
                "op": "register_action",
                "action": action,
                "capability": capability,
                "module": module,
            }
        )

    def lookup_action(self, action: str) -> dict[str, Any]:
        return self.call({"op": "lookup_action", "action": action})

    def register_module(
        self,
        module: str,
        action: str,
        capability: str,
        patch: int,
        digest_hex: str,
        signature_hex: str,
    ) -> dict[str, Any]:
        return self.call(
            {
                "op": "register_module",
                "module": module,
                "action": action,
                "capability": capability,
                "patch": patch,
                "digest": digest_hex,
                "package_signature": signature_hex,
            }
        )

    def lookup_module(self, module: str) -> dict[str, Any]:
        return self.call({"op": "lookup_module", "module": module})

    def issue_grant(
        self, action: str, capability: str, operation: str, module: str = ""
    ) -> dict[str, Any]:
        return self.call(
            {
                "op": "issue_grant",
                "action": action,
                "capability": capability,
                "operation": operation,
                "module": module,
            }
        )

    def invoke(
        self,
        action: str,
        capability: str,
        operation: str,
        idempotency_key: int,
        module: str = "",
        payload: str = "{}",
    ) -> dict[str, Any]:
        return self.call(
            {
                "op": "invoke",
                "action": action,
                "capability": capability,
                "operation": operation,
                "module": module,
                "idempotency_key": idempotency_key,
                "input": payload,
            }
        )

    def observe(self, task_id: int) -> dict[str, Any]:
        return self.call({"op": "observe", "task_id": task_id})

    def cancel(self, task_id: int) -> dict[str, Any]:
        return self.call({"op": "cancel", "task_id": task_id})

    def close(self) -> None:
        self._sock.close()

"""Authenticated Mini Horizon Python SDK over Unix-domain IPC."""

from .client import MiniHorizonClient
from .ipc import IpcError

__all__ = ["MiniHorizonClient", "IpcError"]

"""Stand-in for the gateway's ``sarathy.channels.manager``.

``sarathy/sc/approvals.py`` imports ``ChannelManager`` inside
``TelegramApprovalTransport.wait_for_decision`` and immediately discards it: the
real channel owns the Telegram update stream and registers its own callback
handler there. A gateway without channels (which is what the e2e harness is)
must still be importable, so the name has to resolve. It is never instantiated
by the fixture — the harness uses ``MemoryApprovalTransport`` and
``SCListener.set_auto_approve`` instead.
"""

from __future__ import annotations

from typing import Any


class ChannelManager:  # pragma: no cover - import shim, never used by the harness
    """Placeholder with the shape the approval transport expects."""

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        self._args = args
        self._kwargs = kwargs

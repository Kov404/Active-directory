"""
ProtocolAttack base class — replaces impacket.examples.ntlmrelayx.attacks.ProtocolAttack.
"""

from threading import Thread
from typing import Any, Optional


class ProtocolAttack(Thread):
    """Base class for relay attack handlers (Thread subclass)."""

    PLUGIN_NAMES = ["PROTOCOL"]

    def __init__(
        self,
        config: Any,
        client: Any,
        username: str,
        target: Optional[Any] = None,
        relay_client: Optional[Any] = None,
    ):
        Thread.__init__(self)
        self.daemon = True
        self.config = config
        self.client = client
        if "/" in username:
            self.domain, self.username = username.split("/", 1)
        else:
            self.domain = ""
            self.username = username
        self.target = target
        self.relay_client = relay_client

    def run(self) -> None:
        raise RuntimeError("Virtual Function")

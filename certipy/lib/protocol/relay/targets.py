"""
TargetsProcessor — relay target management.

Replaces impacket.examples.ntlmrelayx.utils.targetsutils.TargetsProcessor.
"""

from typing import Any, Dict, List, Optional
from urllib.parse import urlparse


class TargetsProcessor:
    """Manages relay targets and dispatches to protocol clients."""

    def __init__(
        self,
        targetListFile: Optional[str] = None,
        singleTarget: Optional[str] = None,
        protocolClients: Optional[Dict[str, Any]] = None,
        randomize: bool = False,
    ):
        self.protocolClients = protocolClients or {}
        self.finishedAttacks: List[str] = []
        self.failedAttacks: List[str] = []

        if singleTarget:
            self.originalTargets = self._process_target(singleTarget)
        else:
            self.originalTargets = []

        self.candidates = list(self.originalTargets)

    def _process_target(self, target: str) -> list:
        """Parse a target string into a list of Target objects."""
        if target.startswith("rpc://"):
            parsed = urlparse(target)
            return [_Target(parsed.scheme.upper(), parsed.hostname or target, parsed)]
        parsed = urlparse(target)
        scheme = (parsed.scheme or "http").upper()
        return [_Target(scheme, parsed.hostname or target, parsed)]

    def getTarget(self, identity: Optional[str] = None, multiRelay: bool = True) -> Any:
        """Return the next target to relay to."""
        if self.candidates:
            return self.candidates[0]
        return None

    def logTarget(self, target: Any, gotRelay: bool = False, gotHash: bool = False) -> None:
        pass


class _Target:
    """Simple target descriptor."""

    def __init__(self, scheme: str, hostname: str, parsed: Any = None):
        self.scheme = scheme
        self.hostname = hostname
        self.netloc = hostname
        self.port = getattr(parsed, "port", None) if parsed else None
        self.path = getattr(parsed, "path", "") if parsed else ""
        self._parsed = parsed

    def __str__(self) -> str:
        return f"{self.scheme}://{self.hostname}"

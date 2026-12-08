"""
Relay client base classes — replaces impacket.examples.ntlmrelayx.clients.

Provides ProtocolClient, HTTPRelayClient, RPCRelayClient and DummyOp.
"""

from typing import Any, Optional, Tuple

from certipy.lib.protocol.dcerpc.transport import DCERPCException


class ProtocolClient:
    """Base class for relay protocol clients."""

    PLUGIN_NAME = "PROTOCOL"

    def __init__(
        self,
        serverConfig: Any,
        target: Any,
        targetPort: int = 0,
        extendedSecurity: bool = True,
    ):
        self.serverConfig = serverConfig
        self.targetHost = getattr(target, "hostname", str(target))
        if hasattr(target, "port") and target.port is not None:
            self.targetPort = target.port
        else:
            self.targetPort = targetPort
        self.target = target
        self.extendedSecurity = extendedSecurity
        self.session: Any = None
        self.sessionData: dict = {}

    def initConnection(self) -> bool:
        raise RuntimeError("Virtual Function")

    def killConnection(self) -> None:
        raise RuntimeError("Virtual Function")

    def sendNegotiate(self, negotiateMessage: bytes) -> Any:
        raise RuntimeError("Virtual Function")

    def sendAuth(
        self, authenticateMessageBlob: bytes, serverChallenge: Optional[bytes] = None
    ) -> Tuple[Any, int]:
        raise RuntimeError("Virtual Function")

    def sendStandardSecurityAuth(self, sessionSetupData: Any) -> Any:
        raise RuntimeError("Virtual Function")

    def isAdmin(self) -> bool:
        return False

    def keepAlive(self) -> None:
        pass

    def getSession(self) -> Any:
        return self.session


class HTTPRelayClient(ProtocolClient):
    """HTTP relay client base class."""

    PLUGIN_NAME = "HTTP"

    def __init__(
        self,
        serverConfig: Any,
        target: Any,
        targetPort: int = 80,
        extendedSecurity: bool = True,
    ):
        ProtocolClient.__init__(self, serverConfig, target, targetPort, extendedSecurity)
        self.negotiateMessage: Optional[bytes] = None
        self.authenticateMessageBlob: Optional[bytes] = None
        self.server: Any = None
        self.authenticationMethod: Optional[str] = None
        self.path: str = "/"
        self.lastresult: Any = None


class RPCRelayClient(ProtocolClient):
    """RPC relay client base class."""

    PLUGIN_NAME = "RPC"

    def __init__(
        self,
        serverConfig: Any,
        target: Any,
        targetPort: int = 135,
        extendedSecurity: bool = True,
    ):
        ProtocolClient.__init__(self, serverConfig, target, targetPort, extendedSecurity)


class DummyOp:
    """Empty RPC call used to test authentication success."""

    opnum = 65535
    structure: tuple = ()

    def getData(self) -> bytes:
        return b""

    def __getitem__(self, key: str) -> Any:
        return None

    def __setitem__(self, key: str, value: Any) -> None:
        pass

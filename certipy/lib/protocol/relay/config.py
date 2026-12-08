"""
NTLMRelayxConfig — relay configuration object.

Replaces impacket.examples.ntlmrelayx.utils.config.NTLMRelayxConfig.
"""

from typing import Any, Dict, Optional


class NTLMRelayxConfig:
    """Relay configuration container with setter methods matching impacket's interface."""

    def __init__(self) -> None:
        self.target: Any = None
        self.targets: Any = None
        self.mode: str = "RELAY"
        self.attacks: Dict = {}
        self.protocolClients: Dict = {}
        self.interfaceIp: str = "0.0.0.0"
        self.listeningPort: int = 445
        self.smb2support: bool = True
        self.isADCSAttack: bool = False
        self.template: Optional[str] = None
        self.disableMulti: bool = False

    def setTargets(self, targets: Any) -> None:
        self.targets = targets

    def setDisableMulti(self, value: bool) -> None:
        self.disableMulti = value

    def setIsADCSAttack(self, value: bool) -> None:
        self.isADCSAttack = value

    def setADCSOptions(self, template: Optional[str]) -> None:
        self.template = template

    def setAttacks(self, attacks: Dict) -> None:
        self.attacks = attacks

    def setProtocolClients(self, clients: Dict) -> None:
        self.protocolClients = clients

    def setListeningPort(self, port: int) -> None:
        self.listeningPort = port

    def setInterfaceIp(self, ip: str) -> None:
        self.interfaceIp = ip

    def setSMB2Support(self, value: bool) -> None:
        self.smb2support = value

    def setMode(self, mode: str) -> None:
        self.mode = mode

    def setCommand(self, cmd: str) -> None:
        self.command = cmd

    def setEncoding(self, enc: str) -> None:
        self.encoding = enc

    def setDomainAccount(self, name: str) -> None:
        self.domainAccount = name

    def setIPv6(self, value: bool) -> None:
        self.ipv6 = value

    def setLDAPOptions(self, **kwargs: Any) -> None:
        self.ldapOptions = kwargs

    def setRPCOptions(self, **kwargs: Any) -> None:
        self.rpcOptions = kwargs

    def setMSSQLOptions(self, **kwargs: Any) -> None:
        self.mssqlOptions = kwargs

    def setMSSQLDb(self, db: str) -> None:
        self.mssqlDb = db

    def setExploitOptions(self, **kwargs: Any) -> None:
        self.exploitOptions = kwargs

    def setLootdir(self, path: str) -> None:
        self.lootdir = path

    def setOutputFile(self, path: str) -> None:
        self.outputFile = path

    def setInteractive(self, value: bool) -> None:
        self.interactive = value

    def setIMAPOptions(self, **kwargs: Any) -> None:
        self.imapOptions = kwargs

    def setKeepRelaying(self, value: bool) -> None:
        self.keepRelaying = value

    def setEnumLocalAdmins(self, value: bool) -> None:
        self.enumLocalAdmins = value

    def setExeFile(self, path: str) -> None:
        self.exeFile = path

    def setRandomTargets(self, value: bool) -> None:
        self.randomTargets = value

    def setAddComputerSMB(self, value: bool) -> None:
        self.addComputerSMB = value

    def setAltName(self, name: str) -> None:
        self.altName = name

    def setIsSCCMDPAttack(self, value: bool) -> None:
        self.isSCCMDPAttack = value

    def setIsSCCMPoliciesAttack(self, value: bool) -> None:
        self.isSCCMPoliciesAttack = value

    def setIsShadowCredentialsAttack(self, value: bool) -> None:
        self.isShadowCredentialsAttack = value

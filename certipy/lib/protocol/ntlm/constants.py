"""
NTLM protocol constants from MS-NLMP.

References:
  [MS-NLMP] 2.2.2.5  NEGOTIATE structure flags
  [MS-NLMP] 2.2.2.1  AV_PAIR
"""

# ---------------------------------------------------------------------------
# NTLMSSP Negotiate Flags  (MS-NLMP 2.2.2.5)
# ---------------------------------------------------------------------------

NTLMSSP_NEGOTIATE_56                       = 0x80000000
NTLMSSP_NEGOTIATE_KEY_EXCH                 = 0x40000000
NTLMSSP_NEGOTIATE_128                      = 0x20000000
NTLMSSP_NEGOTIATE_VERSION                  = 0x02000000
NTLMSSP_NEGOTIATE_TARGET_INFO              = 0x00800000
NTLMSSP_REQUEST_NON_NT_SESSION_KEY         = 0x00400000
NTLMSSP_NEGOTIATE_IDENTIFY                 = 0x00100000
NTLMSSP_NEGOTIATE_EXTENDED_SESSIONSECURITY = 0x00080000
NTLMSSP_TARGET_TYPE_SERVER                 = 0x00020000
NTLMSSP_TARGET_TYPE_DOMAIN                 = 0x00010000
NTLMSSP_NEGOTIATE_ALWAYS_SIGN              = 0x00008000
NTLMSSP_NEGOTIATE_OEM_WORKSTATION_SUPPLIED = 0x00002000
NTLMSSP_NEGOTIATE_OEM_DOMAIN_SUPPLIED      = 0x00001000
NTLMSSP_ANONYMOUS                          = 0x00000800
NTLMSSP_NEGOTIATE_NTLM                     = 0x00000200
NTLMSSP_NEGOTIATE_LM_KEY                   = 0x00000080
NTLMSSP_NEGOTIATE_DATAGRAM                 = 0x00000040
NTLMSSP_NEGOTIATE_SEAL                     = 0x00000020
NTLMSSP_NEGOTIATE_SIGN                     = 0x00000010
NTLMSSP_REQUEST_TARGET                     = 0x00000004
NTLMSSP_NEGOTIATE_OEM                      = 0x00000002
NTLMSSP_NEGOTIATE_UNICODE                  = 0x00000001

# ---------------------------------------------------------------------------
# AV_PAIR IDs  (MS-NLMP 2.2.2.1)
# ---------------------------------------------------------------------------

NTLMSSP_AV_EOL               = 0x0000
NTLMSSP_AV_NB_COMPUTER_NAME  = 0x0001
NTLMSSP_AV_NB_DOMAIN_NAME    = 0x0002
NTLMSSP_AV_DNS_COMPUTER_NAME = 0x0003
NTLMSSP_AV_DNS_DOMAIN_NAME   = 0x0004  # also referenced as AV_DNS_DOMAINNAME
NTLMSSP_AV_DNS_TREE_NAME     = 0x0005
NTLMSSP_AV_FLAGS             = 0x0006
NTLMSSP_AV_TIMESTAMP         = 0x0007  # also referenced as AV_TIME
NTLMSSP_AV_SINGLE_HOST       = 0x0008
NTLMSSP_AV_TARGET_NAME       = 0x0009
NTLMSSP_AV_CHANNEL_BINDINGS  = 0x000A

# Aliases used by Certipy (match impacket naming)
NTLMSSP_AV_DNS_HOSTNAME   = NTLMSSP_AV_DNS_COMPUTER_NAME
NTLMSSP_AV_DNS_DOMAINNAME = NTLMSSP_AV_DNS_DOMAIN_NAME
NTLMSSP_AV_TIME           = NTLMSSP_AV_TIMESTAMP

# ---------------------------------------------------------------------------
# AV_FLAGS bit values  (MS-NLMP 2.2.2.1)
# ---------------------------------------------------------------------------

AV_FLAG_CONSTRAINED_AUTH         = 0x00000001  # MIC present
AV_FLAG_INTEGRITY_PROTECTED      = 0x00000002  # MsvAvFlags includes integrity
AV_FLAG_TARGET_SPN_FROM_UNTRUSTED = 0x00000004

# ---------------------------------------------------------------------------
# Message type IDs  (MS-NLMP 2.2)
# ---------------------------------------------------------------------------

NTLMSSP_NEGOTIATE   = 1
NTLMSSP_CHALLENGE   = 2
NTLMSSP_AUTH        = 3

# ---------------------------------------------------------------------------
# Signature
# ---------------------------------------------------------------------------

NTLMSSP_SIGNATURE = b"NTLMSSP\x00"

# ---------------------------------------------------------------------------
# NTLMv2 CLIENT_CHALLENGE (temp) blob version  (MS-NLMP 2.2.2.7)
# ---------------------------------------------------------------------------

RESP_TYPE     = b"\x01"
HI_RESP_TYPE  = b"\x01"

# ---------------------------------------------------------------------------
# Message Signature version  (MS-NLMP 2.2.2.9.1 / 2.2.2.9.2)
# ---------------------------------------------------------------------------

MESSAGE_SIGNATURE_VERSION = 0x00000001

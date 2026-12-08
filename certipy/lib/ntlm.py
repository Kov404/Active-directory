import base64
import struct
from typing import Generator, Optional, Tuple

import httpx

from certipy.lib.protocol.ntlm.compute import (
    AVPairs,
    _hmac_md5,
    filetime_now,
    generate_encrypted_session_key,
    kxkey,
    ntowfv2,
    ntowfv2_from_hash,
)
from certipy.lib.protocol.ntlm.constants import (
    NTLMSSP_AV_CHANNEL_BINDINGS,
    NTLMSSP_AV_DNS_HOSTNAME,
    NTLMSSP_AV_TARGET_NAME,
    NTLMSSP_AV_TIMESTAMP,
    NTLMSSP_NEGOTIATE_128,
    NTLMSSP_NEGOTIATE_56,
    NTLMSSP_NEGOTIATE_ALWAYS_SIGN,
    NTLMSSP_NEGOTIATE_EXTENDED_SESSIONSECURITY,
    NTLMSSP_NEGOTIATE_KEY_EXCH,
    NTLMSSP_NEGOTIATE_NTLM,
    NTLMSSP_NEGOTIATE_SEAL,
    NTLMSSP_NEGOTIATE_SIGN,
    NTLMSSP_NEGOTIATE_TARGET_INFO,
    NTLMSSP_NEGOTIATE_UNICODE,
    NTLMSSP_NEGOTIATE_VERSION,
    NTLMSSP_REQUEST_TARGET,
)
from certipy.lib.protocol.ntlm.crypto import (
    NTLMMessageSignature,
    RC4Handle,
    mac,
    seal,
    sealkey,
    signkey,
)
from certipy.lib.protocol.ntlm.messages import (
    NTLMAuthChallenge,
    NTLMAuthChallengeResponse,
    NTLMAuthNegotiate,
    build_authenticate,
    compute_mic,
    set_mic,
)
from certipy.lib.protocol.spnego.tokens import NegTokenResp

from certipy.lib.channel_binding import get_channel_binding_data_from_response
from certipy.lib.http import get_authentication_method
from certipy.lib.logger import logging
from certipy.lib.target import Target

DEFAULT_USER_AGENT = "Certipy"
DEFAULT_SERVICE = "HTTP"


def ntlm_negotiate(
    signing_required: bool = False,
    use_ntlmv2: bool = True,
    version: Optional[bytes] = None,
) -> NTLMAuthNegotiate:
    flags = (
        NTLMSSP_NEGOTIATE_NTLM
        | NTLMSSP_NEGOTIATE_EXTENDED_SESSIONSECURITY
        | NTLMSSP_NEGOTIATE_UNICODE
        | NTLMSSP_REQUEST_TARGET
        | NTLMSSP_NEGOTIATE_128
        | NTLMSSP_NEGOTIATE_56
    )

    if signing_required:
        flags |= (
            NTLMSSP_NEGOTIATE_KEY_EXCH
            | NTLMSSP_NEGOTIATE_SIGN
            | NTLMSSP_NEGOTIATE_ALWAYS_SIGN
            | NTLMSSP_NEGOTIATE_SEAL
        )

    if use_ntlmv2:
        flags |= NTLMSSP_NEGOTIATE_TARGET_INFO

    if version:
        flags |= NTLMSSP_NEGOTIATE_VERSION

    return NTLMAuthNegotiate(flags)


def ntlm_authenticate(
    type1: NTLMAuthNegotiate,
    challenge: NTLMAuthChallenge,
    user: str,
    password: str,
    domain: str,
    nt_hash: str = "",
    channel_binding_data: Optional[bytes] = None,
    service: str = "HOST",
    version: Optional[bytes] = None,
) -> Tuple[NTLMAuthChallengeResponse, bytes, int]:
    parsed = challenge.parsed
    nthash_bytes = bytes.fromhex(nt_hash) if nt_hash else b""

    target_spn: Optional[str] = None
    if service:
        hostname_bytes = parsed.av_pairs[NTLMSSP_AV_DNS_HOSTNAME]
        if hostname_bytes is not None:
            hostname = hostname_bytes.decode("utf-16-le")
            target_spn = f"{service}/{hostname}"

    auth_bytes, exported_session_key = build_authenticate(
        parsed,
        user,
        password,
        domain,
        nthash=nthash_bytes,
        channel_bindings=channel_binding_data,
        target_spn=target_spn,
    )

    negotiate_bytes = type1.getData()
    challenge_bytes = challenge.getData()

    auth_msg = bytearray(auth_bytes)
    mic_value = compute_mic(
        exported_session_key, negotiate_bytes, challenge_bytes, bytes(auth_msg)
    )
    set_mic(auth_msg, mic_value)

    flags = parsed.flags
    return NTLMAuthChallengeResponse(bytes(auth_msg)), exported_session_key, flags


class NtlmNotSupportedError(Exception):
    pass


class HttpxNtlmAuth(httpx.Auth):
    def __init__(
        self,
        target: Target,
        service: str = DEFAULT_SERVICE,
        channel_binding: bool = False,
    ):
        self.target = target
        self.service = service
        self.channel_binding = channel_binding

    def auth_flow(
        self, request: httpx.Request
    ) -> Generator[httpx.Request, httpx.Response, None]:
        request.headers["Connection"] = "Keep-Alive"
        response = yield request

        if response.status_code in (401, 407):
            yield from self.retry_with_auth(request, response)

    def retry_with_auth(
        self, request: httpx.Request, response: httpx.Response
    ) -> Generator[httpx.Request, httpx.Response, None]:
        is_proxy_auth = response.status_code == 407
        authenticate_header_name = (
            "Proxy-Authenticate" if is_proxy_auth else "WWW-Authenticate"
        )
        authorization_header_name = (
            "Proxy-Authorization" if is_proxy_auth else "Authorization"
        )

        authenticate_header = response.headers.get(authenticate_header_name)
        if authenticate_header is None:
            raise ValueError("No authentication challenge returned from server")

        type1 = ntlm_negotiate()
        authentication_method = get_authentication_method(authenticate_header)
        auth = base64.b64encode(type1.getData()).decode()
        request.headers[authorization_header_name] = f"{authentication_method} {auth}"

        response = yield request

        if response.headers.get("Set-Cookie") is not None:
            request.headers["Cookie"] = response.headers["Set-Cookie"]

        authenticate_header = response.headers.get(authenticate_header_name)
        if authenticate_header is None:
            raise ValueError("No authentication challenge returned from server")

        try:
            server_challenge_base64 = next(
                s.strip()[len(authentication_method) :]
                for s in (val.lstrip() for val in authenticate_header.split(","))
                if s.startswith(authentication_method)
            ).strip()
        except Exception:
            raise ValueError(
                f"Failed to parse authentication header: {authenticate_header!r}"
            )

        try:
            server_challenge = base64.b64decode(server_challenge_base64)
        except Exception as e:
            raise ValueError(
                f"Failed to decode server challenge: {authenticate_header!r} - {e}"
            )

        # Check if challenge is wrapped in SPNEGO (NegTokenResp tag = 0xA1)
        if server_challenge and server_challenge[0] == 0xA1:
            resp = NegTokenResp(server_challenge)
            type2 = resp.response_token
        else:
            type2 = server_challenge

        if not type2:
            logging.debug(
                "Server did not return a valid NTLM challenge. "
                "The server may have disabled NTLM authentication."
            )
            raise NtlmNotSupportedError(
                "Server did not return a valid NTLM challenge."
            )

        challenge = NTLMAuthChallenge()
        try:
            challenge.fromString(type2)
        except Exception as e:
            raise ValueError(
                f"Failed to parse server challenge: {authenticate_header!r} - {e}"
            )

        channel_binding_data_bytes: Optional[bytes] = None
        if self.channel_binding:
            channel_binding_data_bytes = get_channel_binding_data_from_response(
                response
            )

        type3, _, _ = ntlm_authenticate(
            type1,
            challenge,
            self.target.username,
            self.target.password or "",
            self.target.domain,
            self.target.nthash,
            channel_binding_data=channel_binding_data_bytes,
            service=self.service,
        )

        auth = base64.b64encode(type3.getData()).decode()
        request.headers[authorization_header_name] = f"{authentication_method} {auth}"
        yield request


class NTLMCipher:
    def __init__(self, flags: int, session_key: bytes):
        self.flags = flags

        self.client_sign_key = session_key
        self.server_sign_key = session_key
        self.client_seal_key = session_key
        self.server_seal_key = session_key
        self._client_handle = RC4Handle(self.client_sign_key)
        self._server_handle = RC4Handle(self.server_sign_key)

        if self.flags & NTLMSSP_NEGOTIATE_EXTENDED_SESSIONSECURITY:
            self.client_sign_key = signkey(self.flags, session_key, "client")
            self.server_sign_key = signkey(self.flags, session_key, "server")
            self.client_seal_key = sealkey(self.flags, session_key, "client")
            self.server_seal_key = sealkey(self.flags, session_key, "server")
            self._client_handle = RC4Handle(self.client_seal_key)
            self._server_handle = RC4Handle(self.server_seal_key)

        self.sequence = 0

    def encrypt(self, plain_data: bytes) -> Tuple[bytes, bytes]:
        sealed_msg, signature = seal(
            self.flags,
            self._client_handle,
            self.client_sign_key,
            self.sequence,
            plain_data,
        )
        self.sequence += 1
        return signature, sealed_msg

    def decrypt(self, answer: bytes) -> Tuple[bytes, bytes]:
        enc_data = answer[16:]
        plaintext = self._server_handle.update(enc_data)
        signature = mac(
            self.flags,
            self._server_handle,
            self.server_sign_key,
            self.sequence,
            plaintext,
        )
        return signature, plaintext

    def sign(self, data: bytes, seq: int = 0, reset_cipher: bool = False):
        signature = mac(
            self.flags, self._client_handle, self.client_sign_key, seq, data
        )
        if reset_cipher:
            self._client_handle = RC4Handle(self.client_seal_key)
            self._server_handle = RC4Handle(self.server_seal_key)
        self.sequence += 1
        return signature

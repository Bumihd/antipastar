# app/siem/transports/syslog.py
# Syslog (RFC 5424) over TLS (RFC 5425), plain TCP (RFC 6587) or UDP (RFC 5426).
#
#   <PRI>1 TIMESTAMP HOSTNAME antipastar - MSGID - MSG
#
# The default APP-NAME 'antipastar' is a stable identifier: receivers filter on
# it (e.g. Wazuh decoders). Until 0.3 it was 'pastegate' (former name).
#
# MSG is the event document as compact JSON. It is pure ASCII (non-ASCII
# characters escaped as \uXXXX, which JSON allows), so no BOM is needed – a BOM
# in front of the JSON breaks receivers that decode MSG as JSON (e.g. Wazuh).
# No structured data until Antipastar has an IANA enterprise number.
#
# Framing on TCP/TLS: 'lf' (one message per line, the default) or 'octet'
# (octet counting, RFC 5425 – preselected for TLS). UDP: one datagram per
# message, at most UDP_MAX_BYTES; findings are cut off to fit.
#
# TLS: certificate and host name are always verified – against the given CA
# (PEM) or the system trust store. Optional client certificate (mTLS); its key
# is an integration secret. There is deliberately no switch to disable the
# verification: a self-signed server is trusted by entering its certificate as CA.

import bisect
import json
import os
import re
import select
import socket
import ssl
import tempfile
from typing import Literal
from urllib.parse import urlparse

from pydantic import BaseModel, Field, model_validator

from app.core.config import get_settings
from app.models.models import SiemIntegration
from app.siem import credentials
from app.siem.schema import PRODUCT_KEY
from app.siem.worker import BudgetExhausted, PermanentError, TransientError, deadline_passed

TIMEOUT_SECONDS = 10
UDP_MAX_BYTES = 2048
# TLS 1.3: a server that wants a client certificate checks it only after the
# handshake and answers a rejection (or a missing certificate) with an alert
# one round trip later. Messages written before that would be lost unnoticed,
# so every new TLS connection waits this long for such an alert. Connections
# are kept open, so this is paid once per connection, not per message.
POST_HANDSHAKE_PROBE_SECONDS = 1.0

FACILITIES = {
    'kern': 0,
    'user': 1,
    'mail': 2,
    'daemon': 3,
    'auth': 4,
    'syslog': 5,
    'lpr': 6,
    'news': 7,
    'uucp': 8,
    'cron': 9,
    'authpriv': 10,
    'ftp': 11,
    'ntp': 12,
    'audit': 13,
    'alert': 14,
    'clock': 15,
    'local0': 16,
    'local1': 17,
    'local2': 18,
    'local3': 19,
    'local4': 20,
    'local5': 21,
    'local6': 22,
    'local7': 23,
}
# Finding severity → syslog severity (crit, err, warning, notice; info without findings)
SEVERITIES = {'critical': 2, 'high': 3, 'medium': 4, 'low': 5, None: 6}

# PRINTUSASCII without space, as the header fields require
_HEADER_FIELD = r'^[!-~]+$'

SECRET_CLIENT_KEY = 'tls_client_key'
DEFAULT_APP_NAME = 'antipastar'

# Unencrypted PEM private key (PKCS#8, PKCS#1 RSA, SEC 1 EC, DSA). Password
# protected keys are not supported: OpenSSL would ask for the password on a
# terminal, which blocks the worker. Checked by the API before storing and
# again when the key is loaded.
#
# Accepted: a BEGIN line, at least one character, a newline, then the END line
# of the same kind. One regex with a lazy body and a backreference was
# quadratic on large input with many BEGIN lines (each start scanned to the
# end); markers are found once each and paired by position instead.
_PEM_BEGIN = re.compile(r'-----BEGIN ((?:RSA |EC |DSA )?PRIVATE KEY)-----\r?\n')
_PEM_END = re.compile(r'(?<=\n)-----END ((?:RSA |EC |DSA )?PRIVATE KEY)-----')


def _has_private_key_block(pem: str) -> bool:
    ends: dict[str, list[int]] = {}
    for m in _PEM_END.finditer(pem):
        ends.setdefault(m.group(1), []).append(m.start())
    for m in _PEM_BEGIN.finditer(pem):
        starts = ends.get(m.group(1), [])
        # END must leave room for one body character and the newline before it
        if bisect.bisect_left(starts, m.end() + 2) < len(starts):
            return True
    return False


_PEM_ENCRYPTED = ('ENCRYPTED PRIVATE KEY', 'Proc-Type: 4,ENCRYPTED')
CLIENT_KEY_ENCRYPTED = 'TLS client key is password protected (not supported)'
CLIENT_KEY_INVALID = 'TLS client key is not a PEM private key'
CLIENT_CERT_UNUSABLE = 'TLS client certificate or key cannot be loaded'


def client_key_problem(pem: str) -> str | None:
    """CLIENT_KEY_ENCRYPTED, CLIENT_KEY_INVALID or None for a usable key. A
    text check only; never returns any part of the input."""
    if any(marker in pem for marker in _PEM_ENCRYPTED):
        return CLIENT_KEY_ENCRYPTED
    if not _has_private_key_block(pem):
        return CLIENT_KEY_INVALID
    return None


def _no_password() -> bytes:
    # Called by OpenSSL only for an encrypted key; raising stops it from
    # prompting on a terminal.
    raise ValueError(CLIENT_KEY_ENCRYPTED)


class SyslogConfig(BaseModel):
    host: str = Field(min_length=1, max_length=253, pattern=r'^[A-Za-z0-9.:\-]+$')  # name, IPv4, IPv6
    port: int = Field(ge=1, le=65535)
    transport: Literal['tls', 'tcp', 'udp'] = 'tls'
    framing: Literal['lf', 'octet'] | None = None  # None: octet for TLS, lf otherwise
    facility: Literal[tuple(FACILITIES)] = 'local4'  # type: ignore[valid-type]
    app_name: str = Field(default=DEFAULT_APP_NAME, max_length=48, pattern=_HEADER_FIELD)
    hostname: str | None = Field(default=None, max_length=255, pattern=_HEADER_FIELD)
    tls_ca_pem: str | None = Field(default=None, max_length=65536)
    tls_server_name: str | None = Field(default=None, max_length=253)
    tls_client_cert_pem: str | None = Field(default=None, max_length=65536)

    @model_validator(mode='after')
    def _defaults(self):
        if self.framing is None:
            self.framing = 'octet' if self.transport == 'tls' else 'lf'
        if self.transport != 'tls' and (self.tls_ca_pem or self.tls_client_cert_pem):
            raise ValueError('TLS settings require transport "tls"')
        return self


# ── Message ───────────────────────────────────────────────────────


def _json(doc: dict) -> str:
    return json.dumps(doc, ensure_ascii=True, separators=(',', ':'))


def _hostname(cfg: SyslogConfig) -> str:
    return cfg.hostname or urlparse(get_settings().server_url).hostname or '-'


def format_message(doc: dict, cfg: SyslogConfig, *, max_bytes: int | None = None) -> bytes:
    """One RFC 5424 message (without framing). With max_bytes, findings are
    dropped from the end until the message fits (antipastar.findings_truncated)."""
    pri = FACILITIES[cfg.facility] * 8 + SEVERITIES.get(doc.get(PRODUCT_KEY, {}).get('severity'), 6)
    event = doc.get('event', {})
    header = (
        f'<{pri}>1 {event.get("created") or doc["@timestamp"]} {_hostname(cfg)} '
        f'{cfg.app_name} - {event.get("action") or "-"} - '
    )
    message = (header + _json(doc)).encode('ascii')
    if max_bytes is None or len(message) <= max_bytes:
        return message

    findings = list(doc.get(PRODUCT_KEY, {}).get('findings', []))
    while findings:
        findings.pop()
        cut = {**doc, PRODUCT_KEY: {**doc[PRODUCT_KEY], 'findings': findings, 'findings_truncated': True}}
        message = (header + _json(cut)).encode('ascii')
        if len(message) <= max_bytes:
            return message
    # Rare: header + document without findings normally stay far below
    # UDP_MAX_BYTES. send() rejects only this document, the batch goes on.
    raise PermanentError(f'message exceeds {max_bytes} bytes even without findings')


def frame(message: bytes, framing: str) -> bytes:
    if framing == 'octet':
        return str(len(message)).encode() + b' ' + message
    return message + b'\n'


# ── Transport ─────────────────────────────────────────────────────


class SyslogTransport:
    batch_size = 100

    def __init__(self, cfg: SyslogConfig, client_key_pem: str | None = None):
        self.cfg = cfg
        self._client_key_pem = client_key_pem
        self._sock: socket.socket | None = None
        self._tls_context = self._make_tls_context() if cfg.transport == 'tls' else None

    @classmethod
    def from_integration(cls, integration: SiemIntegration) -> 'SyslogTransport':
        cfg = SyslogConfig.model_validate(integration.config)
        key = credentials.get_secret(integration, SECRET_CLIENT_KEY) if cfg.tls_client_cert_pem else None
        if cfg.tls_client_cert_pem and not key:
            raise ValueError('client certificate without key')
        return cls(cfg, key)

    def _make_tls_context(self) -> ssl.SSLContext:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)  # verifies cert + host name
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        if self.cfg.tls_ca_pem:
            ctx.load_verify_locations(cadata=self.cfg.tls_ca_pem)
        else:
            ctx.load_default_certs()
        if self.cfg.tls_client_cert_pem:
            problem = client_key_problem(self._client_key_pem or '')
            if problem:
                raise ValueError(problem)
            # load_cert_chain only reads files: private temp file (0600, PrivateTmp
            # under systemd), removed right after loading
            fd, path = tempfile.mkstemp(prefix='antipastar-mtls-', suffix='.pem')
            try:
                with os.fdopen(fd, 'w') as f:
                    f.write(self.cfg.tls_client_cert_pem.strip() + '\n' + self._client_key_pem.strip() + '\n')
                try:
                    ctx.load_cert_chain(path, password=_no_password)
                except ValueError:
                    raise ValueError(CLIENT_KEY_ENCRYPTED) from None
                except (ssl.SSLError, OSError):
                    # The OpenSSL reason carries no key material, but is of no
                    # use to an admin either; keep the stored error clean
                    raise ValueError(CLIENT_CERT_UNUSABLE) from None
            finally:
                os.unlink(path)
        return ctx

    # ── connection ──

    def _connect(self) -> socket.socket:
        cfg = self.cfg
        try:
            if cfg.transport == 'udp':
                family, kind, proto, _, addr = socket.getaddrinfo(cfg.host, cfg.port, type=socket.SOCK_DGRAM)[0]
                sock = socket.socket(family, kind, proto)
                sock.settimeout(TIMEOUT_SECONDS)
                sock.connect(addr)  # ICMP errors surface on the next send
                return sock
            sock = socket.create_connection((cfg.host, cfg.port), timeout=TIMEOUT_SECONDS)
            if self._tls_context:
                try:
                    sock = self._tls_context.wrap_socket(sock, server_hostname=cfg.tls_server_name or cfg.host)
                    self._probe_after_handshake(sock)
                except BaseException:
                    sock.close()
                    raise
            return sock
        except ssl.SSLCertVerificationError as exc:
            raise TransientError(f'TLS certificate not accepted: {exc.verify_message}') from None
        except ssl.SSLError as exc:
            raise TransientError(f'TLS handshake failed: {exc.reason or exc}') from None
        except OSError as exc:
            raise TransientError(f'cannot connect to {cfg.host}:{cfg.port}: {exc.strerror or exc}') from None

    @staticmethod
    def _probe_after_handshake(sock: ssl.SSLSocket) -> None:
        sock.settimeout(POST_HANDSHAKE_PROBE_SECONDS)
        try:
            data = sock.recv(1)
        except TimeoutError:
            return  # no alert: the server accepted the certificate
        finally:
            sock.settimeout(TIMEOUT_SECONDS)
        if data == b'':
            raise ssl.SSLError(
                'server closed the connection after the handshake (client certificate missing or rejected?)'
            )

    def _peer_closed(self) -> bool:
        """TCP: a peer that closed the connection makes the socket readable with
        EOF. Without this check the first message after the close would vanish
        into the send buffer."""
        sock = self._sock
        try:
            readable, _, _ = select.select([sock], [], [], 0)
            if not readable:
                return False
            if isinstance(sock, ssl.SSLSocket) and sock.pending() == 0:
                sock.setblocking(False)
                try:
                    return sock.recv(1) == b''
                except (ssl.SSLWantReadError, BlockingIOError):
                    return False
                finally:
                    sock.setblocking(True)
                    sock.settimeout(TIMEOUT_SECONDS)
            return sock.recv(1, socket.MSG_PEEK | socket.MSG_DONTWAIT) == b''
        except (OSError, ValueError):
            return True

    def send(self, documents: list[dict], deadline: float | None = None) -> dict[int, str]:
        udp = self.cfg.transport == 'udp'
        if self._sock is not None and not udp and self._peer_closed():
            self.close()
        if self._sock is None:
            self._sock = self._connect()

        rejected: dict[int, str] = {}
        for i, doc in enumerate(documents):
            if deadline_passed(deadline):
                # A slow receiver (up to TIMEOUT_SECONDS per message) must not
                # hold the batch past its lease; the connection stays open
                raise BudgetExhausted('batch time budget used up (receiver slow)', delivered=i, rejected=rejected)
            try:
                if udp:
                    self._sock.send(format_message(doc, self.cfg, max_bytes=UDP_MAX_BYTES))
                else:
                    self._sock.sendall(frame(format_message(doc, self.cfg), self.cfg.framing))
            except PermanentError as exc:
                rejected[i] = str(exc)  # only this document; the batch goes on
            except OSError as exc:
                self.close()
                raise TransientError(f'send failed: {exc.strerror or exc}', delivered=i, rejected=rejected) from None
        return rejected

    def close(self) -> None:
        if self._sock is not None:
            try:
                self._sock.close()
            finally:
                self._sock = None


def from_integration(integration: SiemIntegration) -> SyslogTransport:
    return SyslogTransport.from_integration(integration)

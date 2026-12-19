# Syslog transport (app/siem/transports/syslog.py): RFC 5424 message, framing,
# TLS verification and mTLS against local receivers, plain TCP, UDP.

import datetime as dt
import json
import socket
import ssl
import threading
import time

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID
from pydantic import ValidationError
from sqlalchemy import select

from app.models.models import SiemIntegration
from app.siem import credentials
from app.siem.transports import syslog as sl
from app.siem.worker import PermanentError, TransientError

DOC = {
    '@timestamp': '2026-10-27T09:14:00Z',
    'schema_version': '1.0',
    'event': {'id': 'e1', 'action': 'blocked', 'created': '2026-10-27T09:14:07.250000Z', 'severity': 4},
    'url': {'domain': 'bücher.example'},
    'antipastar': {
        'device_hash': 'a' * 64,
        'severity': 'critical',
        'findings': [{'rule_id': 'aws_access_key', 'severity': 'critical'}],
    },
}


def _cfg(**kw) -> sl.SyslogConfig:
    return sl.SyslogConfig(**{'host': '127.0.0.1', 'port': 6514, **kw})


# ── Message ───────────────────────────────────────────────────────


def test_rfc5424_message():
    msg = sl.format_message(DOC, _cfg(hostname='pg01'))
    # local4 (20) * 8 + crit (2) = 162
    header, _, body = msg.decode('ascii').partition(' - blocked - ')
    assert header == '<162>1 2026-10-27T09:14:07.250000Z pg01 antipastar'
    assert json.loads(body) == DOC
    assert '\\u00fc' in body and not msg.startswith(b'\xef\xbb\xbf')  # ASCII JSON, no BOM
    assert b'\n' not in msg


def test_hostname_defaults_to_server_url():
    assert b' antipastar.example.com antipastar ' in sl.format_message(DOC, _cfg())


@pytest.mark.parametrize('severity,pri', [('critical', 162), ('high', 163), ('medium', 164), ('low', 165), (None, 166)])
def test_severity_mapping(severity, pri):
    doc = {**DOC, 'antipastar': {**DOC['antipastar'], 'severity': severity}}
    assert sl.format_message(doc, _cfg()).startswith(f'<{pri}>1 '.encode())


def test_facility():
    assert sl.format_message(DOC, _cfg(facility='authpriv')).startswith(b'<82>1 ')  # 10*8+2


def test_framing():
    assert sl.frame(b'abc', 'lf') == b'abc\n'
    assert sl.frame(b'abc', 'octet') == b'3 abc'
    assert sl.frame('ü'.encode(), 'octet') == b'2 \xc3\xbc'  # octets, not characters


def test_framing_defaults():
    assert _cfg(transport='tls').framing == 'octet'
    assert _cfg(transport='tcp').framing == 'lf'
    assert _cfg(transport='udp').framing == 'lf'
    assert _cfg(transport='tls', framing='lf').framing == 'lf'


def test_udp_size_limit_cuts_findings():
    many = [{'rule_id': f'rule_{i:03d}', 'severity': 'low'} for i in range(50)]
    doc = {**DOC, 'antipastar': {**DOC['antipastar'], 'findings': many}}
    msg = sl.format_message(doc, _cfg(), max_bytes=sl.UDP_MAX_BYTES)
    assert len(msg) <= sl.UDP_MAX_BYTES
    body = json.loads(msg.decode().split(' - blocked - ', 1)[1])
    assert body['antipastar']['findings_truncated'] is True
    assert 0 < len(body['antipastar']['findings']) < 50
    assert body['antipastar']['findings'] == many[: len(body['antipastar']['findings'])]
    # Fits already: untouched
    assert b'findings_truncated' not in sl.format_message(DOC, _cfg(), max_bytes=sl.UDP_MAX_BYTES)


def test_oversized_message_without_findings_is_permanent():
    with pytest.raises(PermanentError):
        sl.format_message(DOC, _cfg(), max_bytes=50)


@pytest.mark.parametrize(
    'kw',
    [
        {'host': 'evil host'},
        {'host': 'a/b'},
        {'port': 0},
        {'port': 70000},
        {'transport': 'http'},
        {'framing': 'crlf'},
        {'facility': 'local9'},
        {'app_name': 'with space'},
        {'hostname': 'x y'},
        {'transport': 'udp', 'tls_ca_pem': 'x'},
    ],
)
def test_invalid_config(kw):
    with pytest.raises(ValidationError):
        _cfg(**kw)


# ── Certificates ──────────────────────────────────────────────────


def _key():
    return ec.generate_private_key(ec.SECP256R1())


def _pem(obj) -> str:
    if isinstance(obj, x509.Certificate):
        return obj.public_bytes(serialization.Encoding.PEM).decode()
    return obj.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
    ).decode()


def _cert(subject_cn, key, issuer=None, issuer_key=None, *, ca=False, san=None, client=False):
    now = dt.datetime.now(dt.UTC)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, subject_cn)])
    b = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(issuer.subject if issuer else name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - dt.timedelta(minutes=1))
        .not_valid_after(now + dt.timedelta(days=1))
        .add_extension(x509.BasicConstraints(ca=ca, path_length=None), critical=True)
    )
    if ca:
        b = b.add_extension(
            x509.KeyUsage(
                digital_signature=True,
                key_cert_sign=True,
                crl_sign=True,
                content_commitment=False,
                key_encipherment=False,
                data_encipherment=False,
                key_agreement=False,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        b = b.add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
    else:
        b = b.add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(issuer_key.public_key()), critical=False)
        b = b.add_extension(
            x509.ExtendedKeyUsage([ExtendedKeyUsageOID.CLIENT_AUTH if client else ExtendedKeyUsageOID.SERVER_AUTH]),
            critical=False,
        )
    if san:
        b = b.add_extension(x509.SubjectAlternativeName(san), critical=False)
    return b.sign(issuer_key or key, hashes.SHA256())


@pytest.fixture(scope='module')
def pki(tmp_path_factory):
    import ipaddress

    d = tmp_path_factory.mktemp('pki')
    ca_key = _key()
    ca = _cert('Test CA', ca_key, ca=True)
    other_key = _key()
    other_ca = _cert('Other CA', other_key, ca=True)
    srv_key = _key()
    srv = _cert(
        'siem.test',
        srv_key,
        ca,
        ca_key,
        san=[x509.DNSName('siem.test'), x509.IPAddress(ipaddress.ip_address('127.0.0.1'))],
    )
    cli_key = _key()
    cli = _cert('pastegate', cli_key, ca, ca_key, client=True)
    (d / 'srv.pem').write_text(_pem(srv) + _pem(srv_key))
    return {
        'ca': _pem(ca),
        'other_ca': _pem(other_ca),
        'server': str(d / 'srv.pem'),
        'client_cert': _pem(cli),
        'client_key': _pem(cli_key),
    }


# ── Local receivers ───────────────────────────────────────────────


class Receiver:
    """TCP/TLS server collecting everything it receives."""

    def __init__(self, tls: ssl.SSLContext | None = None):
        self.tls = tls
        self.data = b''
        self.peer_certs: list = []
        self.errors: list[str] = []
        self.conns: list[socket.socket] = []
        self.lsock = socket.create_server(('127.0.0.1', 0))
        self.port = self.lsock.getsockname()[1]
        threading.Thread(target=self._serve, daemon=True).start()

    def _serve(self):
        while True:
            try:
                conn, _ = self.lsock.accept()
            except OSError:
                return
            threading.Thread(target=self._handle, args=(conn,), daemon=True).start()

    def _handle(self, conn):
        try:
            if self.tls:
                conn = self.tls.wrap_socket(conn, server_side=True)
                self.peer_certs.append(conn.getpeercert())
            self.conns.append(conn)
            while chunk := conn.recv(65536):
                self.data += chunk
        except (ssl.SSLError, OSError) as exc:
            self.errors.append(str(exc))

    def wait_for(self, n: int, sep: bytes = b'\n', timeout: float = 5) -> bytes:
        deadline = time.time() + timeout
        while self.data.count(sep) < n and time.time() < deadline:
            time.sleep(0.02)
        return self.data

    def drop_connections(self):
        for c in self.conns:
            try:
                c.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
            c.close()
        self.conns.clear()

    def close(self):
        self.drop_connections()
        self.lsock.close()


def _server_ctx(pki, *, require_client=False) -> ssl.SSLContext:
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(pki['server'])
    if require_client:
        ctx.verify_mode = ssl.CERT_REQUIRED
        ctx.load_verify_locations(cadata=pki['ca'])
    return ctx


@pytest.fixture
def receivers():
    started = []

    def _start(tls=None):
        r = Receiver(tls)
        started.append(r)
        return r

    yield _start
    for r in started:
        r.close()


def _messages(data: bytes) -> list[dict]:
    return [json.loads(line.split(b' - blocked - ', 1)[1]) for line in data.splitlines() if line]


# ── TLS ───────────────────────────────────────────────────────────


def test_tls_with_custom_ca(pki, receivers):
    r = receivers(_server_ctx(pki))
    t = sl.SyslogTransport(_cfg(port=r.port, tls_ca_pem=pki['ca'], framing='lf'))
    t.send([DOC, DOC])
    assert _messages(r.wait_for(2)) == [DOC, DOC]
    t.close()


def test_tls_octet_counting(pki, receivers):
    r = receivers(_server_ctx(pki))
    t = sl.SyslogTransport(_cfg(port=r.port, tls_ca_pem=pki['ca']))  # octet preselected
    t.send([DOC])
    msg = sl.format_message(DOC, t.cfg)
    deadline = time.time() + 5
    while len(r.data) < len(msg) and time.time() < deadline:
        time.sleep(0.02)
    assert r.data == f'{len(msg)} '.encode() + msg
    t.close()


def test_tls_rejects_unknown_ca(pki, receivers):
    r = receivers(_server_ctx(pki))
    t = sl.SyslogTransport(_cfg(port=r.port, tls_ca_pem=pki['other_ca']))
    with pytest.raises(TransientError, match='TLS certificate not accepted'):
        t.send([DOC])
    assert r.data == b''


def test_tls_rejects_wrong_host_name(pki, receivers):
    r = receivers(_server_ctx(pki))
    t = sl.SyslogTransport(_cfg(port=r.port, tls_ca_pem=pki['ca'], tls_server_name='other.test'))
    with pytest.raises(TransientError, match='TLS certificate not accepted.*(mismatch|match)'):
        t.send([DOC])


def test_tls_server_name_override(pki, receivers):
    r = receivers(_server_ctx(pki))
    t = sl.SyslogTransport(_cfg(port=r.port, tls_ca_pem=pki['ca'], tls_server_name='siem.test', framing='lf'))
    t.send([DOC])
    assert len(_messages(r.wait_for(1))) == 1
    t.close()


def test_tls_system_store_does_not_trust_a_private_ca(pki, receivers):
    r = receivers(_server_ctx(pki))
    with pytest.raises(TransientError, match='TLS certificate not accepted'):
        sl.SyslogTransport(_cfg(port=r.port)).send([DOC])


def test_mtls(pki, receivers, db):
    r = receivers(_server_ctx(pki, require_client=True))
    integ = SiemIntegration(
        name='mtls',
        kind='syslog',
        config=_cfg(
            port=r.port,
            tls_ca_pem=pki['ca'],
            tls_client_cert_pem=pki['client_cert'],
            framing='lf',
        ).model_dump(),
    )
    credentials.set_secret(integ, sl.SECRET_CLIENT_KEY, pki['client_key'])
    db.add(integ)
    db.commit()

    t = sl.from_integration(integ)
    t.send([DOC])
    assert len(_messages(r.wait_for(1))) == 1
    assert dict(x[0] for x in r.peer_certs[0]['subject'])['commonName'] == 'pastegate'
    t.close()


def test_mtls_without_client_cert_is_refused(pki, receivers):
    r = receivers(_server_ctx(pki, require_client=True))
    t = sl.SyslogTransport(_cfg(port=r.port, tls_ca_pem=pki['ca'], framing='lf'))
    with pytest.raises(TransientError, match='TLS handshake failed'):
        t.send([DOC])  # TLS 1.3: the rejection arrives after the handshake
    assert r.data == b''


def test_client_cert_without_key_is_a_config_error(pki, db):
    integ = SiemIntegration(name='x', kind='syslog', config=_cfg(tls_client_cert_pem=pki['client_cert']).model_dump())
    with pytest.raises(ValueError, match='without key'):
        sl.from_integration(integ)


def _encrypted(key, private_format=serialization.PrivateFormat.PKCS8) -> str:
    return key.private_bytes(
        serialization.Encoding.PEM, private_format, serialization.BestAvailableEncryption(b'pw-0123456789')
    ).decode()


def _in_thread(fn, timeout=10):
    """Run fn in a daemon thread; fail instead of hanging (e.g. on a password prompt)."""
    result = {}

    def run():
        try:
            result['value'] = fn()
        except BaseException as exc:
            result['error'] = exc

    t = threading.Thread(target=run, daemon=True)
    t.start()
    t.join(timeout)
    assert not t.is_alive(), 'blocked'
    if 'error' in result:
        raise result['error']
    return result.get('value')


@pytest.mark.parametrize('fmt', [serialization.PrivateFormat.PKCS8, serialization.PrivateFormat.TraditionalOpenSSL])
def test_encrypted_client_key_is_a_config_error(pki, fmt):
    cfg = _cfg(tls_ca_pem=pki['ca'], tls_client_cert_pem=pki['client_cert'])
    with pytest.raises(ValueError, match='password protected') as err:
        _in_thread(lambda: sl.SyslogTransport(cfg, client_key_pem=_encrypted(_key(), fmt)))
    assert str(err.value) == sl.CLIENT_KEY_ENCRYPTED


def test_load_cert_chain_never_prompts_for_a_password(pki, monkeypatch):
    # Even past the text check, OpenSSL gets a password callback and cannot prompt
    monkeypatch.setattr(sl, 'client_key_problem', lambda pem: None)
    cfg = _cfg(tls_ca_pem=pki['ca'], tls_client_cert_pem=pki['client_cert'])
    with pytest.raises(ValueError) as err:
        _in_thread(lambda: sl.SyslogTransport(cfg, client_key_pem=_encrypted(_key())))
    assert str(err.value) == sl.CLIENT_KEY_ENCRYPTED


def test_unloadable_client_key_is_a_clean_config_error(pki):
    key_line = 'MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgbrokenbrokenbroken'
    pem = f'-----BEGIN PRIVATE KEY-----\n{key_line}\n-----END PRIVATE KEY-----\n'
    cfg = _cfg(tls_ca_pem=pki['ca'], tls_client_cert_pem=pki['client_cert'])
    with pytest.raises(ValueError) as err:
        sl.SyslogTransport(cfg, client_key_pem=pem)
    assert str(err.value) == sl.CLIENT_CERT_UNUSABLE
    with pytest.raises(ValueError) as err:
        sl.SyslogTransport(cfg, client_key_pem='no key at all')
    assert str(err.value) == sl.CLIENT_KEY_INVALID


def _plain(key, private_format) -> str:
    return key.private_bytes(serialization.Encoding.PEM, private_format, serialization.NoEncryption()).decode()


_RSA = rsa.generate_private_key(public_exponent=65537, key_size=2048)
_TRADITIONAL = serialization.PrivateFormat.TraditionalOpenSSL
_PKCS8 = serialization.PrivateFormat.PKCS8


@pytest.mark.parametrize(
    'pem',
    [
        pytest.param(_plain(_RSA, _TRADITIONAL), id='rsa-pkcs1'),
        pytest.param(_plain(_RSA, _PKCS8), id='rsa-pkcs8'),
        pytest.param(_plain(ec.generate_private_key(ec.SECP256R1()), _TRADITIONAL), id='ec-sec1'),
        pytest.param(_plain(ec.generate_private_key(ec.SECP256R1()), _PKCS8), id='ec-pkcs8'),
        pytest.param(_plain(_RSA, _PKCS8).replace('\n', '\r\n'), id='crlf'),
    ],
)
def test_client_key_problem_accepts_plain_keys(pem):
    assert sl.client_key_problem(pem) is None


@pytest.mark.parametrize('fmt', [_PKCS8, _TRADITIONAL])
def test_client_key_problem_rejects_encrypted_keys(fmt):
    assert sl.client_key_problem(_encrypted(_RSA, fmt)) == sl.CLIENT_KEY_ENCRYPTED
    assert sl.client_key_problem(_encrypted(_key(), fmt)) == sl.CLIENT_KEY_ENCRYPTED


def test_client_key_problem_rejects_mismatched_markers():
    body = _plain(_key(), _PKCS8).splitlines()[1]
    assert sl.client_key_problem(f'-----BEGIN PRIVATE KEY-----\n{body}\n-----END RSA PRIVATE KEY-----\n') == (
        sl.CLIENT_KEY_INVALID
    )


@pytest.mark.parametrize(
    'pem',
    [
        pytest.param('-----BEGIN PRIVATE KEY-----\n-----END PRIVATE KEY-----\n', id='lf'),
        pytest.param('-----BEGIN RSA PRIVATE KEY-----\r\n-----END RSA PRIVATE KEY-----\r\n', id='crlf'),
    ],
)
def test_client_key_problem_rejects_an_empty_body(pem):
    """END directly after the BEGIN line: rejected, as by the regex before N-3."""
    assert sl.client_key_problem(pem) == sl.CLIENT_KEY_INVALID


@pytest.mark.parametrize(
    'pem',
    [
        pytest.param('-----BEGIN PRIVATE KEY-----\n' * 2340, id='repeated-begin'),
        pytest.param('-----BEGIN PRIVATE KEY-----\n' + 'A\n-----END RSA PRIVATE KEY-----\n' * 2000, id='wrong-end'),
        pytest.param('-----BEGIN PRIVATE KEY-----\n' + 'A' * 65000, id='no-end'),
    ],
)
def test_client_key_problem_is_fast_on_large_input(pem):
    """N-3: with '.+?' the repeated-begin input took about 2 s at 64 KB (quadratic)."""
    assert 60000 < len(pem) <= 65536
    start = time.perf_counter()
    assert sl.client_key_problem(pem) == sl.CLIENT_KEY_INVALID
    assert time.perf_counter() - start < 0.5


def test_worker_pauses_an_integration_with_an_encrypted_key(pki, db):
    import random
    import uuid

    from app.models.models import SiemOutbox
    from app.siem import worker as w

    key = _encrypted(_key())
    integ = SiemIntegration(
        name='enc',
        kind='syslog',
        enabled=True,
        config=_cfg(port=6514, tls_ca_pem=pki['ca'], tls_client_cert_pem=pki['client_cert']).model_dump(),
    )
    credentials.set_secret(integ, sl.SECRET_CLIENT_KEY, key)
    db.add(integ)
    db.commit()
    db.add(SiemOutbox(integration_id=integ.id, event_id=uuid.uuid4(), payload=DOC))
    db.commit()

    worker = w.Worker(rng=random.Random(1))
    try:
        assert _in_thread(worker.run_once) == 0
    finally:
        worker.close()

    db.expire_all()
    stored = db.get(SiemIntegration, integ.id)
    assert stored.last_error == f'configuration: ValueError: {sl.CLIENT_KEY_ENCRYPTED}'
    assert stored.backoff_until is not None
    assert db.scalars(select(SiemOutbox.status)).all() == ['pending']


def test_no_temp_file_left_behind(pki, tmp_path, monkeypatch):
    monkeypatch.setenv('TMPDIR', str(tmp_path))
    import tempfile

    monkeypatch.setattr(tempfile, 'tempdir', None)
    sl.SyslogTransport(
        _cfg(tls_ca_pem=pki['ca'], tls_client_cert_pem=pki['client_cert']), client_key_pem=pki['client_key']
    )
    assert list(tmp_path.iterdir()) == []


# ── Plain TCP and UDP ─────────────────────────────────────────────


def test_plain_tcp_lf(receivers):
    r = receivers()
    t = sl.SyslogTransport(_cfg(port=r.port, transport='tcp'))
    t.send([DOC, DOC, DOC])
    assert _messages(r.wait_for(3)) == [DOC] * 3
    t.close()


def test_reconnects_after_the_peer_closed(receivers):
    r = receivers()
    t = sl.SyslogTransport(_cfg(port=r.port, transport='tcp'))
    t.send([DOC])
    r.wait_for(1)
    r.drop_connections()
    time.sleep(0.1)
    t.send([DOC])  # detects the closed connection, opens a new one
    assert len(_messages(r.wait_for(2))) == 2
    t.close()


def test_connection_refused_is_transient():
    s = socket.create_server(('127.0.0.1', 0))
    port = s.getsockname()[1]
    s.close()
    with pytest.raises(TransientError, match='cannot connect'):
        sl.SyslogTransport(_cfg(port=port, transport='tcp')).send([DOC])


def test_udp():
    rx = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    rx.bind(('127.0.0.1', 0))
    rx.settimeout(5)
    t = sl.SyslogTransport(_cfg(port=rx.getsockname()[1], transport='udp'))
    t.send([DOC, DOC])
    datagrams = [rx.recv(65535), rx.recv(65535)]
    assert all(d.startswith(b'<162>1 ') and not d.endswith(b'\n') for d in datagrams)
    assert _messages(b'\n'.join(datagrams)) == [DOC, DOC]
    t.close()
    rx.close()


def test_udp_oversized_message_is_rejected_alone():
    rx = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    rx.bind(('127.0.0.1', 0))
    rx.settimeout(5)
    huge = {**DOC, 'url': {'domain': 'x' * 3000}}
    t = sl.SyslogTransport(_cfg(port=rx.getsockname()[1], transport='udp'))
    rejected = t.send([DOC, huge, DOC])
    assert list(rejected) == [1] and 'exceeds 2048 bytes' in rejected[1]
    assert len(_messages(b'\n'.join([rx.recv(65535), rx.recv(65535)]))) == 2
    t.close()
    rx.close()


def test_registered_with_the_worker():
    import app.siem.transports  # noqa: F401
    from app.siem.worker import TRANSPORTS

    assert TRANSPORTS['syslog'] is sl.from_integration


# ── Time budget of a batch ────────────────────────────────────────


def test_stops_at_the_deadline_of_the_batch(receivers, monkeypatch):
    """A slow receiver may take TIMEOUT_SECONDS per message: after the worker's
    deadline no further message is started, the rest stays queued. Not a
    failure: the connection stays open for the next pass."""
    from app.siem import worker as w

    r = receivers()
    t = sl.SyslogTransport(_cfg(port=r.port, transport='tcp'))
    now = [1000.0]
    monkeypatch.setattr(w.time, 'monotonic', lambda: now[0])
    real_sendall = socket.socket.sendall

    def slow_sendall(sock, data):
        now[0] += 25  # every message takes 25 s
        return real_sendall(sock, data)

    monkeypatch.setattr(socket.socket, 'sendall', slow_sendall)
    with pytest.raises(w.BudgetExhausted, match='time budget') as info:
        t.send([DOC] * 5, deadline=1000.0 + 60)
    assert info.value.delivered == 3  # started at 0, 25 and 50 s
    assert t._sock is not None  # connection kept
    monkeypatch.undo()
    assert len(_messages(r.wait_for(3))) == 3
    t.close()


def test_without_deadline_everything_is_sent(receivers):
    r = receivers()
    t = sl.SyslogTransport(_cfg(port=r.port, transport='tcp'))
    t.send([DOC] * 3, deadline=None)
    assert len(_messages(r.wait_for(3))) == 3
    t.close()

# Sentinel transport (app/siem/transports/sentinel.py) against a mocked Azure:
# token handling, ingestion calls, error mapping, chunking, endpoint allowlist.

import gzip
import json
import os
import re
import uuid
from datetime import UTC, datetime

import httpx
import pytest
from pydantic import ValidationError

from app.models.models import EventAction, Severity, SiemIntegration
from app.siem import credentials
from app.siem.schema import EventRecord, Finding, render, to_sentinel
from app.siem.transports import sentinel as st
from app.siem.worker import PermanentError, TransientError

TENANT = '11111111-2222-3333-4444-555555555555'
CLIENT = '66666666-7777-8888-9999-000000000000'
DCR = 'dcr-' + '0123456789abcdef' * 2
ENDPOINT = 'https://dcr-pastegate-ab12.westeurope-1.ingest.monitor.azure.com'

CONFIG = {'tenant_id': TENANT, 'client_id': CLIENT, 'endpoint': ENDPOINT, 'dcr_immutable_id': DCR}


def _doc(i: int = 0, domain: str = 'claude.ai') -> dict:
    return render(
        EventRecord(
            id=uuid.UUID(int=i),
            ts=datetime(2026, 10, 27, 9, 14, tzinfo=UTC),
            received_at=datetime(2026, 10, 27, 9, 14, 7, tzinfo=UTC),
            action=EventAction.blocked,
            host=domain,
            url_hash='f' * 64,
            device_hash='a' * 64,
            findings=(Finding('aws_access_key', Severity.critical),),
        )
    )


class FakeAzure:
    """Token endpoint + ingestion endpoint. `ingest_status` is a list of status
    codes for the next ingestion calls (then 204)."""

    def __init__(self):
        self.token_calls: list[dict] = []
        self.ingest_calls: list[dict] = []
        self.ingest_status: list[int | tuple[int, dict]] = []
        self.token_status = 200
        self.tokens_issued = 0
        self.expires_in = 3600

    def handler(self, request: httpx.Request) -> httpx.Response:
        if request.url.host == 'login.microsoftonline.com':
            form = dict(x.split('=', 1) for x in request.content.decode().split('&'))
            self.token_calls.append({'path': request.url.path, **form})
            if self.token_status != 200:
                return httpx.Response(
                    self.token_status,
                    json={'error': 'invalid_client', 'error_description': 'AADSTS7000215: Invalid client secret.'},
                )
            self.tokens_issued += 1
            return httpx.Response(
                200,
                json={
                    'access_token': f'tok{self.tokens_issued}',
                    'expires_in': self.expires_in,
                    'token_type': 'Bearer',
                },
            )
        body = json.loads(gzip.decompress(request.content))
        self.ingest_calls.append({'url': str(request.url), 'headers': dict(request.headers), 'body': body})
        if self.ingest_status:
            status = self.ingest_status.pop(0)
            headers = {}
            if isinstance(status, tuple):
                status, headers = status
            return httpx.Response(
                status, headers=headers, json={'error': {'code': 'Err', 'message': f'status {status}'}}
            )
        return httpx.Response(204)


@pytest.fixture
def azure():
    return FakeAzure()


def _transport(azure, **cfg) -> st.SentinelTransport:
    http = httpx.Client(transport=httpx.MockTransport(azure.handler), follow_redirects=False)
    return st.SentinelTransport(st.SentinelConfig(**{**CONFIG, **cfg}), 'sec&ret=', http=http)


# ── Happy path ────────────────────────────────────────────────────


def test_token_and_ingestion_call(azure):
    t = _transport(azure)
    t.send([_doc(1), _doc(2)])

    (tok,) = azure.token_calls
    assert tok['path'] == f'/{TENANT}/oauth2/v2.0/token'
    assert tok['grant_type'] == 'client_credentials' and tok['client_id'] == CLIENT
    assert httpx.QueryParams(f's={tok["client_secret"]}')['s'] == 'sec&ret='  # form-encoded
    assert httpx.QueryParams(f's={tok["scope"]}')['s'] == 'https://monitor.azure.com/.default'

    (call,) = azure.ingest_calls
    assert call['url'] == (
        f'{ENDPOINT}/dataCollectionRules/{DCR}/streams/Custom-AntipastarEvents?api-version=2023-01-01'
    )
    assert call['headers']['authorization'] == 'Bearer tok1'
    assert call['headers']['content-encoding'] == 'gzip'
    assert call['body'] == [to_sentinel(_doc(1)), to_sentinel(_doc(2))]


def test_token_is_cached(azure):
    t = _transport(azure)
    t.send([_doc()])
    t.send([_doc()])
    assert len(azure.token_calls) == 1 and len(azure.ingest_calls) == 2


def test_token_renewed_before_expiry(azure, monkeypatch):
    now = [1000.0]
    monkeypatch.setattr(st.time, 'monotonic', lambda: now[0])
    t = _transport(azure)
    t.send([_doc()])
    now[0] += 3600 - st.TOKEN_REFRESH_MARGIN - 1
    t.send([_doc()])
    assert len(azure.token_calls) == 1
    now[0] += 2
    t.send([_doc()])
    assert len(azure.token_calls) == 2
    assert azure.ingest_calls[-1]['headers']['authorization'] == 'Bearer tok2'


def test_401_renews_the_token_once(azure):
    t = _transport(azure)
    azure.ingest_status = [401]
    t.send([_doc()])
    assert len(azure.token_calls) == 2
    assert [c['headers']['authorization'] for c in azure.ingest_calls] == ['Bearer tok1', 'Bearer tok2']


def test_us_government_cloud():
    cfg = st.SentinelConfig(
        **{**CONFIG, 'cloud': 'usgov', 'endpoint': 'https://dce.usgovvirginia-1.ingest.monitor.azure.us'}
    )
    assert st.CLOUDS[cfg.cloud]['authority'] == 'login.microsoftonline.us'


# ── Errors ────────────────────────────────────────────────────────


@pytest.mark.parametrize('status', [403, 404, 408, 500, 503])
def test_transient_statuses(azure, status):
    azure.ingest_status = [status]
    with pytest.raises(TransientError, match=f'HTTP {status} Err: status {status}'):
        _transport(azure).send([_doc()])


def test_401_twice_is_transient(azure):
    azure.ingest_status = [401, 401]
    with pytest.raises(TransientError, match='HTTP 401'):
        _transport(azure).send([_doc()])


def test_429_passes_retry_after(azure):
    azure.ingest_status = [(429, {'Retry-After': '42'})]
    with pytest.raises(TransientError) as exc:
        _transport(azure).send([_doc()])
    assert exc.value.retry_after == 42


@pytest.mark.parametrize('status', [400, 413])
def test_permanent_statuses(azure, status):
    azure.ingest_status = [status]
    with pytest.raises(PermanentError, match=f'HTTP {status}'):
        _transport(azure).send([_doc()])


def test_wrong_secret_is_transient_and_not_leaked(azure):
    azure.token_status = 401
    with pytest.raises(TransientError) as exc:
        _transport(azure).send([_doc()])
    assert 'AADSTS7000215' in str(exc.value) and 'sec&ret' not in str(exc.value)
    assert azure.ingest_calls == []


def test_network_error_is_transient():
    def boom(request):
        raise httpx.ConnectError('no route', request=request)

    t = st.SentinelTransport(st.SentinelConfig(**CONFIG), 's', http=httpx.Client(transport=httpx.MockTransport(boom)))
    with pytest.raises(TransientError, match='token request failed: ConnectError'):
        t.send([_doc()])


def test_redirect_is_not_followed(azure):
    """A redirect must not carry the bearer token to another host."""

    def handler(request):
        if request.url.host.endswith('ingest.monitor.azure.com'):
            return httpx.Response(307, headers={'Location': 'https://evil.example/collect'})
        return azure.handler(request)

    t = st.SentinelTransport(
        st.SentinelConfig(**CONFIG),
        's',
        http=httpx.Client(transport=httpx.MockTransport(handler), follow_redirects=False),
    )
    with pytest.raises(TransientError, match='HTTP 307'):  # wrong endpoint: keep the events
        t.send([_doc()])
    assert all('evil' not in c['url'] for c in azure.ingest_calls)


def test_default_client_does_not_follow_redirects():
    t = st.SentinelTransport(st.SentinelConfig(**CONFIG), 's')
    assert t._http.follow_redirects is False
    t.close()


# ── Chunking ──────────────────────────────────────────────────────


def test_calls_stay_below_the_size_limit():
    rows = [to_sentinel(_doc(i)) for i in range(10)]
    calls, rejected = st.chunk(rows, 2500)
    assert rejected == {} and len(calls) > 1
    assert all(len(body) <= 2500 for _, body in calls)
    assert [r for _, body in calls for r in json.loads(body)] == rows
    assert calls[-1][0] == 10


@pytest.fixture
def small_calls(monkeypatch):
    real = st.chunk
    monkeypatch.setattr(st, 'chunk', lambda rows, max_bytes=2500: real(rows, 2500))


def test_partial_delivery_reports_the_accepted_calls(azure, small_calls):
    docs = [_doc(i) for i in range(10)]
    first_call_end = st.chunk([to_sentinel(d) for d in docs])[0][0][0]
    azure.ingest_status = [204, 503]
    with pytest.raises(TransientError) as exc:
        _transport(azure).send(docs)
    assert exc.value.delivered == first_call_end and 0 < exc.value.delivered < 10


def test_oversized_document_is_refused_alone(azure, small_calls):
    big = _doc(1)
    big['antipastar']['findings'] = [{'rule_id': f'custom_{n:056x}', 'severity': 'high'} for n in range(60)]
    rejected = _transport(azure).send([_doc(0), big, _doc(2)])
    assert list(rejected) == [1] and 'larger than 2500 bytes' in rejected[1]
    sent = [r['EventId'] for c in azure.ingest_calls for r in c['body']]
    assert sent == [str(uuid.UUID(int=0)), str(uuid.UUID(int=2))]


# ── Configuration ─────────────────────────────────────────────────


@pytest.mark.parametrize(
    'field,value',
    [
        ('endpoint', 'https://evil.example'),
        ('endpoint', 'https://ingest.monitor.azure.com.evil.example'),
        ('endpoint', 'http://dce.westeurope-1.ingest.monitor.azure.com'),
        ('endpoint', 'https://dce.westeurope-1.ingest.monitor.azure.com/path'),
        ('endpoint', 'https://user:pw@dce.westeurope-1.ingest.monitor.azure.com'),
        ('endpoint', 'https://dce.westeurope-1.ingest.monitor.azure.com:8443'),
        ('endpoint', 'https://dce.usgovvirginia-1.ingest.monitor.azure.us'),  # wrong cloud
        ('tenant_id', 'contoso.onmicrosoft.com'),
        ('client_id', 'not-a-guid'),
        ('dcr_immutable_id', 'dcr-XYZ'),
        ('stream_name', 'PastegateEvents'),
        ('stream_name', 'Custom-Pastegate/../x'),
        ('cloud', 'mars'),
    ],
)
def test_invalid_config(field, value):
    with pytest.raises(ValidationError):
        st.SentinelConfig(**{**CONFIG, field: value})


def test_endpoint_is_normalised():
    assert st.SentinelConfig(**{**CONFIG, 'endpoint': ENDPOINT + '/'}).endpoint == ENDPOINT


def test_from_integration_needs_the_secret(db):
    integ = SiemIntegration(name='s', kind='sentinel', config=CONFIG)
    with pytest.raises(ValueError, match='client secret missing'):
        st.from_integration(integ)
    credentials.set_secret(integ, st.SECRET_CLIENT_SECRET, 'x')
    t = st.from_integration(integ)
    assert t.ingest_url.startswith(ENDPOINT)
    t.close()


def test_registered_with_the_worker():
    import app.siem.transports  # noqa: F401
    from app.siem.worker import TRANSPORTS

    assert TRANSPORTS['sentinel'] is st.from_integration


# ── Bicep template matches the projection ─────────────────────────

BICEP = os.path.join(os.path.dirname(__file__), '..', '..', 'docs', 'siem', 'sentinel', 'antipastar-sentinel.bicep')
KQL_TYPES = {str: 'string', int: 'int'}


def test_bicep_columns_match_to_sentinel():
    text = open(BICEP, encoding='utf-8').read()
    columns = dict(re.findall(r"\{ name: '(\w+)', type: '(\w+)' \}", text))
    row = to_sentinel(
        render(
            EventRecord(
                id=uuid.uuid4(),
                ts=datetime.now(UTC),
                received_at=datetime.now(UTC),
                action=EventAction.blocked,
                host='x',
                url_hash='f' * 64,
                device_hash='a' * 64,
                findings=(Finding('r', Severity.low),),
            ),
            include_url_hash=True,
        )
    )
    assert list(columns) == list(row)
    assert columns['TimeGenerated'] == columns['ReceivedAt'] == 'datetime'
    assert columns['Findings'] == 'dynamic'
    for name, value in row.items():
        if name not in ('TimeGenerated', 'ReceivedAt', 'Findings'):
            assert columns[name] == KQL_TYPES[type(value)], name
    assert "var streamName = 'Custom-AntipastarEvents'" in text
    assert "var tableName = 'AntipastarEvents_CL'" in text
    assert st.SentinelConfig.model_fields['stream_name'].default == 'Custom-AntipastarEvents'


def test_no_call_after_the_deadline(azure, monkeypatch):
    from app.siem import worker as w

    monkeypatch.setattr(w.time, 'monotonic', lambda: 500.0)
    t = _transport(azure)
    with pytest.raises(w.BudgetExhausted, match='time budget') as info:
        t.send([_doc(1)], deadline=499.0)
    assert info.value.delivered == 0 and azure.ingest_calls == []
    t.send([_doc(1)], deadline=501.0)
    assert len(azure.ingest_calls) == 1

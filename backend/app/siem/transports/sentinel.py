# app/siem/transports/sentinel.py
# Microsoft Sentinel via the Azure Monitor Logs Ingestion API.
#
#   token:  POST https://<authority>/<tenant>/oauth2/v2.0/token   (client credentials)
#   ingest: POST <endpoint>/dataCollectionRules/<dcr>/streams/<stream>?api-version=2023-01-01
#
# The documents are sent as the flat Sentinel projection (schema.to_sentinel),
# as a JSON array, gzip-compressed, at most MAX_CALL_BYTES per call. The
# endpoint must be an Azure Monitor ingestion host of the selected cloud, and
# redirects are never followed: the bearer token only goes to Azure.
#
# Errors:
#   401                         token renewed once, then transient
#   3xx, 403, 404               transient (redirect never followed, role assignment,
#                               DCR or stream wrong) – events are kept until the
#                               configuration is fixed
#   408, 429, 5xx, network      transient (Retry-After honoured)
#   other 4xx (400, 413)        permanent – the documents are refused; if no call
#                               of the batch got through, the worker keeps the rows
#                               and pauses the destination first (see worker.py)
#
# Calls of a batch stop at the worker's deadline (BudgetExhausted with the
# number of documents delivered so far).

import gzip
import json
import time
from typing import Literal
from urllib.parse import urlparse

import httpx
from pydantic import BaseModel, Field, field_validator, model_validator

from app.models.models import SiemIntegration
from app.siem import credentials
from app.siem.schema import to_sentinel
from app.siem.worker import BudgetExhausted, PermanentError, TransientError, deadline_passed

API_VERSION = '2023-01-01'
TIMEOUT = httpx.Timeout(15.0)
MAX_CALL_BYTES = 1_000_000  # API limit is 1 MB per call (before compression)
TOKEN_REFRESH_MARGIN = 300  # renew 5 min before expiry

CLOUDS = {
    'public': {
        'authority': 'login.microsoftonline.com',
        'scope': 'https://monitor.azure.com/.default',
        'ingest_suffix': '.ingest.monitor.azure.com',
    },
    'usgov': {
        'authority': 'login.microsoftonline.us',
        'scope': 'https://monitor.azure.us/.default',
        'ingest_suffix': '.ingest.monitor.azure.us',
    },
    'china': {
        'authority': 'login.chinacloudapi.cn',
        'scope': 'https://monitor.azure.cn/.default',
        'ingest_suffix': '.ingest.monitor.azure.cn',
    },
}

SECRET_CLIENT_SECRET = 'client_secret'
# Stream of the data collection rule in docs/siem (until 0.3 'Custom-PastegateEvents')
DEFAULT_STREAM = 'Custom-AntipastarEvents'

_GUID = r'^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$'


class SentinelConfig(BaseModel):
    tenant_id: str = Field(pattern=_GUID)
    client_id: str = Field(pattern=_GUID)
    endpoint: str = Field(max_length=255)
    dcr_immutable_id: str = Field(pattern=r'^dcr-[0-9a-f]{32}$')
    stream_name: str = Field(default=DEFAULT_STREAM, pattern=r'^Custom-[A-Za-z0-9_]{1,100}$')
    cloud: Literal['public', 'usgov', 'china'] = 'public'

    @field_validator('endpoint')
    @classmethod
    def _endpoint_shape(cls, v: str) -> str:
        v = v.strip().rstrip('/')
        u = urlparse(v)
        if (
            u.scheme != 'https'
            or not u.hostname
            or u.path
            or u.query
            or u.fragment
            or u.username
            or u.password
            or u.port not in (None, 443)
        ):
            raise ValueError('endpoint must be https://<host> without path')
        return v

    @model_validator(mode='after')
    def _endpoint_in_cloud(self):
        suffix = CLOUDS[self.cloud]['ingest_suffix']
        if not urlparse(self.endpoint).hostname.lower().endswith(suffix):
            raise ValueError(f'endpoint must be an Azure Monitor ingestion host (*{suffix})')
        return self


def _azure_error(response: httpx.Response) -> str:
    """Short reason from an Azure error body – never the whole body."""
    try:
        body = response.json()
    except ValueError:
        return ''
    err = body.get('error')
    if isinstance(err, dict):
        text = f'{err.get("code", "")}: {err.get("message", "")}'
    else:
        text = f'{err or ""}: {body.get("error_description", "")}'
    return text.strip(': ')[:300]


def _retry_after(response: httpx.Response) -> float | None:
    try:
        return float(response.headers['Retry-After'])
    except (KeyError, ValueError):
        return None


def chunk(rows: list[dict], max_bytes: int = MAX_CALL_BYTES) -> tuple[list[tuple[int, bytes]], dict[int, str]]:
    """Split into calls below max_bytes. Returns ([(end index, JSON array)],
    {index: reason}) – a row too large on its own is refused alone."""
    calls, rejected, current, size = [], {}, [], 2  # 2 = '[]'
    for i, row in enumerate(rows):
        encoded = json.dumps(row, ensure_ascii=False, separators=(',', ':')).encode()
        if len(encoded) + 2 > max_bytes:
            rejected[i] = f'document larger than {max_bytes} bytes'
            continue
        if current and size + 1 + len(encoded) > max_bytes:
            calls.append((i, current))
            current, size = [], 2
        size += len(encoded) + (1 if current else 0)
        current.append(encoded)
    if current:
        calls.append((len(rows), current))
    return [(end, b'[' + b','.join(c) + b']') for end, c in calls], rejected


class SentinelTransport:
    batch_size = 500

    def __init__(self, cfg: SentinelConfig, client_secret: str, http: httpx.Client | None = None):
        self.cfg = cfg
        self._secret = client_secret
        self._cloud = CLOUDS[cfg.cloud]
        self._http = http or httpx.Client(timeout=TIMEOUT, follow_redirects=False)
        self._token: str | None = None
        self._token_expires = 0.0

    @classmethod
    def from_integration(cls, integration: SiemIntegration) -> 'SentinelTransport':
        cfg = SentinelConfig.model_validate(integration.config)
        secret = credentials.get_secret(integration, SECRET_CLIENT_SECRET)
        if not secret:
            raise ValueError('client secret missing')
        return cls(cfg, secret)

    @property
    def ingest_url(self) -> str:
        return (
            f'{self.cfg.endpoint}/dataCollectionRules/{self.cfg.dcr_immutable_id}'
            f'/streams/{self.cfg.stream_name}?api-version={API_VERSION}'
        )

    # ── token ──

    def _get_token(self) -> str:
        if self._token and time.monotonic() < self._token_expires:
            return self._token
        url = f'https://{self._cloud["authority"]}/{self.cfg.tenant_id}/oauth2/v2.0/token'
        try:
            r = self._http.post(
                url,
                data={
                    'grant_type': 'client_credentials',
                    'client_id': self.cfg.client_id,
                    'client_secret': self._secret,
                    'scope': self._cloud['scope'],
                },
            )
        except httpx.HTTPError as exc:
            raise TransientError(f'token request failed: {type(exc).__name__}') from None
        if r.status_code != 200:
            # Wrong tenant/client/secret is a configuration error: keep the events
            raise TransientError(
                f'token request refused (HTTP {r.status_code}) {_azure_error(r)}'.strip(), retry_after=_retry_after(r)
            )
        body = r.json()
        self._token = body['access_token']
        self._token_expires = time.monotonic() + max(int(body.get('expires_in', 3600)) - TOKEN_REFRESH_MARGIN, 60)
        return self._token

    # ── ingest ──

    def _post(self, body: bytes) -> httpx.Response:
        try:
            return self._http.post(
                self.ingest_url,
                content=gzip.compress(body),
                headers={
                    'Authorization': f'Bearer {self._get_token()}',
                    'Content-Type': 'application/json',
                    'Content-Encoding': 'gzip',
                },
            )
        except httpx.HTTPError as exc:
            raise TransientError(f'ingestion request failed: {type(exc).__name__}') from None

    def send(self, documents: list[dict], deadline: float | None = None) -> dict[int, str]:
        calls, rejected = chunk([to_sentinel(d) for d in documents])
        delivered = 0  # index after the last accepted call
        for end, body in calls:
            if deadline_passed(deadline):
                raise BudgetExhausted('batch time budget used up', delivered=delivered, rejected=rejected)
            try:
                r = self._post(body)
                if r.status_code == 401:  # token revoked or expired early
                    self._token = None
                    r = self._post(body)
            except TransientError as exc:
                raise TransientError(
                    str(exc), delivered=delivered, rejected=rejected, retry_after=exc.retry_after
                ) from None

            if 200 <= r.status_code < 300:
                delivered = end
                continue
            reason = f'HTTP {r.status_code} {_azure_error(r)}'.strip()
            if r.status_code < 400 or r.status_code in (401, 403, 404, 408, 429) or r.status_code >= 500:
                raise TransientError(reason, delivered=delivered, rejected=rejected, retry_after=_retry_after(r))
            raise PermanentError(reason, delivered=delivered, rejected=rejected)
        return rejected

    def close(self) -> None:
        self._http.close()


def from_integration(integration: SiemIntegration) -> SentinelTransport:
    return SentinelTransport.from_integration(integration)

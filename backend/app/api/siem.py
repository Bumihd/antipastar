# app/api/siem.py
# Configuration of SIEM integrations (dashboard).
#
# Rules:
#   - Nothing here talks to a destination. The test endpoint only queues a
#     document; delivery is the worker's job (app/siem/worker.py).
#   - Secrets (Sentinel client secret, syslog TLS client key) are write-only:
#     responses only say whether a field is set (secrets_set), audit entries
#     name changed fields, never values.
#   - Request bodies are validated here, not by FastAPI: its default 422 echoes
#     the rejected input, which could be a secret.
#
# Secrets in PUT: a field missing from `secrets` (or an empty string) keeps the
# stored value, a non-empty string replaces it, null clears it.

import uuid
from dataclasses import asdict, dataclass
from datetime import UTC, datetime
from typing import Annotated, Any, Literal

from fastapi import APIRouter, Body, Depends, HTTPException, Request, Response
from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator
from sqlalchemy import delete, func, select, text, update
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.core import secretbox
from app.core.database import get_db
from app.core.deps import require_roles
from app.core.i18n import _
from app.models.models import AuditLog, EventAction, Severity, SiemIntegration, SiemOutbox, User, UserRole
from app.siem import credentials, health
from app.siem.schema import EventRecord, render
from app.siem.transports import file, sentinel, syslog

router = APIRouter(prefix='/api/v1/admin/siem', tags=['siem'])

RequireSiemRead = Depends(require_roles(UserRole.itsec, UserRole.infosec, UserRole.admin, UserRole.dataprivacy))
RequireSiemWrite = Depends(require_roles(UserRole.itsec, UserRole.infosec))

MAX_SECRET_LENGTH = 65536


# ── Kinds ─────────────────────────────────────────────────────────


@dataclass(frozen=True)
class SecretField:
    name: str
    required: bool = False  # always needed
    required_with: str | None = None  # needed once this config field is set


@dataclass(frozen=True)
class Kind:
    model: type[BaseModel]
    secrets: tuple[SecretField, ...] = ()


KINDS: dict[str, Kind] = {
    'syslog': Kind(
        model=syslog.SyslogConfig,
        secrets=(SecretField(name=syslog.SECRET_CLIENT_KEY, required_with='tls_client_cert_pem'),),
    ),
    'file': Kind(model=file.FileConfig),
    'sentinel': Kind(
        model=sentinel.SentinelConfig,
        secrets=(SecretField(name=sentinel.SECRET_CLIENT_SECRET, required=True),),
    ),
}


def _field_spec(name: str, prop: dict, required: bool) -> dict:
    """One config field for the dashboard form, from the model's JSON schema."""
    variants = prop.get('anyOf', [prop])
    main = next((v for v in variants if v.get('type') != 'null'), {})
    return {
        'name': name,
        'type': main.get('type', 'string'),  # string | integer | boolean
        'required': required,
        'nullable': any(v.get('type') == 'null' for v in variants),
        'default': prop.get('default'),
        'choices': main.get('enum'),
        'min_length': main.get('minLength'),
        'max_length': main.get('maxLength'),
        'minimum': main.get('minimum'),
        'maximum': main.get('maximum'),
        'pattern': main.get('pattern'),
        'multiline': name.endswith('_pem'),
    }


def _kind_spec(kind: str, spec: Kind) -> dict:
    schema = spec.model.model_json_schema()
    required = set(schema.get('required', []))
    return {
        'kind': kind,
        'fields': [_field_spec(name, prop, name in required) for name, prop in schema['properties'].items()],
        'secret_fields': [asdict(s) for s in spec.secrets],
    }


# ── Validation ────────────────────────────────────────────────────
# Messages never contain the rejected input. Generic field messages reuse the
# custom_rules.field_* texts.

_VALUE_ERRORS = {
    'TLS settings require transport "tls"': 'siem.tls_requires_transport',
    'endpoint must be https://<host> without path': 'siem.endpoint_shape',
}
_ENDPOINT_CLOUD = 'endpoint must be an Azure Monitor ingestion host'

# Shape checks of secret values: (kind, field) → function returning a problem
# (a key of _SECRET_PROBLEMS) or None
_SECRET_CHECKS = {('syslog', syslog.SECRET_CLIENT_KEY): syslog.client_key_problem}
_SECRET_PROBLEMS = {
    syslog.CLIENT_KEY_ENCRYPTED: 'siem.client_key_encrypted',
    syslog.CLIENT_KEY_INVALID: 'siem.client_key_invalid',
}


def _loc(prefix: str, loc: tuple) -> str:
    out = prefix
    for part in loc:
        out += f'[{part}]' if isinstance(part, int) else (f'.{part}' if out else str(part))
    return out or 'body'


def _invalid(exc: ValidationError, prefix: str = '') -> HTTPException:
    err = exc.errors(include_url=False, include_input=False)[0]
    field = _loc(prefix, err.get('loc', ()))
    kind = err.get('type', '')
    ctx = err.get('ctx') or {}
    if kind == 'missing':
        detail = _('custom_rules.field_missing', field=field)
    elif kind == 'extra_forbidden':
        detail = _('custom_rules.field_unknown', field=field)
    elif kind in ('string_too_short', 'too_short'):
        detail = _('custom_rules.field_too_short', field=field, min=ctx.get('min_length'))
    elif kind in ('string_too_long', 'too_long'):
        detail = _('custom_rules.field_too_long', field=field, max=ctx.get('max_length'))
    elif kind == 'greater_than_equal':
        detail = _('custom_rules.field_too_small', field=field, min=ctx.get('ge'))
    elif kind == 'less_than_equal':
        detail = _('custom_rules.field_too_large', field=field, max=ctx.get('le'))
    elif kind in ('literal_error', 'enum'):
        detail = _('custom_rules.field_choice', field=field, choices=ctx.get('expected', ''))
    elif kind == 'value_error':
        message = str(ctx.get('error', ''))
        if message in _VALUE_ERRORS:
            detail = _(_VALUE_ERRORS[message])
        elif message.startswith(_ENDPOINT_CLOUD):
            detail = _('siem.endpoint_cloud', suffix=message.rsplit('(', 1)[-1].strip('*)'))
        else:
            detail = _('custom_rules.field_invalid', field=field)
    elif kind.endswith('_type') or kind.endswith('_parsing'):
        detail = _('custom_rules.field_type', field=field)
    else:
        detail = _('custom_rules.field_invalid', field=field)
    return HTTPException(status_code=422, detail=detail)


class IntegrationIn(BaseModel):
    model_config = ConfigDict(extra='forbid')

    name: str = Field(min_length=1, max_length=80)
    kind: Literal['syslog', 'file', 'sentinel']
    enabled: bool = False
    config: dict[str, Any] = Field(default_factory=dict)
    secrets: dict[str, Annotated[str, Field(max_length=MAX_SECRET_LENGTH)] | None] = Field(default_factory=dict)
    min_severity: Severity = Severity.low
    actions: list[EventAction] = Field(default_factory=lambda: list(EventAction), min_length=1)
    include_url_hash: bool = False

    @field_validator('name')
    @classmethod
    def _strip_name(cls, v: str) -> str:
        v = v.strip()
        if not v:
            raise ValueError('empty')
        return v


def _parse(body: Any) -> IntegrationIn:
    try:
        return IntegrationIn.model_validate(body)
    except ValidationError as exc:
        raise _invalid(exc) from None


# Config is not secret: it is returned to every read role. A PEM field (CA or
# client certificate) must therefore never carry a private key, e.g. a pasted
# certificate + key bundle.
_PEM_KEY_MARKERS = ('PRIVATE KEY', 'Proc-Type:')


def _validate_config(kind: str, config: dict) -> dict:
    """Validated config as stored: only the fields given, values normalised by
    the model (e.g. endpoint without trailing slash). Unset fields keep their
    default, which the worker applies when it builds the transport."""
    model = KINDS[kind].model
    unknown = sorted(set(config) - set(model.model_fields))
    if unknown:
        raise HTTPException(status_code=422, detail=_('custom_rules.field_unknown', field=f'config.{unknown[0]}'))
    for name, value in sorted(config.items()):
        if name.endswith('_pem') and isinstance(value, str) and any(m in value for m in _PEM_KEY_MARKERS):
            raise HTTPException(status_code=422, detail=_('siem.private_key_in_config', field=f'config.{name}'))
    try:
        cfg = model.model_validate(config)
    except ValidationError as exc:
        raise _invalid(exc, 'config') from None
    dumped = cfg.model_dump(mode='json')
    return {k: dumped[k] for k in config}


def _secret_changes(kind: str, secrets: dict[str, str | None]) -> dict[str, str | None]:
    """{field: new value, or None to clear}; fields to keep are left out."""
    allowed = {s.name for s in KINDS[kind].secrets}
    for field in secrets:
        if field not in allowed:
            raise HTTPException(status_code=422, detail=_('siem.secret_unknown', field=field))
    changes = {f: v for f, v in secrets.items() if v is None or v.strip()}
    for field, value in changes.items():
        check = _SECRET_CHECKS.get((kind, field))
        problem = check(value) if check and value is not None else None
        if problem:
            raise HTTPException(status_code=422, detail=_(_SECRET_PROBLEMS[problem], field=field))
    if any(v is not None for v in changes.values()) and not secretbox.is_configured():
        raise HTTPException(status_code=409, detail=_('siem.integrations_key_missing'))
    return changes


def _check_required_secrets(kind: str, config: dict, present: set[str]) -> None:
    for s in KINDS[kind].secrets:
        needed = s.required or (s.required_with is not None and bool(config.get(s.required_with)))
        if needed and s.name not in present:
            raise HTTPException(status_code=422, detail=_('siem.secret_required', field=s.name))


def _check_name(db: Session, name: str, exclude: uuid.UUID | None = None) -> None:
    query = select(SiemIntegration.id).where(SiemIntegration.name == name)
    if exclude is not None:
        query = query.where(SiemIntegration.id != exclude)
    if db.scalar(query) is not None:
        raise HTTPException(status_code=409, detail=_('siem.name_taken'))


# ── Output ────────────────────────────────────────────────────────


def _queue_counts(db: Session) -> dict[tuple[uuid.UUID, str], int]:
    rows = db.execute(
        select(SiemOutbox.integration_id, SiemOutbox.status, func.count())
        .where(SiemOutbox.status.in_(('pending', 'dead')))
        .group_by(SiemOutbox.integration_id, SiemOutbox.status)
    ).all()
    return {(i, status): n for i, status, n in rows}


def _secret_fields(kind: str) -> tuple[SecretField, ...]:
    return KINDS[kind].secrets if kind in KINDS else ()


def _iso(dt: datetime | None) -> str | None:
    return dt.isoformat() if dt else None


def _out(integration: SiemIntegration, counts: dict[tuple[uuid.UUID, str], int]) -> dict:
    return {
        'id': str(integration.id),
        'name': integration.name,
        'kind': integration.kind,
        'enabled': integration.enabled,
        'config': integration.config or {},
        'secrets_set': {s.name: credentials.has_secret(integration, s.name) for s in _secret_fields(integration.kind)},
        'min_severity': integration.min_severity.value,
        'actions': list(integration.actions or []),
        'include_url_hash': integration.include_url_hash,
        'schema_major': integration.schema_major,
        'health': {
            **health.summary(integration),
            'queued': counts.get((integration.id, 'pending'), 0),
            'dead': counts.get((integration.id, 'dead'), 0),
        },
        'created_at': _iso(integration.created_at),
        'updated_at': _iso(integration.updated_at),
    }


def _get(db: Session, integration_id: uuid.UUID) -> SiemIntegration:
    integration = db.get(SiemIntegration, integration_id)
    if not integration:
        raise HTTPException(status_code=404, detail=_('siem.not_found'))
    return integration


def _audit(
    db: Session, request: Request, user: User, action: str, integration: SiemIntegration, note: str = ''
) -> None:
    # Name, kind and changed field names only – never config values or secrets
    reason = f'{integration.kind}: {integration.name}' + (f'; {note}' if note else '')
    db.add(
        AuditLog(
            actor_id=user.id,
            action=action,
            target_hash=integration.id.hex,
            reason=reason,
            ip_address=request.client.host if request.client else None,
        )
    )


def _commit(db: Session) -> None:
    try:
        db.commit()
    except IntegrityError:  # name taken by a concurrent request
        db.rollback()
        raise HTTPException(status_code=409, detail=_('siem.name_taken')) from None


# ── Endpoints ─────────────────────────────────────────────────────


@router.get('/kinds')
def list_kinds(user: User = RequireSiemRead):
    return {
        # False: secrets cannot be stored (INTEGRATIONS_KEY not set)
        'secrets_available': secretbox.is_configured(),
        'kinds': [_kind_spec(kind, spec) for kind, spec in KINDS.items()],
    }


@router.get('/integrations')
def list_integrations(db: Session = Depends(get_db), user: User = RequireSiemRead):
    integrations = db.scalars(select(SiemIntegration).order_by(SiemIntegration.name)).all()
    counts = _queue_counts(db)
    return [_out(i, counts) for i in integrations]


@router.post('/integrations', status_code=201)
def create_integration(
    request: Request,
    body: Any = Body(None),
    db: Session = Depends(get_db),
    user: User = RequireSiemWrite,
):
    data = _parse(body)
    config = _validate_config(data.kind, data.config)
    secrets = {f: v for f, v in _secret_changes(data.kind, data.secrets).items() if v is not None}
    _check_required_secrets(data.kind, config, set(secrets))
    _check_name(db, data.name)

    now = datetime.now(UTC)
    integration = SiemIntegration(
        id=uuid.uuid4(),
        name=data.name,
        kind=data.kind,
        enabled=data.enabled,
        config=config,
        min_severity=data.min_severity,
        actions=[a.value for a in data.actions],
        include_url_hash=data.include_url_hash,
        created_at=now,
        updated_at=now,
        created_by=user.id,
    )
    for field, value in secrets.items():
        credentials.set_secret(integration, field, value)
    db.add(integration)
    db.flush()
    _audit(db, request, user, 'siem_integration_created', integration)
    _commit(db)
    db.refresh(integration)
    return _out(integration, {})


@router.put('/integrations/{integration_id}')
def update_integration(
    integration_id: uuid.UUID,
    request: Request,
    body: Any = Body(None),
    db: Session = Depends(get_db),
    user: User = RequireSiemWrite,
):
    integration = _get(db, integration_id)
    data = _parse(body)
    if data.kind != integration.kind:
        raise HTTPException(status_code=422, detail=_('siem.kind_immutable'))
    config = _validate_config(data.kind, data.config)
    secret_changes = _secret_changes(data.kind, data.secrets)
    present = {s.name for s in KINDS[data.kind].secrets if credentials.has_secret(integration, s.name)}
    present = (present | {f for f, v in secret_changes.items() if v is not None}) - {
        f for f, v in secret_changes.items() if v is None
    }
    _check_required_secrets(data.kind, config, present)
    _check_name(db, data.name, exclude=integration.id)

    new = {
        'name': data.name,
        'enabled': data.enabled,
        'min_severity': data.min_severity,
        'actions': [a.value for a in data.actions],
        'include_url_hash': data.include_url_hash,
    }
    changed = [k for k, v in new.items() if getattr(integration, k) != v]
    old_config = integration.config or {}
    changed += [f'config.{k}' for k in sorted(set(old_config) | set(config)) if old_config.get(k) != config.get(k)]
    for field, value in sorted(secret_changes.items()):
        if value is None:
            if credentials.has_secret(integration, field):
                credentials.clear_secret(integration, field)
                changed.append(f'secret {field} cleared')
        else:
            credentials.set_secret(integration, field, value)
            changed.append(f'secret {field} replaced')

    if changed:
        if integration.include_url_hash and not data.include_url_hash:
            _strip_url_hash(db, integration.id)
        for k, v in new.items():
            setattr(integration, k, v)
        integration.config = config
        # The worker rebuilds its transport when updated_at changes; a changed
        # configuration is also worth a new attempt at once, so a running
        # pause ends here (the failure count stays until a delivery works).
        integration.updated_at = datetime.now(UTC)
        integration.backoff_until = None
        _audit(db, request, user, 'siem_integration_updated', integration, 'changed: ' + ', '.join(changed))
        _commit(db)
        db.refresh(integration)
    return _out(integration, _queue_counts(db))


def _strip_url_hash(db: Session, integration_id: uuid.UUID) -> None:
    """Switching "include URL hash" off: queued documents of the integration lose
    it too (same transaction). The Sentinel row is built from the document at
    delivery, so its UrlHash goes with it. A batch a worker is sending at this
    moment still carries the hash. A row an ingest queues with the old setting
    after this commit is covered by the worker, which drops the hash at delivery."""
    db.execute(
        update(SiemOutbox)
        .where(SiemOutbox.integration_id == integration_id, SiemOutbox.status == 'pending')
        .values(payload=SiemOutbox.payload.op('#-')(text("'{pastegate,url_hash}'::text[]")))
    )


@router.delete('/integrations/{integration_id}', status_code=204)
def delete_integration(
    integration_id: uuid.UUID,
    request: Request,
    db: Session = Depends(get_db),
    user: User = RequireSiemWrite,
):
    integration = _get(db, integration_id)
    # The queue of a deleted destination has nowhere to go: its outbox rows
    # (pending, delivered and dead) are deleted with it, explicitly and in the
    # same transaction – the FK's ON DELETE CASCADE would do the same, but the
    # project does not rely on cascades. A worker holding a lease on some of
    # these rows finds them gone when it writes the outcome (no-op update).
    dropped = db.execute(delete(SiemOutbox).where(SiemOutbox.integration_id == integration.id)).rowcount
    _audit(db, request, user, 'siem_integration_deleted', integration, f'{dropped} queued document(s) dropped')
    db.delete(integration)
    db.commit()
    return Response(status_code=204)


TEST_DATASET = 'pastegate.test'
TEST_DEVICE_HASH = 'pastegate-test'


def build_test_document(integration: SiemIntegration, test_id: uuid.UUID, now: datetime) -> dict:
    """A regular v1 document without real data, marked as a test: event.dataset
    'pastegate.test', pastegate.test true, device hash 'pastegate-test'."""
    record = EventRecord(
        id=test_id,
        ts=now,
        received_at=now,
        action=EventAction.allowed,
        host=None,
        url_hash='0' * 64,
        device_hash=TEST_DEVICE_HASH,
    )
    doc = render(record, major=integration.schema_major, include_url_hash=integration.include_url_hash)
    doc['event']['dataset'] = TEST_DATASET
    doc['message'] = 'Pastegate test event (no real data)'
    doc['tags'] = ['pastegate-test']
    doc['pastegate']['test'] = True
    return doc


@router.post('/integrations/{integration_id}/test', status_code=202)
def queue_test_document(
    integration_id: uuid.UUID,
    request: Request,
    db: Session = Depends(get_db),
    user: User = RequireSiemWrite,
):
    integration = _get(db, integration_id)
    # A disabled destination is never delivered to: the test row would only wait
    if not integration.enabled:
        raise HTTPException(status_code=409, detail=_('siem.test_disabled'))
    now = datetime.now(UTC)
    test_id = uuid.uuid4()
    row = SiemOutbox(
        integration_id=integration.id, event_id=test_id, payload=build_test_document(integration, test_id, now)
    )
    db.add(row)
    # Try at once instead of waiting for a running pause to end
    integration.backoff_until = None
    _audit(db, request, user, 'siem_integration_tested', integration, f'test id {test_id}')
    db.commit()
    return {'queued': True, 'test_id': str(test_id), 'outbox_id': row.id}

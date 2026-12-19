# app/models/models.py

import enum
import uuid
from datetime import UTC, datetime

from sqlalchemy import (
    BigInteger,
    Boolean,
    CheckConstraint,
    DateTime,
    Enum,
    ForeignKey,
    ForeignKeyConstraint,
    Identity,
    Index,
    Integer,
    PrimaryKeyConstraint,
    String,
    Text,
    UniqueConstraint,
    func,
    text,
)
from sqlalchemy.dialects.postgresql import JSONB, UUID
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.core.database import Base
from app.core.tenancy import OrgScoped


def utcnow() -> datetime:
    return datetime.now(UTC)


# ── Enums ─────────────────────────────────────────────────────────


class UserRole(str, enum.Enum):
    itsec = 'itsec'
    infosec = 'infosec'
    admin = 'admin'
    management = 'management'
    dataprivacy = 'dataprivacy'
    viewer = 'viewer'


class Severity(str, enum.Enum):
    critical = 'critical'
    high = 'high'
    medium = 'medium'
    low = 'low'


class EventAction(str, enum.Enum):
    blocked = 'blocked'
    blocked_hard = 'blocked_hard'  # hard_block domain: warning without bypass
    allowed = 'allowed'  # user chose "Paste anyway"


# ── Tenancy ───────────────────────────────────────────────────────
# Every tenant model is OrgScoped and its table has org_id NOT NULL. The app
# filter (app.core.tenancy) sets org_id of new objects from the session's
# organisation on flush; rows inserted without an object (bulk inserts) take
# the database default, the organisation of the transaction context
# (app.org_id). Without a context the insert fails. Row-level security
# (0016_rls) allows only rows of the context. Foreign keys between tenant
# tables include org_id (composite), so a row can never point into another
# organisation.

ORG_CONTEXT_DEFAULT = text("NULLIF(current_setting('app.org_id', true), '')::uuid")


def org_id_column(table: str) -> Mapped[uuid.UUID]:
    return mapped_column(
        UUID(as_uuid=True),
        ForeignKey('organizations.id', name=f'fk_{table}_org'),
        nullable=False,
        server_default=ORG_CONTEXT_DEFAULT,
    )


# ── User ──────────────────────────────────────────────────────────


class User(Base):
    __tablename__ = 'users'

    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    username: Mapped[str] = mapped_column(String(64), unique=True, nullable=False)
    email: Mapped[str] = mapped_column(String(256), unique=True, nullable=False)
    password_hash: Mapped[str] = mapped_column(String(256), nullable=False)
    role: Mapped[UserRole] = mapped_column(Enum(UserRole), nullable=False, default=UserRole.viewer)
    totp_secret: Mapped[str | None] = mapped_column(String(64), nullable=True)
    totp_enabled: Mapped[bool] = mapped_column(Boolean, default=False)
    is_active: Mapped[bool] = mapped_column(Boolean, default=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    last_login: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    # TOTP brute-force protection – in the DB so it applies across all workers/replicas
    totp_failed_attempts: Mapped[int] = mapped_column(Integer, default=0, server_default='0', nullable=False)
    totp_locked_until: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)

    api_keys: Mapped[list['ApiKey']] = relationship(back_populates='user', cascade='all, delete-orphan')

    # users has row-level security (0017_auth): only members of the context's
    # organisation see a row, also a new one in INSERT ... RETURNING. Server
    # defaults are read later (after the membership row exists), not returned.
    __mapper_args__ = {'eager_defaults': False}


# ── API-Key ───────────────────────────────────────────────────────


class ApiKey(OrgScoped, Base):
    __tablename__ = 'api_keys'

    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    org_id: Mapped[uuid.UUID] = org_id_column('api_keys')
    user_id: Mapped[uuid.UUID] = mapped_column(ForeignKey('users.id'), nullable=False)
    name: Mapped[str] = mapped_column(String(128), nullable=False)
    key_hash: Mapped[str] = mapped_column(String(64), unique=True, nullable=False)
    is_active: Mapped[bool] = mapped_column(Boolean, default=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    last_used: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    # Deploy keys (created by the extension builder) reference their base key.
    # Revoking the base key also revokes all derived deploy keys.
    # Single-column on purpose: a composite key with ON DELETE SET NULL would
    # also set org_id to NULL (PostgreSQL 14).
    parent_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey('api_keys.id', ondelete='SET NULL', name='fk_api_keys_parent_id'), nullable=True, index=True
    )

    user: Mapped['User'] = relationship(back_populates='api_keys')


# ── Personal API token (reporting) ────────────────────────────────
# Every dashboard user can create their own read-only tokens for /api/v1/data/*
# (Grafana, Jira, BI …). Only the HMAC hash is stored; the token inherits its
# user's role and never returns real names.


class AccessToken(OrgScoped, Base):
    __tablename__ = 'access_tokens'

    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    org_id: Mapped[uuid.UUID] = org_id_column('access_tokens')
    user_id: Mapped[uuid.UUID] = mapped_column(ForeignKey('users.id', ondelete='CASCADE'), nullable=False, index=True)
    name: Mapped[str] = mapped_column(String(128), nullable=False)
    token_hash: Mapped[str] = mapped_column(String(64), unique=True, nullable=False)
    is_active: Mapped[bool] = mapped_column(Boolean, default=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    last_used: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    expires_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)

    user: Mapped['User'] = relationship()


# ── Device ────────────────────────────────────────────────────────


class Device(OrgScoped, Base):
    __tablename__ = 'devices'

    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    org_id: Mapped[uuid.UUID] = org_id_column('devices')
    # The HMAC hash of the device ID – never the raw UUID
    device_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    first_seen: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    last_seen: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    event_count: Mapped[int] = mapped_column(Integer, default=0)

    # Optional manual assignment by an admin
    label: Mapped[str | None] = mapped_column(String(128), nullable=True)
    # AES-GCM-encrypted identity from the extension – cleartext only for itsec/infosec (audited)
    identity_enc: Mapped[str | None] = mapped_column(Text, nullable=True)

    events: Mapped[list['PasteEvent']] = relationship(back_populates='device', cascade='all, delete-orphan')

    __table_args__ = (
        UniqueConstraint('org_id', 'id', name='uq_devices_org_id_id'),
        UniqueConstraint('org_id', 'device_hash', name='uq_devices_org_hash'),
        Index('ix_devices_org_last_seen', 'org_id', 'last_seen'),
    )


# ── PasteEvent ────────────────────────────────────────────────────


class PasteEvent(OrgScoped, Base):
    __tablename__ = 'paste_events'

    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    org_id: Mapped[uuid.UUID] = org_id_column('paste_events')
    device_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), nullable=False, index=True)
    ts: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, index=True)
    received_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    url_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    # Cleartext hostname (domain only, not the path) – optional, for triage.
    # The full URL stays anonymous via url_hash.
    host: Mapped[str | None] = mapped_column(String(255), nullable=True, index=True)
    action: Mapped[EventAction] = mapped_column(Enum(EventAction), nullable=False, index=True)
    # Random UUID set by the extension per event. Makes ingest idempotent:
    # a retried batch does not store or count the same event twice.
    client_event_id: Mapped[uuid.UUID | None] = mapped_column(UUID(as_uuid=True), nullable=True)

    device: Mapped['Device'] = relationship(back_populates='events')
    findings: Mapped[list['EventFinding']] = relationship(back_populates='event', cascade='all, delete-orphan')

    __table_args__ = (
        ForeignKeyConstraint(['org_id', 'device_id'], ['devices.org_id', 'devices.id'], name='fk_paste_events_device'),
        UniqueConstraint('org_id', 'id', name='uq_paste_events_org_id_id'),
        Index('ix_paste_events_org_ts', 'org_id', 'ts'),
        # NULLs are distinct: events of older extensions without an ID never collide
        Index('uq_paste_events_device_client_event', 'device_id', 'client_event_id', unique=True),
    )


# ── EventFinding ──────────────────────────────────────────────────


class EventFinding(OrgScoped, Base):
    __tablename__ = 'event_findings'

    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    org_id: Mapped[uuid.UUID] = org_id_column('event_findings')
    event_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), nullable=False, index=True)
    rule_id: Mapped[str] = mapped_column(String(64), nullable=False)
    severity: Mapped[Severity] = mapped_column(Enum(Severity), nullable=False)

    event: Mapped['PasteEvent'] = relationship(back_populates='findings')

    __table_args__ = (
        ForeignKeyConstraint(
            ['org_id', 'event_id'], ['paste_events.org_id', 'paste_events.id'], name='fk_event_findings_event'
        ),
    )


# ── AuditLog ──────────────────────────────────────────────────────
# Every real-name lookup of a device hash is logged here (GDPR).
# actor_kind 'system': actions without a user (CLI, worker); only those may
# have no actor_id.


class AuditLog(OrgScoped, Base):
    __tablename__ = 'audit_log'

    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    org_id: Mapped[uuid.UUID] = org_id_column('audit_log')
    ts: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    actor_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey('users.id'), nullable=True)
    actor_kind: Mapped[str] = mapped_column(String(16), default='user', server_default='user', nullable=False)
    approver_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey('users.id'), nullable=True)
    action: Mapped[str] = mapped_column(String(64), nullable=False)
    target_hash: Mapped[str | None] = mapped_column(String(64), nullable=True)
    reason: Mapped[str | None] = mapped_column(Text, nullable=True)
    ip_address: Mapped[str | None] = mapped_column(String(45), nullable=True)

    __table_args__ = (
        CheckConstraint("actor_kind IN ('user', 'system')", name='ck_audit_log_actor_kind'),
        CheckConstraint("actor_kind <> 'user' OR actor_id IS NOT NULL", name='ck_audit_log_user_actor'),
    )


# ── DomainRule ────────────────────────────────────────────────────
# Domain rules configured by the admin.
# mode='warn'       → default: warning + bypass possible
# mode='hard_block' → warning without bypass – no "Paste anyway"
# mode='allow'      → no scan, no warning – domain allowed by the admin


class DomainRule(OrgScoped, Base):
    __tablename__ = 'domain_rules'

    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    org_id: Mapped[uuid.UUID] = org_id_column('domain_rules')
    pattern: Mapped[str] = mapped_column(String(253), nullable=False)
    mode: Mapped[str] = mapped_column(String(16), nullable=False, default='warn')
    is_active: Mapped[bool] = mapped_column(Boolean, default=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)

    __table_args__ = (UniqueConstraint('org_id', 'pattern', name='uq_domain_rules_org_pattern'),)


# ── ViewerDeviceAssignment ────────────────────────────────────────
# Links a viewer user to one or more device hashes.
# The device hash is transmitted automatically when the extension logs in.
# Admins can manage assignments manually.


class ViewerDeviceAssignment(OrgScoped, Base):
    __tablename__ = 'viewer_device_assignments'

    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    org_id: Mapped[uuid.UUID] = org_id_column('viewer_device_assignments')
    user_id: Mapped[uuid.UUID] = mapped_column(ForeignKey('users.id'), nullable=False)
    device_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), nullable=False)
    assigned_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    assigned_by: Mapped[uuid.UUID | None] = mapped_column(ForeignKey('users.id'), nullable=True)
    note: Mapped[str | None] = mapped_column(String(256), nullable=True)

    __table_args__ = (
        UniqueConstraint('user_id', 'device_id', name='uq_viewer_device'),
        ForeignKeyConstraint(
            ['org_id', 'device_id'], ['devices.org_id', 'devices.id'], name='fk_viewer_device_assignments_device'
        ),
    )


# ── RevokedToken ──────────────────────────────────────────────────
# JWT revocation: after a password change and explicit logout,
# token IDs (jti) are stored here.
# Cleanup: entries can be deleted automatically once the token has expired.


class RateLimitHit(Base):
    """Fixed-window counter for rate limits, shared across all workers/replicas."""

    __tablename__ = 'rate_limit_hits'

    bucket: Mapped[str] = mapped_column(String(160), primary_key=True)
    window_start: Mapped[datetime] = mapped_column(DateTime(timezone=True), primary_key=True)
    count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)


class RevokedToken(Base):
    __tablename__ = 'revoked_tokens'

    jti: Mapped[str] = mapped_column(String(64), primary_key=True)
    user_id: Mapped[uuid.UUID] = mapped_column(ForeignKey('users.id'), nullable=False)
    revoked_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, index=True)


# ── SetupState ────────────────────────────────────────────────────
# Single row (id=1). Once completed=true, every /api/v1/setup/* endpoint is
# locked, independent of whether the token file still exists.


class SetupState(Base):
    __tablename__ = 'setup_state'

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    completed: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    completed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


# ── AppSetting ────────────────────────────────────────────────────
# Organisation-wide settings as key/value (e.g. default_lang).


class AppSetting(Base):
    __tablename__ = 'app_settings'

    key: Mapped[str] = mapped_column(String(64), primary_key=True)
    value: Mapped[str] = mapped_column(Text, nullable=False)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, onupdate=utcnow)


# ── CustomRule ────────────────────────────────────────────────────
# Organisation-defined detection rules (dashboard). The server compiles each
# rule into a JS regex (app/core/custom_rules.py); the extension only receives that.


class CustomRule(OrgScoped, Base):
    __tablename__ = 'custom_rules'

    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    org_id: Mapped[uuid.UUID] = org_id_column('custom_rules')
    name: Mapped[str] = mapped_column(String(80), nullable=False)
    description: Mapped[str | None] = mapped_column(String(200), nullable=True)
    kind: Mapped[str] = mapped_column(String(16), nullable=False)  # keywords|prefix|pattern|regex
    config: Mapped[dict] = mapped_column(JSONB, nullable=False)
    severity: Mapped[Severity] = mapped_column(Enum(Severity), nullable=False)
    is_active: Mapped[bool] = mapped_column(Boolean, default=True, server_default='true', nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, onupdate=utcnow)
    created_by: Mapped[uuid.UUID | None] = mapped_column(ForeignKey('users.id', ondelete='SET NULL'), nullable=True)


# ── SiemIntegration ───────────────────────────────────────────────
# A destination for events (syslog, sentinel, file). Non-secret settings live
# in config; secrets only as secretbox blobs in secrets_enc ({field: blob},
# see app/siem/credentials.py). The health columns are written by the worker.


class SiemIntegration(OrgScoped, Base):
    __tablename__ = 'siem_integrations'

    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    org_id: Mapped[uuid.UUID] = org_id_column('siem_integrations')
    name: Mapped[str] = mapped_column(String(80), nullable=False)
    kind: Mapped[str] = mapped_column(String(16), nullable=False)  # syslog|sentinel|file
    enabled: Mapped[bool] = mapped_column(Boolean, default=False, server_default='false', nullable=False)
    config: Mapped[dict] = mapped_column(JSONB, default=dict, server_default='{}', nullable=False)
    secrets_enc: Mapped[dict] = mapped_column(JSONB, default=dict, server_default='{}', nullable=False)

    # Filter, applied when an event is queued
    min_severity: Mapped[Severity] = mapped_column(
        Enum(Severity), default=Severity.low, server_default='low', nullable=False
    )
    actions: Mapped[list[str]] = mapped_column(JSONB, nullable=False, default=lambda: [a.value for a in EventAction])
    include_url_hash: Mapped[bool] = mapped_column(Boolean, default=False, server_default='false', nullable=False)
    # Payload schema major version this destination receives (app/siem/schema.py)
    schema_major: Mapped[int] = mapped_column(Integer, default=1, server_default='1', nullable=False)

    # Health
    last_success_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    last_error_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    last_error: Mapped[str | None] = mapped_column(String(512), nullable=True)
    consecutive_failures: Mapped[int] = mapped_column(Integer, default=0, server_default='0', nullable=False)
    backoff_until: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)

    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    # Config changes only (set by the API) – the worker rebuilds its connection
    # when it changes. Health writes keep it, hence no onupdate here.
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    created_by: Mapped[uuid.UUID | None] = mapped_column(ForeignKey('users.id', ondelete='SET NULL'), nullable=True)

    __table_args__ = (
        UniqueConstraint('org_id', 'id', name='uq_siem_integrations_org_id_id'),
        UniqueConstraint('org_id', 'name', name='uq_siem_integrations_org_name'),
    )


# ── SiemOutbox ────────────────────────────────────────────────────
# One row per event and destination, written in the ingest transaction. The
# payload is complete in itself: no FK to paste_events, whose rows the
# retention deletes independently of delivery.


class SiemOutbox(OrgScoped, Base):
    __tablename__ = 'siem_outbox'

    id: Mapped[int] = mapped_column(BigInteger, primary_key=True)
    org_id: Mapped[uuid.UUID] = org_id_column('siem_outbox')
    integration_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), nullable=False)
    event_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), nullable=False)
    payload: Mapped[dict] = mapped_column(JSONB, nullable=False)
    status: Mapped[str] = mapped_column(String(16), default='pending', server_default='pending', nullable=False)
    attempts: Mapped[int] = mapped_column(Integer, default=0, server_default='0', nullable=False)
    # Whole-batch refusals (PermanentError with nothing delivered); attempts counts every claim
    refusals: Mapped[int] = mapped_column(Integer, default=0, server_default='0', nullable=False)
    next_attempt_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow, server_default=func.now(), nullable=False
    )
    lease_until: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    last_error: Mapped[str | None] = mapped_column(String(512), nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow, server_default=func.now(), nullable=False
    )
    delivered_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)

    __table_args__ = (
        ForeignKeyConstraint(
            ['org_id', 'integration_id'],
            ['siem_integrations.org_id', 'siem_integrations.id'],
            name='fk_siem_outbox_integration',
            ondelete='CASCADE',
        ),
        UniqueConstraint('integration_id', 'event_id', name='uq_siem_outbox_integration_event'),
        CheckConstraint("status IN ('pending', 'delivered', 'dead')", name='ck_siem_outbox_status'),
        # The worker's claim query: due rows of one destination
        Index('ix_siem_outbox_due', 'integration_id', 'next_attempt_at', postgresql_where=text("status = 'pending'")),
        # Retention: delivered/dead rows by age
        Index('ix_siem_outbox_status_created', 'status', 'created_at'),
    )


# ── Organisation ──────────────────────────────────────────────────
# The tenant. Exactly one organisation has is_default: the one an upgraded
# 0.2 installation runs in, and the only one without MULTI_TENANT.


class Organization(Base):
    __tablename__ = 'organizations'

    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    name: Mapped[str] = mapped_column(String(128), nullable=False)
    slug: Mapped[str] = mapped_column(String(64), nullable=False)
    kind: Mapped[str] = mapped_column(String(16), nullable=False, server_default='customer')
    status: Mapped[str] = mapped_column(String(16), nullable=False, server_default='active')
    # Maximum the devices of this organisation may send (stored, not enforced yet)
    reporting_level: Mapped[str] = mapped_column(String(16), nullable=False)
    is_default: Mapped[bool] = mapped_column(Boolean, nullable=False, server_default=text('false'))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, server_default=func.now())

    __table_args__ = (
        UniqueConstraint('slug', name='uq_organizations_slug'),
        CheckConstraint("kind IN ('customer', 'provider')", name='ck_organizations_kind'),
        CheckConstraint("status IN ('active', 'suspended', 'deleting')", name='ck_organizations_status'),
        CheckConstraint(
            "reporting_level IN ('off', 'aggregate', 'device', 'identity')", name='ck_organizations_reporting_level'
        ),
        Index('uq_organizations_default', 'is_default', unique=True, postgresql_where=text('is_default')),
    )


# ── Group ─────────────────────────────────────────────────────────
# Devices belong to any number of groups (location, department …).


class Group(OrgScoped, Base):
    __tablename__ = 'groups'

    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    org_id: Mapped[uuid.UUID] = org_id_column('groups')
    name: Mapped[str] = mapped_column(String(128), nullable=False)
    # Free label such as 'location', 'department' or 'auto'
    kind: Mapped[str] = mapped_column(String(32), nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, server_default=func.now())

    __table_args__ = (
        UniqueConstraint('org_id', 'id', name='uq_groups_org_id_id'),
        UniqueConstraint('org_id', 'name', name='uq_groups_org_name'),
    )


class DeviceGroup(OrgScoped, Base):
    __tablename__ = 'device_groups'

    org_id: Mapped[uuid.UUID] = org_id_column('device_groups')
    device_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), nullable=False)
    group_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), nullable=False)
    # policy | enrollment | directory | manual
    source: Mapped[str] = mapped_column(String(16), nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, server_default=func.now())

    __table_args__ = (
        PrimaryKeyConstraint('org_id', 'device_id', 'group_id', 'source', name='pk_device_groups'),
        ForeignKeyConstraint(
            ['org_id', 'device_id'],
            ['devices.org_id', 'devices.id'],
            name='fk_device_groups_device',
            ondelete='CASCADE',
        ),
        ForeignKeyConstraint(
            ['org_id', 'group_id'], ['groups.org_id', 'groups.id'], name='fk_device_groups_group', ondelete='CASCADE'
        ),
        CheckConstraint("source IN ('policy', 'enrollment', 'directory', 'manual')", name='ck_device_groups_source'),
        Index('ix_device_groups_group', 'org_id', 'group_id'),
    )


# ── Delegation ────────────────────────────────────────────────────
# A customer organisation lets a provider organisation manage it within
# max_role and scope. Table only in 0.3.


class Delegation(Base):
    __tablename__ = 'delegations'

    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    customer_org_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey('organizations.id', name='fk_delegations_customer_org'), nullable=False
    )
    provider_org_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey('organizations.id', name='fk_delegations_provider_org'), nullable=False
    )
    max_role: Mapped[UserRole] = mapped_column(Enum(UserRole), nullable=False)
    scope_type: Mapped[str] = mapped_column(String(8), nullable=False)
    scope_id: Mapped[uuid.UUID | None] = mapped_column(UUID(as_uuid=True), nullable=True)
    allow_overview: Mapped[bool] = mapped_column(Boolean, nullable=False, server_default=text('false'))
    created_by: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey('users.id', name='fk_delegations_created_by', ondelete='SET NULL'), nullable=True
    )
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, server_default=func.now())
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)

    __table_args__ = (
        CheckConstraint('customer_org_id <> provider_org_id', name='ck_delegations_different_orgs'),
        CheckConstraint("scope_type IN ('org', 'group', 'device')", name='ck_delegations_scope_type'),
        CheckConstraint("(scope_type = 'org') = (scope_id IS NULL)", name='ck_delegations_scope_id'),
    )


# ── OrgMember ─────────────────────────────────────────────────────
# The accounts of an organisation (0017_auth). Membership grants nothing; it
# lists the account in the organisation and makes its users row readable
# there (row-level security on users). Every role assignment needs one.


class OrgMember(OrgScoped, Base):
    __tablename__ = 'org_members'

    org_id: Mapped[uuid.UUID] = org_id_column('org_members')
    user_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey('users.id', name='fk_org_members_user', ondelete='CASCADE'), nullable=False
    )
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, server_default=func.now())

    __table_args__ = (
        PrimaryKeyConstraint('org_id', 'user_id', name='pk_org_members'),
        Index('ix_org_members_user', 'user_id'),
    )


# ── RoleAssignment ────────────────────────────────────────────────
# A role of a user in one organisation, for the whole organisation, a group
# or a single device (app/core/scope.py). Derived once from users.role and
# viewer_device_assignments (0017_auth); since then the only source of roles.


class RoleAssignment(OrgScoped, Base):
    __tablename__ = 'role_assignments'

    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    user_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey('users.id', name='fk_role_assignments_user', ondelete='CASCADE'), nullable=False
    )
    org_id: Mapped[uuid.UUID] = org_id_column('role_assignments')
    role: Mapped[UserRole] = mapped_column(Enum(UserRole), nullable=False)
    scope_type: Mapped[str] = mapped_column(String(8), nullable=False)  # org | group | device
    scope_id: Mapped[uuid.UUID | None] = mapped_column(UUID(as_uuid=True), nullable=True)
    delegation_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey('delegations.id', name='fk_role_assignments_delegation'), nullable=True
    )
    granted_by: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey('users.id', name='fk_role_assignments_granted_by', ondelete='SET NULL'), nullable=True
    )
    granted_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, server_default=func.now())
    expires_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    note: Mapped[str | None] = mapped_column(String(256), nullable=True)

    __table_args__ = (
        ForeignKeyConstraint(
            ['org_id', 'user_id'],
            ['org_members.org_id', 'org_members.user_id'],
            name='fk_role_assignments_member',
            ondelete='CASCADE',
        ),
        CheckConstraint("scope_type IN ('org', 'group', 'device')", name='ck_role_assignments_scope_type'),
        CheckConstraint("(scope_type = 'org') = (scope_id IS NULL)", name='ck_role_assignments_scope_id'),
        # One assignment per user, role and scope (PostgreSQL 14 has no NULLS NOT DISTINCT)
        Index(
            'uq_role_assignments_scope',
            'org_id',
            'user_id',
            'role',
            'scope_type',
            text("COALESCE(scope_id, '00000000-0000-0000-0000-000000000000'::uuid)"),
            unique=True,
        ),
    )


# ── Enrollment and device tokens ──────────────────────────────────
# Only hashes are stored.


class EnrollmentToken(OrgScoped, Base):
    __tablename__ = 'enrollment_tokens'

    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    org_id: Mapped[uuid.UUID] = org_id_column('enrollment_tokens')
    token_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    groups: Mapped[list | None] = mapped_column(JSONB, nullable=True)
    expires_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    max_uses: Mapped[int] = mapped_column(Integer, nullable=False, server_default='1000')
    uses: Mapped[int] = mapped_column(Integer, nullable=False, server_default='0')
    created_by: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey('users.id', name='fk_enrollment_tokens_created_by', ondelete='SET NULL'), nullable=True
    )
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, server_default=func.now())
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)

    __table_args__ = (
        UniqueConstraint('token_hash', name='uq_enrollment_tokens_hash'),
        CheckConstraint('max_uses > 0', name='ck_enrollment_tokens_max_uses'),
        CheckConstraint('uses >= 0', name='ck_enrollment_tokens_uses'),
    )


class DeviceToken(OrgScoped, Base):
    __tablename__ = 'device_tokens'

    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    org_id: Mapped[uuid.UUID] = org_id_column('device_tokens')
    device_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), nullable=False)
    token_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, server_default=func.now())
    last_used: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)

    __table_args__ = (
        UniqueConstraint('token_hash', name='uq_device_tokens_hash'),
        ForeignKeyConstraint(
            ['org_id', 'device_id'],
            ['devices.org_id', 'devices.id'],
            name='fk_device_tokens_device',
            ondelete='CASCADE',
        ),
        Index('ix_device_tokens_device', 'org_id', 'device_id'),
    )


# ── Per-organisation keys and settings ────────────────────────────


class OrgKey(OrgScoped, Base):
    __tablename__ = 'org_keys'

    org_id: Mapped[uuid.UUID] = org_id_column('org_keys')
    version: Mapped[int] = mapped_column(Integer, nullable=False)
    # Data key encrypted by the key provider
    wrapped_key: Mapped[str] = mapped_column(Text, nullable=False)
    provider: Mapped[str] = mapped_column(String(32), nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, server_default=func.now())
    retired_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)

    __table_args__ = (
        PrimaryKeyConstraint('org_id', 'version', name='pk_org_keys'),
        CheckConstraint('version > 0', name='ck_org_keys_version'),
    )


class OrgSettings(OrgScoped, Base):
    __tablename__ = 'org_settings'

    org_id: Mapped[uuid.UUID] = org_id_column('org_settings')
    # NULL = the deployment value (EVENT_RETENTION_DAYS etc.)
    event_retention_days: Mapped[int | None] = mapped_column(Integer, nullable=True)
    device_retention_days: Mapped[int | None] = mapped_column(Integer, nullable=True)
    audit_retention_days: Mapped[int | None] = mapped_column(Integer, nullable=True)
    auto_create_groups: Mapped[bool] = mapped_column(Boolean, nullable=False, server_default=text('true'))
    # SSO of this organisation (0017_auth); secrets as secretbox blobs. The
    # default organisation falls back to .env per value (app/core/sso_config.py).
    sso_azure_tenant_id: Mapped[str | None] = mapped_column(String(128), nullable=True)
    sso_azure_client_id: Mapped[str | None] = mapped_column(String(128), nullable=True)
    sso_azure_client_secret_enc: Mapped[str | None] = mapped_column(Text, nullable=True)
    sso_ldap_host: Mapped[str | None] = mapped_column(String(255), nullable=True)
    sso_ldap_port: Mapped[int | None] = mapped_column(Integer, nullable=True)
    sso_ldap_base_dn: Mapped[str | None] = mapped_column(String(512), nullable=True)
    sso_ldap_bind_dn: Mapped[str | None] = mapped_column(String(512), nullable=True)
    sso_ldap_bind_password_enc: Mapped[str | None] = mapped_column(Text, nullable=True)
    sso_ldap_user_attr: Mapped[str | None] = mapped_column(String(64), nullable=True)

    __table_args__ = (
        PrimaryKeyConstraint('org_id', name='pk_org_settings'),
        CheckConstraint('event_retention_days > 0', name='ck_org_settings_event_retention'),
        # 0 = never remove inactive devices (as DEVICE_RETENTION_DAYS)
        CheckConstraint('device_retention_days >= 0', name='ck_org_settings_device_retention'),
        CheckConstraint('audit_retention_days > 0', name='ck_org_settings_audit_retention'),
    )


# ── SecurityLog ───────────────────────────────────────────────────
# Global: security events without an organisation (e.g. failed logins before
# the organisation is known). Never tenant data: no device hashes, hosts,
# rule ids or organisation names.


class SecurityLog(Base):
    __tablename__ = 'security_log'

    id: Mapped[int] = mapped_column(BigInteger, Identity(always=False), primary_key=True)
    ts: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, server_default=func.now())
    user_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey('users.id', name='fk_security_log_user', ondelete='SET NULL'), nullable=True
    )
    ip_address: Mapped[str | None] = mapped_column(String(45), nullable=True)
    action: Mapped[str] = mapped_column(String(64), nullable=False)
    reason_code: Mapped[str | None] = mapped_column(String(64), nullable=True)

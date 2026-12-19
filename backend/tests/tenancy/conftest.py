# Two organisations with data, for the isolation tests.
#
# A is the default organisation, B a second one. B's data is created by the
# app login under B's context, as the app would. Every value of B that a
# response must never show is collected in OrgData.markers (also the name of
# B's admin, a member of B only). The viewer is a member of both, with a
# device assignment in each.

import uuid
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta

import pytest
from sqlalchemy import select, text

from app.core import keys, tenancy
from app.core.security import encrypt_identity, generate_access_token, generate_api_key, hash_api_key
from app.models.models import (
    AccessToken,
    ApiKey,
    AuditLog,
    CustomRule,
    Device,
    DomainRule,
    EventAction,
    EventFinding,
    OrgMember,
    PasteEvent,
    RoleAssignment,
    Severity,
    SiemIntegration,
    SiemOutbox,
    UserRole,
)
from tests.conftest import add_user, default_org, org_session
from tests.dbschema import owner_engine

# Tables with org_id plus the two organisation tables (row-level security)
RLS_TABLES = sorted(tenancy.tenant_tables() | {'organizations', 'delegations'})
# Global tables with row-level security: users (members of the context's organisation)
MEMBER_RLS_TABLES = ['users']


@dataclass
class OrgData:
    org: uuid.UUID
    tag: str
    api_key: str = ''  # raw
    token: str = ''  # raw personal token
    ids: dict[str, object] = field(default_factory=dict)
    markers: set[str] = field(default_factory=set)


def add_org(slug: str) -> uuid.UUID:
    """A second organisation (with its settings row and a random data key),
    created by the owner."""
    with owner_engine.begin() as conn:
        org = conn.execute(
            text(
                'INSERT INTO organizations (id, name, slug, reporting_level) '
                "VALUES (gen_random_uuid(), :name, :slug, 'device') RETURNING id"
            ),
            {'name': f'Org {slug}', 'slug': slug},
        ).scalar_one()
        conn.execute(text('INSERT INTO org_settings (org_id) VALUES (:org)'), {'org': org})
        keys.ensure_org_keys(conn)
    return org


def seed(org: uuid.UUID, tag: str, user, viewer) -> OrgData:
    """One of everything in `org`, with values that carry `tag`."""
    data = OrgData(org=org, tag=tag, api_key=generate_api_key(), token=generate_access_token())
    now = datetime.now(UTC)
    with org_session(org) as db:
        device = Device(
            device_hash=(tag * 64)[:64],
            label=f'{tag}-leak-label',
            identity_enc=encrypt_identity(db, f'{tag}-leak-person@example.com'),
            last_seen=now,
            event_count=1,
        )
        event = PasteEvent(
            ts=now - timedelta(hours=1),
            url_hash=(tag + 'u') * 32,
            host=f'{tag}-leak-host.example',
            action=EventAction.blocked,
        )
        event.findings.append(EventFinding(rule_id=f'{tag}_leak_rule', severity=Severity.critical))
        device.events.append(event)
        key = ApiKey(user_id=user.id, name=f'{tag}-leak-key', key_hash=hash_api_key(data.api_key))
        token = AccessToken(user_id=user.id, name=f'{tag}-leak-token', token_hash=hash_api_key(data.token))
        domain = DomainRule(pattern=f'{tag}-leak-domain.example', mode='hard_block')
        custom = CustomRule(
            name=f'{tag}-leak-custom',
            kind='keywords',
            config={'words': [f'{tag}leakword']},
            severity=Severity.high,
        )
        integration = SiemIntegration(name=f'{tag}-leak-siem', kind='fake', enabled=True, config={})
        audit = AuditLog(actor_id=user.id, action='login', reason=f'{tag}-leak-audit', target_hash=f'{tag}leaktarget')
        db.add_all([device, key, token, domain, custom, integration, audit])
        db.flush()
        outbox = SiemOutbox(
            integration_id=integration.id,
            event_id=event.id,
            payload={'event': {'id': str(event.id)}, 'antipastar': {'host': f'{tag}-leak-host.example'}},
            created_at=now - timedelta(minutes=5),
            next_attempt_at=now - timedelta(minutes=5),
        )
        if db.get(OrgMember, (org, viewer.id)) is None:
            db.add(OrgMember(user_id=viewer.id))
            db.flush()
        assignment = RoleAssignment(
            user_id=viewer.id, role=UserRole.viewer, scope_type='device', scope_id=device.id, note=f'{tag}-leak-note'
        )
        db.add_all([outbox, assignment])
        db.commit()
        data.ids = {
            'device': device.id,
            'event': event.id,
            'finding': event.findings[0].id,
            'api_key': key.id,
            'token': token.id,
            'domain_rule': domain.id,
            'custom_rule': custom.id,
            'integration': integration.id,
            'outbox': outbox.id,
            'audit': audit.id,
            'assignment': assignment.id,
        }
    data.markers = {str(v) for k, v in data.ids.items() if k != 'outbox'} | {
        str(org),
        f'Org {tag}',
        device.device_hash,
        f'{tag}-leak-label',
        f'{tag}-leak-person@example.com',
        (tag + 'u') * 32,
        f'{tag}-leak-host.example',
        f'{tag}_leak_rule',
        f'{tag}-leak-key',
        f'{tag}-leak-token',
        f'{tag}-leak-domain.example',
        f'{tag}-leak-custom',
        f'custom_{custom.id.hex[:8]}',
        f'{tag}leakword',
        f'{tag}-leak-siem',
        f'{tag}-leak-audit',
        f'{tag}leaktarget',
        f'{tag}-leak-note',
    }
    data.markers |= {m.replace('-', '') for m in data.markers if len(m) == 36}  # ids as hex
    return data


@dataclass
class Orgs:
    a: OrgData
    b: OrgData
    admin: dict  # auth headers of A's admin
    itsec: dict  # auth headers of A's itsec user


@pytest.fixture
def orgs(client, make_user, login) -> Orgs:
    admin = make_user(UserRole.admin, username='a-admin')
    make_user(UserRole.itsec, username='a-itsec')
    viewer = make_user(UserRole.viewer, username='a-viewer')
    a = seed(default_org(), 'a', admin, viewer)
    b_org = add_org('b')
    b_user = add_user(b_org, UserRole.admin, username='b-owner')
    b = seed(b_org, 'b', b_user, viewer)
    b.ids['owner'] = b_user.id
    with org_session(b_org) as db:
        b.ids['owner_admin'] = db.scalar(
            select(RoleAssignment.id).where(RoleAssignment.user_id == b_user.id, RoleAssignment.role == UserRole.admin)
        )
    b.markers |= {'b-owner', 'b-owner@example.com', str(b_user.id), b_user.id.hex}
    return Orgs(a=a, b=b, admin=login('a-admin'), itsec=login('a-itsec'))


def owner_count(table: str, org: uuid.UUID, where: str = 'true') -> int:
    with owner_engine.connect() as conn:
        return conn.execute(
            text(f'SELECT count(*) FROM {table} WHERE org_id = :org AND {where}'), {'org': org}
        ).scalar()


def set_rls(enabled: bool) -> None:
    """Owner: row-level security on or off for every RLS table."""
    with owner_engine.begin() as conn:
        for table in RLS_TABLES + MEMBER_RLS_TABLES:
            if enabled:
                conn.execute(text(f'ALTER TABLE {table} ENABLE ROW LEVEL SECURITY'))
                conn.execute(text(f'ALTER TABLE {table} FORCE ROW LEVEL SECURITY'))
            else:
                conn.execute(text(f'ALTER TABLE {table} NO FORCE ROW LEVEL SECURITY'))
                conn.execute(text(f'ALTER TABLE {table} DISABLE ROW LEVEL SECURITY'))


def rls_off_tables() -> list[str]:
    with owner_engine.connect() as conn:
        return list(
            conn.execute(
                text(
                    'SELECT relname FROM pg_class WHERE relname = ANY(:t) '
                    "AND relnamespace = 'public'::regnamespace "
                    'AND NOT (relrowsecurity AND relforcerowsecurity) ORDER BY 1'
                ),
                {'t': RLS_TABLES + MEMBER_RLS_TABLES},
            ).scalars()
        )


@pytest.fixture(scope='session', autouse=True)
def _rls_guard():
    """Whatever a probe did: row-level security is on again for later tests."""
    yield
    if rls_off_tables():
        set_rls(True)
    tenancy.APP_FILTER = True

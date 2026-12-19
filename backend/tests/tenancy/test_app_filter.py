# The application layer on its own (row-level security switched off for the
# checks that need it): context on the session, filter on every ORM
# statement, org_id on flush, and the fail-closed behaviour without context.

import logging

import pytest
from sqlalchemy import delete, func, insert, select, text, update
from sqlalchemy.dialects.postgresql import insert as pg_insert

from app.core import retention, tenancy
from app.core.database import SessionLocal
from app.models.models import Delegation, Device, DomainRule, Organization, PasteEvent, UserRole
from tests.conftest import org_session
from tests.dbschema import owner_engine
from tests.tenancy.conftest import set_rls


@pytest.fixture
def rls_off():
    try:
        set_rls(False)
        yield
    finally:
        set_rls(True)


def test_filter_on_select_update_delete_and_subqueries(orgs, rls_off):
    with org_session(orgs.a.org) as db:
        assert db.scalars(select(Device.device_hash)).all() == ['a' * 64]
        assert db.scalar(select(func.count()).select_from(select(PasteEvent).subquery())) == 1
        assert db.scalars(select(Organization.id)).all() == [orgs.a.org]
        assert db.get(Device, orgs.b.ids['device']) is None
        assert db.execute(update(DomainRule).values(mode='warn')).rowcount == 1
        assert db.execute(delete(PasteEvent).where(PasteEvent.org_id == orgs.b.org)).rowcount == 0
        db.rollback()


def test_new_objects_take_the_org_and_a_foreign_org_fails(orgs):
    with org_session(orgs.b.org) as db:
        rule = DomainRule(pattern='new.example', mode='warn')
        db.add(rule)
        db.flush()
        assert rule.org_id == orgs.b.org
        db.add(DomainRule(pattern='other.example', mode='warn', org_id=orgs.a.org))
        with pytest.raises(tenancy.TenantContextError, match='another organisation'):
            db.flush()


def test_a_session_never_changes_its_org(orgs):
    with org_session(orgs.a.org) as db:
        tenancy.set_session_org(db, orgs.a.org)
        with pytest.raises(tenancy.TenantContextError):
            tenancy.set_session_org(db, orgs.b.org)


def test_tenant_query_without_context_raises_in_strict_mode(orgs):
    with SessionLocal() as db, pytest.raises(tenancy.TenantContextError, match='without organisation context'):
        db.scalars(select(Device)).all()
    with SessionLocal() as db, pytest.raises(tenancy.TenantContextError):
        db.add(DomainRule(pattern='x.example', mode='warn'))
        db.flush()


def test_tenant_query_without_context_logs_and_returns_nothing(orgs, monkeypatch, caplog, rls_off):
    monkeypatch.setattr(tenancy, 'STRICT', False)
    with SessionLocal() as db, caplog.at_level(logging.ERROR, logger='antipastar'):
        assert db.scalars(select(Device)).all() == []  # app filter alone (RLS off)
    assert 'tenant query without organisation context' in caplog.text


def test_context_applies_to_an_open_transaction(orgs):
    with SessionLocal() as db:
        db.execute(select(func.now()))  # transaction open, no context yet
        tenancy.set_session_org(db, orgs.b.org)
        assert db.scalars(select(DomainRule.pattern)).all() == ['b-leak-domain.example']
        db.commit()
        assert db.scalars(select(DomainRule.pattern)).all() == ['b-leak-domain.example']


def test_retention_continues_after_one_org_fails(orgs, monkeypatch):
    real = retention.cleanup_org
    done = []

    def flaky(db, now):
        org = tenancy.session_org(db)
        if org == orgs.a.org:
            raise RuntimeError('broken')
        done.append(org)
        return real(db, now)

    monkeypatch.setattr(retention, 'cleanup_org', flaky)
    assert retention.run_cleanup() is not None
    assert done == [orgs.b.org]


def test_jobs_loop_over_active_orgs_only(orgs):
    assert [org for org, _db in tenancy.org_sessions(SessionLocal)] == [orgs.a.org, orgs.b.org]
    with owner_engine.begin() as conn:
        conn.execute(text("UPDATE organizations SET status = 'suspended' WHERE id = :b"), {'b': orgs.b.org})
    assert [org for org, _db in tenancy.org_sessions(SessionLocal)] == [orgs.a.org]


# ── Delegations: both read, only the customer writes ──────────────


def _delegation(orgs) -> Delegation:
    with org_session(orgs.a.org) as db:
        d = Delegation(
            customer_org_id=orgs.a.org, provider_org_id=orgs.b.org, max_role=UserRole.itsec, scope_type='org'
        )
        db.add(d)
        db.commit()
        return d.id


def test_app_filter_lets_only_the_customer_write_delegations(orgs, rls_off):
    delegation = _delegation(orgs)
    with org_session(orgs.b.org) as db:
        d = db.get(Delegation, delegation)
        assert d is not None  # the provider sees it
        assert db.execute(update(Delegation).values(max_role=UserRole.admin)).rowcount == 0
        assert db.execute(delete(Delegation)).rowcount == 0
        d.max_role = UserRole.admin
        with pytest.raises(tenancy.TenantContextError, match='only the customer'):
            db.flush()
        db.rollback()
        db.delete(db.get(Delegation, delegation))
        with pytest.raises(tenancy.TenantContextError, match='only the customer'):
            db.flush()
        db.rollback()
        db.add(
            Delegation(
                customer_org_id=orgs.a.org, provider_org_id=orgs.b.org, max_role=UserRole.admin, scope_type='org'
            )
        )
        with pytest.raises(tenancy.TenantContextError, match='only the customer'):
            db.flush()
        db.rollback()
        with pytest.raises(tenancy.TenantContextError, match='customer_org_id'):
            db.execute(
                insert(Delegation).values(
                    customer_org_id=orgs.a.org, provider_org_id=orgs.b.org, max_role=UserRole.admin, scope_type='org'
                )
            )
    with org_session(orgs.a.org) as db:
        d = db.get(Delegation, delegation)
        d.max_role = UserRole.viewer
        db.flush()
        d.customer_org_id = orgs.b.org  # handing it over is a change of another organisation's row
        with pytest.raises(tenancy.TenantContextError, match='only the customer'):
            db.flush()
        db.rollback()
        assert db.execute(delete(Delegation)).rowcount == 1
        db.commit()


# ── org_id in Core INSERT / UPDATE values ─────────────────────────


@pytest.mark.parametrize('strict', [True, False])
def test_core_insert_and_update_values_must_match_the_context(orgs, monkeypatch, strict):
    """Raises in every mode, also with multi-row values and executemany parameters."""
    monkeypatch.setattr(tenancy, 'STRICT', strict)
    rule = {'pattern': 'core.example', 'mode': 'warn'}
    statements = [
        (insert(DomainRule).values(org_id=orgs.b.org, **rule), None),
        (insert(DomainRule).values([{**rule, 'org_id': orgs.a.org}, {**rule, 'org_id': orgs.b.org}]), None),
        (pg_insert(DomainRule).values([{**rule, 'org_id': orgs.b.org}]).on_conflict_do_nothing(), None),
        (insert(DomainRule), [{**rule, 'org_id': orgs.a.org}, {**rule, 'org_id': orgs.b.org}]),
        (insert(DomainRule).values(org_id=select(Organization.id).scalar_subquery(), **rule), None),
        (update(DomainRule).values(org_id=orgs.b.org), None),
        (update(DomainRule), {'org_id': str(orgs.b.org)}),
        (update(DomainRule).ordered_values((DomainRule.org_id, orgs.b.org)), None),
        (
            pg_insert(DomainRule)
            .values(org_id=orgs.a.org, **rule)
            .on_conflict_do_update(index_elements=['id'], set_={'org_id': orgs.b.org}),
            None,
        ),
        (
            pg_insert(DomainRule)
            .values(**rule)
            .on_conflict_do_update(index_elements=['id'], set_={DomainRule.org_id: orgs.b.org}),
            None,
        ),
    ]
    with org_session(orgs.a.org) as db:
        for statement, params in statements:
            with pytest.raises(tenancy.TenantContextError, match='org_id|SQL expression'):
                db.execute(statement, params)
            db.rollback()
        # Positional multi-row values cannot be checked: refused, not an AttributeError
        columns = [c.name for c in DomainRule.__table__.columns]
        positional = tuple(orgs.b.org if c == 'org_id' else None for c in columns)
        with pytest.raises(tenancy.TenantContextError, match='positional'):
            db.execute(insert(DomainRule).values([positional]))
        db.rollback()
        # The context's own org_id (or none: column default) is fine
        db.execute(insert(DomainRule).values(org_id=orgs.a.org, **rule))
        db.execute(insert(DomainRule), [{'pattern': 'core2.example', 'mode': 'warn'}])
        db.execute(insert(DomainRule).values([{**rule, 'pattern': 'core3.example', 'org_id': str(orgs.a.org)}]))
        db.commit()
        assert db.scalar(select(func.count()).select_from(DomainRule)) == 4


# ── Raw SQL through an app session ────────────────────────────────


def test_raw_sql_raises_in_strict_mode_unless_allowlisted(orgs):
    with org_session(orgs.a.org) as db:
        for sql in (
            'SELECT count(*) FROM devices',
            'DELETE FROM paste_events',
            "SELECT set_config('app.org_id', '', true)",
        ):
            with pytest.raises(tenancy.TenantContextError, match='raw SQL'):
                db.execute(text(sql))
            db.rollback()
        # Setting the context is the job of set_session_org() alone: through
        # the session it would change the database context behind the app filter
        with pytest.raises(tenancy.TenantContextError, match='raw SQL'):
            db.execute(text(tenancy.SET_ORG_SQL), {'org': str(orgs.b.org)})
        db.rollback()
        # text().columns() and from_statement(text()) are raw SQL as well
        with pytest.raises(tenancy.TenantContextError, match='raw SQL'):
            db.execute(text('SELECT id FROM devices').columns(Device.id))
        db.rollback()
        with pytest.raises(tenancy.TenantContextError, match='raw SQL'):
            db.scalars(select(Device).from_statement(text('SELECT * FROM devices'))).all()
        db.rollback()
        with pytest.raises(tenancy.TenantContextError, match='raw SQL'):
            db.scalars(select(Device).from_statement(text('SELECT * FROM devices').columns(Device.id))).all()
        db.rollback()
        # The allowlist: lookups, lock, health check
        assert db.execute(text(tenancy.PING_SQL)).scalar() == 1
        assert db.execute(text(tenancy.DEFAULT_ORG_SQL)).scalar() == orgs.a.org
        assert set(tenancy.active_org_ids(db)) == {orgs.a.org, orgs.b.org}
        assert db.scalar(text(tenancy.ADVISORY_LOCK_SQL), {'id': 1}) is True
        assert db.execute(text(tenancy.SCHEMA_REVISION_SQL)).scalar()
        db.execute(text('  SELECT   1 '))  # whitespace does not matter


def test_raw_sql_only_logs_outside_strict_mode(orgs, monkeypatch, caplog):
    monkeypatch.setattr(tenancy, 'STRICT', False)
    with org_session(orgs.a.org) as db, caplog.at_level(logging.WARNING, logger='antipastar'):
        assert db.execute(text('SELECT count(*) FROM devices')).scalar() == 1
    assert 'raw SQL through an application session' in caplog.text

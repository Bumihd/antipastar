# app/core/scope.py
# Scoped roles (ADR-0001 §3): what a user may do in the current organisation,
# and on which devices.
#
# A user's access is the union of their role assignments in the organisation
# of the request (expired ones and scopes a role may not have are ignored).
# A permission belongs to roles (PERMISSIONS); an organisation-wide permission
# (settings, rules, users, audit log, SIEM) needs an org-scoped assignment, a
# device permission (events, devices, statistics, identities, viewer
# assignments) gives the devices of the assignments: all of them for an
# org-scoped one, else the devices of the assigned groups and single devices.
#
# A member without any assignment is a viewer without devices (as in 0.2): it
# may log in and sees an empty state, never organisation-wide data.
#
# Every query on events, devices and findings of a user request goes through
# the helpers at the end of this module (tests/test_scope_source.py checks
# it); only ingest and the background jobs query them directly.

import uuid
from dataclasses import dataclass, field
from datetime import UTC, datetime

from sqlalchemy import Select, false, or_, select, true
from sqlalchemy.orm import Session

from app.core import tenancy
from app.models.models import (
    Device,
    DeviceGroup,
    EventFinding,
    OrgMember,
    PasteEvent,
    RoleAssignment,
    User,
    UserRole,
)

R = UserRole

# Allowed scope types per role (ADR §3)
ROLE_SCOPES: dict[UserRole, tuple[str, ...]] = {
    R.admin: ('org',),
    R.dataprivacy: ('org',),
    R.itsec: ('org', 'group'),
    R.infosec: ('org', 'group'),
    R.management: ('org', 'group'),
    R.viewer: ('group', 'device'),
}


@dataclass(frozen=True)
class Permission:
    roles: frozenset[UserRole]
    org_only: bool  # needs an org-scoped assignment; else limited to the assigned devices
    description: str


def _p(roles, org_only: bool, description: str) -> Permission:
    return Permission(frozenset(roles), org_only, description)


# The one table of who may do what. Source of the role/scope test matrix
# (tests/test_scope_matrix.py) and of the roles page of the docs.
PERMISSIONS: dict[str, Permission] = {
    'stats.dashboard': _p(
        {R.itsec, R.infosec, R.admin, R.management, R.dataprivacy}, False, 'Dashboard statistics (aggregates)'
    ),
    'reports.read': _p(set(R), False, 'Aggregates of the reporting API (/data/stats)'),
    'events.read': _p({R.itsec, R.infosec, R.admin}, False, 'Event and device lists (pseudonymous)'),
    'events.own': _p(
        {R.viewer, R.itsec, R.infosec, R.admin}, False, 'Events of the own devices (viewer page, /data/events)'
    ),
    'identity.reveal': _p({R.itsec, R.infosec}, False, 'Device identity in cleartext, every lookup audited'),
    'viewers.manage': _p({R.admin, R.itsec, R.infosec}, False, 'Viewer device assignments inside the own scope'),
    'audit.read': _p({R.itsec, R.infosec, R.admin, R.dataprivacy}, True, 'Audit log'),
    'rules.manage': _p({R.admin, R.itsec, R.infosec}, True, 'Domain rules and custom rules'),
    'siem.read': _p({R.itsec, R.infosec, R.admin, R.dataprivacy}, True, 'SIEM integrations (read)'),
    'siem.manage': _p({R.itsec, R.infosec}, True, 'SIEM integrations (change)'),
    'org.admin': _p({R.admin}, True, 'Users, roles, API keys, extension builds, settings, SSO'),
}

# Role reported as "role" (login, /auth/me) for dashboards that know one role
_ROLE_ORDER = (R.itsec, R.infosec, R.admin, R.management, R.dataprivacy, R.viewer)


@dataclass(frozen=True)
class Grant:
    role: UserRole
    scope_type: str
    scope_id: uuid.UUID | None


@dataclass(frozen=True)
class Scope:
    """Devices a permission reaches: all of the organisation, or the listed
    devices and the devices of the listed groups."""

    all: bool = False
    device_ids: frozenset = frozenset()
    group_ids: frozenset = frozenset()

    @property
    def empty(self) -> bool:
        return not (self.all or self.device_ids or self.group_ids)

    def clause(self, device_column):
        """SQL condition: the device of `device_column` is in scope."""
        if self.all:
            return true()
        conditions = []
        if self.device_ids:
            conditions.append(device_column.in_(sorted(self.device_ids)))
        if self.group_ids:
            conditions.append(
                device_column.in_(select(DeviceGroup.device_id).where(DeviceGroup.group_id.in_(sorted(self.group_ids))))
            )
        return or_(*conditions) if conditions else false()


@dataclass
class Access:
    user: User
    org_id: uuid.UUID
    grants: tuple[Grant, ...] = field(default_factory=tuple)

    @property
    def roles(self) -> set[UserRole]:
        # No assignment: a viewer without devices
        return {g.role for g in self.grants} or {R.viewer}

    @property
    def role(self) -> str:
        """One role for dashboards that know one: org-wide roles first."""
        org_roles = {g.role for g in self.grants if g.scope_type == 'org'}
        for candidates in (org_roles, self.roles):
            for role in _ROLE_ORDER:
                if role in candidates:
                    return role.value
        return R.viewer.value

    def _grants_for(self, permission: str) -> list[Grant]:
        p = PERMISSIONS[permission]
        return [g for g in self.grants if g.role in p.roles and (g.scope_type == 'org' or not p.org_only)]

    def can(self, permission: str) -> bool:
        p = PERMISSIONS[permission]
        if self._grants_for(permission):
            return True
        # A member without any assignment: viewer with an empty scope
        return not self.grants and R.viewer in p.roles and not p.org_only

    def scope(self, permission: str) -> Scope:
        grants = self._grants_for(permission)
        if any(g.scope_type == 'org' for g in grants):
            return Scope(all=True)
        return Scope(
            device_ids=frozenset(g.scope_id for g in grants if g.scope_type == 'device'),
            group_ids=frozenset(g.scope_id for g in grants if g.scope_type == 'group'),
        )

    def permissions(self) -> dict[str, str]:
        """Permission → 'org' (whole organisation) or 'scoped' (assigned devices)."""
        return {name: 'org' if self.scope(name).all else 'scoped' for name in PERMISSIONS if self.can(name)}


def valid_grant(role: UserRole, scope_type: str) -> bool:
    return scope_type in ROLE_SCOPES.get(role, ())


def _active(now: datetime | None = None):
    now = now or datetime.now(UTC)
    return (RoleAssignment.expires_at.is_(None)) | (RoleAssignment.expires_at > now)


def active_assignment():
    """SQL condition: the role assignment is in force (not expired)."""
    return _active()


def load_access(db: Session, user: User, org_id: uuid.UUID) -> Access:
    """The user's assignments in the organisation of `db` (bound to org_id)."""
    rows = db.execute(
        select(RoleAssignment.role, RoleAssignment.scope_type, RoleAssignment.scope_id).where(
            RoleAssignment.user_id == user.id, _active()
        )
    ).all()
    grants = tuple(
        sorted(
            {Grant(r.role, r.scope_type, r.scope_id) for r in rows if valid_grant(r.role, r.scope_type)},
            key=lambda g: (g.role.value, g.scope_type, str(g.scope_id)),
        )
    )
    return Access(user=user, org_id=org_id, grants=grants)


# ── Admins of the organisation (last-admin rule) ──────────────────
# The organisation always keeps one active user with an org-scoped admin
# assignment that does not expire.


def permanent_admin_ids(db: Session) -> set[uuid.UUID]:
    return set(
        db.scalars(
            select(RoleAssignment.user_id)
            .join(User, User.id == RoleAssignment.user_id)
            .where(
                RoleAssignment.role == R.admin,
                RoleAssignment.scope_type == 'org',
                RoleAssignment.expires_at.is_(None),
                User.is_active.is_(True),
            )
        )
    )


def admin_count(db: Session) -> int:
    """Permanent admins (the set the last-admin rule protects): an admin whose
    assignment expires does not count for the "only one admin" warning."""
    return len(permanent_admin_ids(db))


def is_last_admin(db: Session, user_id: uuid.UUID) -> bool:
    """Removing, demoting, deactivating or letting expire this user's admin
    assignment would leave the organisation without a permanent admin.

    Takes the organisation's last-admin lock first and holds it until the
    transaction ends: the caller's change and commit follow under it, so two
    admins who demote each other at the same time cannot both pass the check."""
    tenancy.lock_org(db, 'last_admin', tenancy.session_org(db))
    return permanent_admin_ids(db) == {user_id}


def is_member(db: Session, user_id: uuid.UUID) -> bool:
    return db.scalar(select(OrgMember.user_id).where(OrgMember.user_id == user_id)) is not None


# ── Queries on events, devices and findings ───────────────────────


def events(scope: Scope, *columns) -> Select:
    """Events in scope: select(PasteEvent), or the given columns/aggregates."""
    q = select(*columns).select_from(PasteEvent) if columns else select(PasteEvent)
    return q.where(scope.clause(PasteEvent.device_id))


def devices(scope: Scope, *columns) -> Select:
    """Devices in scope: select(Device), or the given columns/aggregates."""
    q = select(*columns).select_from(Device) if columns else select(Device)
    return q.where(scope.clause(Device.id))


def findings(scope: Scope, *columns) -> Select:
    """Findings of events in scope (joined to their event)."""
    q = select(*columns).select_from(EventFinding) if columns else select(EventFinding)
    return q.join(PasteEvent, PasteEvent.id == EventFinding.event_id).where(scope.clause(PasteEvent.device_id))


def with_finding(severity):
    """Condition for a query from events(): the event has a finding of this
    severity (correlated to the scoped PasteEvent of that query)."""
    return (
        select(EventFinding.id)
        .where(EventFinding.event_id == PasteEvent.id, EventFinding.severity == severity)
        .exists()
    )


def findings_of(db: Session, scope: Scope, event_ids) -> list[EventFinding]:
    """The findings of the listed events that are in scope."""
    return list(db.scalars(findings(scope).where(EventFinding.event_id.in_(list(event_ids)))).all())


def device(db: Session, scope: Scope, device_id: uuid.UUID) -> Device | None:
    """The device if it exists and is in scope."""
    return db.scalar(devices(scope).where(Device.id == device_id))


def device_hashes(db: Session, scope: Scope, device_ids) -> dict:
    """id → (hash, label, has identity) of the devices in scope among device_ids."""
    rows = db.execute(
        devices(scope, Device.id, Device.device_hash, Device.label, Device.identity_enc.is_not(None)).where(
            Device.id.in_(list(device_ids))
        )
    ).all()
    return {r[0]: (r[1], r[2], r[3]) for r in rows}

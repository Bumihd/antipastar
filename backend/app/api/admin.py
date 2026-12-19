# app/api/admin.py
# Admin endpoints: API keys, devices, extension builder, stats, audit log, settings

import io
import json
import os
import shutil
import tempfile
import uuid
import zipfile
from datetime import UTC, datetime, timedelta

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from fastapi.responses import StreamingResponse
from pydantic import BaseModel, Field
from sqlalchemy import func, select, update
from sqlalchemy.orm import Session

from app.core import scope
from app.core.app_settings import get_default_lang, set_default_lang
from app.core.brand import PRODUCT_NAME, PRODUCT_SLUG
from app.core.config import get_settings
from app.core.database import get_db
from app.core.deps import require
from app.core.i18n import LANG_PATTERN, _
from app.core.scope import Access
from app.core.security import decrypt_identity, generate_api_key, hash_api_key
from app.models.models import (
    ApiKey,
    AuditLog,
    Device,
    EventAction,
    EventFinding,
    Group,
    OrgMember,
    PasteEvent,
    RoleAssignment,
    Severity,
    User,
    UserRole,
)

router = APIRouter(prefix='/api/v1/admin', tags=['admin'])
settings = get_settings()

# Permissions (app/core/scope.py). Device permissions are limited to the
# devices of the caller's assignments; only itsec/infosec ever see identities.
RequireOrgAdmin = Depends(require('org.admin'))


# ── Stats (Dashboard) ─────────────────────────────────────────────


@router.get('/stats')
def get_stats(
    db: Session = Depends(get_db),
    access: Access = Depends(require('stats.dashboard')),
):
    s = access.scope('stats.dashboard')
    now = datetime.now(UTC)
    today = now.replace(hour=0, minute=0, second=0, microsecond=0)

    total_events = db.scalar(scope.events(s, func.count())) or 0
    blocked_today = (
        db.scalar(
            scope.events(s, func.count()).where(
                PasteEvent.ts >= today, PasteEvent.action.in_(['blocked', 'blocked_hard'])
            )
        )
        or 0
    )
    devices = db.scalar(scope.devices(s, func.count())) or 0
    week_total = db.scalar(scope.events(s, func.count()).where(PasteEvent.ts >= now - timedelta(days=7))) or 0

    # Top Rules
    top_rules = db.execute(
        scope.findings(s, EventFinding.rule_id, func.count().label('cnt'))
        .group_by(EventFinding.rule_id)
        .order_by(func.count().desc(), EventFinding.rule_id)
        .limit(6)
    ).all()

    # Severity distribution, critical first (enum order)
    by_severity = db.execute(
        scope.findings(s, EventFinding.severity, func.count().label('cnt'))
        .group_by(EventFinding.severity)
        .order_by(EventFinding.severity)
    ).all()

    # 30-day trend – one query instead of 30
    from sqlalchemy import Date, cast

    thirty_days_ago = now - timedelta(days=29)
    raw_trend = db.execute(
        scope.events(s, cast(PasteEvent.ts, Date).label('day'), func.count().label('cnt'))
        .where(PasteEvent.ts >= thirty_days_ago)
        .group_by(cast(PasteEvent.ts, Date))
        .order_by(cast(PasteEvent.ts, Date))
    ).all()
    trend_map = {str(row.day): row.cnt for row in raw_trend}
    trend = []
    for i in range(29, -1, -1):
        day = (now - timedelta(days=i)).date()
        trend.append({'date': day.isoformat(), 'count': trend_map.get(str(day), 0)})

    return {
        'total_events': total_events,
        'blocked_today': blocked_today,
        'devices': devices,
        'week_total': week_total,
        'top_rules': [{'rule_id': r.rule_id, 'count': r.cnt} for r in top_rules],
        'by_severity': [{'severity': s.severity, 'count': s.cnt} for s in by_severity],
        'trend': trend,
    }


# ── Events ────────────────────────────────────────────────────────


@router.get('/events')
def list_events(
    limit: int = Query(25, ge=1, le=200),
    offset: int = Query(0, ge=0),
    severity: Severity | None = None,
    action: EventAction | None = None,
    db: Session = Depends(get_db),
    access: Access = Depends(require('events.read')),
):
    s = access.scope('events.read')
    # ts is rounded to the minute: the id keeps pages stable for equal timestamps
    q = scope.events(s).order_by(PasteEvent.ts.desc(), PasteEvent.id)
    if action:
        q = q.where(PasteEvent.action == action)
    if severity:
        q = q.where(scope.with_finding(severity))
    total = db.scalar(select(func.count()).select_from(q.subquery()))
    items = db.scalars(q.limit(limit).offset(offset)).all()

    if not items:
        return {'items': [], 'total': 0}

    # Fetch all device IDs and event IDs at once (no N+1)
    event_ids = [ev.id for ev in items]
    device_ids = list({ev.device_id for ev in items})

    devices_map = {d.id: d for d in db.scalars(scope.devices(s).where(Device.id.in_(device_ids))).all()}
    findings_map: dict = {}
    for f in scope.findings_of(db, s, event_ids):
        findings_map.setdefault(f.event_id, []).append(f)

    result = []
    for ev in items:
        device = devices_map.get(ev.device_id)
        result.append(
            {
                'id': str(ev.id),
                'device_id': str(ev.device_id),
                'device_hash': device.device_hash if device else '',
                'device_label': device.label if device else None,
                'device_has_identity': bool(device and device.identity_enc),
                'ts': ev.ts.isoformat(),
                'url_hash': ev.url_hash,
                'host': ev.host,
                'action': ev.action,
                'findings': [{'rule_id': f.rule_id, 'severity': f.severity} for f in findings_map.get(ev.id, [])],
            }
        )
    return {'items': result, 'total': total or 0}


# ── Devices ───────────────────────────────────────────────────────


@router.get('/devices')
def list_devices(
    db: Session = Depends(get_db),
    access: Access = Depends(require('events.read')),
):
    devices = db.scalars(scope.devices(access.scope('events.read')).order_by(Device.last_seen.desc(), Device.id)).all()
    return [
        {
            'id': str(d.id),
            'device_hash': d.device_hash,
            'label': d.label,
            'first_seen': d.first_seen.isoformat(),
            'last_seen': d.last_seen.isoformat(),
            'event_count': d.event_count,
            'has_identity': d.identity_enc is not None,
        }
        for d in devices
    ]


@router.post('/devices/{device_id}/identity')
def view_identity(
    device_id: uuid.UUID,
    request: Request,
    db: Session = Depends(get_db),
    access: Access = Depends(require('identity.reveal')),
):
    """Show the real name of a device – every lookup is recorded in the audit log with the viewer's name.
    Only devices inside the caller's scope; any other device answers like an unknown one."""
    user = access.user
    device = scope.device(db, access.scope('identity.reveal'), device_id)
    if not device:
        raise HTTPException(status_code=404, detail=_('devices.not_found'))

    db.add(
        AuditLog(
            actor_id=user.id,
            action='identity_viewed',
            target_hash=device.device_hash,
            ip_address=request.client.host if request.client else None,
        )
    )
    db.commit()
    return {'device_hash': device.device_hash, 'identity': decrypt_identity(db, device.identity_enc)}


# ── API-Keys ──────────────────────────────────────────────────────


class KeyCreate(BaseModel):
    name: str = Field(min_length=1, max_length=128)


@router.get('/api-keys')
def list_api_keys(
    db: Session = Depends(get_db),
    access: Access = RequireOrgAdmin,
):
    keys = db.scalars(select(ApiKey).order_by(ApiKey.created_at.desc())).all()
    return [
        {
            'id': str(k.id),
            'name': k.name,
            'is_active': k.is_active,
            'created_at': k.created_at.isoformat(),
            'last_used': k.last_used.isoformat() if k.last_used else None,
            'parent_id': str(k.parent_id) if k.parent_id else None,
        }
        for k in keys
    ]


@router.post('/api-keys', status_code=201)
def create_api_key(
    body: KeyCreate,
    db: Session = Depends(get_db),
    access: Access = RequireOrgAdmin,
):
    raw_key = generate_api_key()
    key = ApiKey(user_id=access.user.id, name=body.name, key_hash=hash_api_key(raw_key))
    db.add(key)
    db.commit()
    return {'id': str(key.id), 'key': raw_key}


@router.delete('/api-keys/{key_id}', status_code=204)
def revoke_api_key(
    key_id: uuid.UUID,
    db: Session = Depends(get_db),
    access: Access = RequireOrgAdmin,
):
    """Revoke a key. For a base key, all of its deploy keys are revoked as well."""
    key = db.get(ApiKey, key_id)
    if not key:
        return
    key.is_active = False
    db.execute(update(ApiKey).where(ApiKey.parent_id == key.id).values(is_active=False))
    db.commit()


# ── Audit-Log ─────────────────────────────────────────────────────


@router.get('/audit-log')
def list_audit_log(
    db: Session = Depends(get_db),
    access: Access = Depends(require('audit.read')),
):
    logs = db.scalars(select(AuditLog).order_by(AuditLog.ts.desc()).limit(200)).all()
    # Names for the audit: who acted / approved (one query instead of N)
    user_ids = {entry.actor_id for entry in logs if entry.actor_id} | {
        entry.approver_id for entry in logs if entry.approver_id
    }
    names = dict(db.execute(select(User.id, User.username).where(User.id.in_(user_ids))).all()) if user_ids else {}
    return [
        {
            'id': str(entry.id),
            'ts': entry.ts.isoformat(),
            'actor_kind': entry.actor_kind,
            'actor_id': str(entry.actor_id) if entry.actor_id else None,
            'actor_name': names.get(entry.actor_id) if entry.actor_id else None,
            'approver_id': str(entry.approver_id) if entry.approver_id else None,
            'approver_name': names.get(entry.approver_id) if entry.approver_id else None,
            'action': entry.action,
            'target_hash': entry.target_hash,
            'reason': entry.reason,
            'ip_address': entry.ip_address,
        }
        for entry in logs
    ]


# ── Extension-Builder ─────────────────────────────────────────────


class BuildRequest(BaseModel):
    # If omitted, the organisation's default language applies.
    lang: str | None = Field(default=None, pattern=LANG_PATTERN)
    key_id: uuid.UUID
    # Optional: server URL embedded into the extension.
    # If omitted → taken from .env automatically (with X-Forwarded-Proto auto-upgrade).
    # Format: 'https://antipastar.example.com' or 'http://10.0.0.10'
    server_url: str | None = Field(default=None, max_length=255, pattern=r'^https?://[a-zA-Z0-9.\-_:]+(/.*)?$')
    # Revoke earlier deploy keys of the same base key (new rollout, e.g. via MDM).
    # Off by default: otherwise already distributed extensions would stop reporting immediately.
    replace_previous: bool = False
    # Send the browser profile e-mail as device identity. The build then requires
    # the identity permission at install (otherwise it is optional and never granted).
    # A browser policy value (report_identity / user_identity) takes precedence.
    report_identity: bool = False


# Permissions the extension needs to read the browser profile e-mail
_IDENTITY_PERMISSIONS = ('identity', 'identity.email')


def _require_identity_permissions(manifest_path: str) -> None:
    """Move the identity permissions from optional to required in a build."""
    with open(manifest_path, encoding='utf-8') as f:
        manifest = json.load(f)
    required = manifest.setdefault('permissions', [])
    for perm in _IDENTITY_PERMISSIONS:
        if perm not in required:
            required.append(perm)
    optional = [p for p in manifest.get('optional_permissions', []) if p not in _IDENTITY_PERMISSIONS]
    if optional:
        manifest['optional_permissions'] = optional
    else:
        manifest.pop('optional_permissions', None)
    with open(manifest_path, 'w', encoding='utf-8') as f:
        json.dump(manifest, f, indent=2, ensure_ascii=False)
        f.write('\n')


@router.post('/build-extension')
def build_extension(
    body: BuildRequest,
    request: Request,
    db: Session = Depends(get_db),
    access: Access = RequireOrgAdmin,
):
    """
    Generate a fully configured extension ZIP.
    - server_url from .env
    - api_key from the DB (the raw key is not stored – a new key is generated)
    - lang from the request, else the organisation's default language
    - report_identity: send the browser profile e-mail (identity permission required)
    - no config panel in the popup
    """
    lang = body.lang or get_default_lang(db)

    # Fetch the API key
    api_key_obj = db.get(ApiKey, body.key_id)
    if not api_key_obj or not api_key_obj.is_active:
        raise HTTPException(status_code=404, detail=_('api_keys.not_found'))

    # The selected key only exists as a hash and cannot be embedded again
    # → create a deploy key per build, attached to the base key. This keeps
    # deploy keys grouped, and they are revoked together with the base key.
    root = db.get(ApiKey, api_key_obj.parent_id) if api_key_obj.parent_id else api_key_obj
    if not root or not root.is_active:
        raise HTTPException(status_code=404, detail=_('api_keys.root_not_found'))

    if body.replace_previous:
        db.execute(update(ApiKey).where(ApiKey.parent_id == root.id, ApiKey.is_active == True).values(is_active=False))

    user = access.user
    raw_key = generate_api_key()
    new_key_obj = ApiKey(
        user_id=user.id,
        name=f'{root.name} ({datetime.now(UTC).strftime("%Y-%m-%d %H:%M")} UTC)',
        key_hash=hash_api_key(raw_key),
        is_active=True,
        parent_id=root.id,
    )
    db.add(new_key_obj)
    db.add(
        AuditLog(
            actor_id=user.id,
            action='extension_build',
            target_hash=str(root.id).replace('-', ''),
            reason=','.join(
                flag
                for flag, on in (('replace_previous', body.replace_previous), ('report_identity', body.report_identity))
                if on
            )
            or None,
            ip_address=request.client.host if request.client else None,
        )
    )
    db.commit()

    # Locate the extension source directory
    base_dir = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    ext_src = os.path.normpath(os.path.join(base_dir, '..', 'extension'))

    if not os.path.isdir(ext_src):
        raise HTTPException(status_code=500, detail=_('extension.source_missing', path=ext_src))

    # Determine server_url
    # Priority: 1. body override 2. auto-detect from headers 3. .env fallback
    if body.server_url:
        # The admin explicitly set a URL in the dashboard — it takes precedence.
        # Strip the trailing slash for consistency.
        server_url = body.server_url.rstrip('/')
    else:
        server_url = getattr(settings, 'server_url', '')
        if server_url and not server_url.startswith('http'):
            server_url = 'https://' + server_url

        # Auto-upgrade to HTTPS if the current request came in over HTTPS.
        # Background: SSL termination via a Cloudflare/nginx proxy → .env has http://,
        # but external clients reach the server via https://.
        # Without this fix the extension connects via http://, hits a
        # 301 redirect and the fetch in MV3 fails silently.
        try:
            # Standard: X-Forwarded-Proto (from nginx/Apache reverse proxies)
            forwarded_proto = request.headers.get('x-forwarded-proto', '').lower()
            # Cloudflare: the CF-Visitor header contains {"scheme":"https"} for HTTPS requests
            cf_visitor = request.headers.get('cf-visitor', '')
            is_https = (
                forwarded_proto == 'https'
                or '"scheme":"https"' in cf_visitor.replace(' ', '')
                or request.url.scheme == 'https'
            )
            if is_https and server_url.startswith('http://'):
                server_url = 'https://' + server_url[len('http://') :]
        except Exception:
            pass

    # Build the entire ZIP in BytesIO INSIDE the with block
    # IMPORTANT: StreamingResponse OUTSIDE – otherwise tmpdir is deleted before the stream is sent
    zip_buffer = io.BytesIO()

    with tempfile.TemporaryDirectory() as tmpdir:
        ext_dir = os.path.join(tmpdir, 'extension')
        # Tests and docs do not belong in the end-user package
        shutil.copytree(ext_src, ext_dir, ignore=shutil.ignore_patterns('tests', '*.md', 'config.js'))

        # Embed config.js
        config_js = (
            f'// {PRODUCT_NAME} – Deployment Config (auto-generated, do not edit)\n'
            'const ANTIPASTAR_CONFIG = {\n'
            f'  server_url: {json.dumps(server_url)},\n'
            f'  api_key:    {json.dumps(raw_key)},\n'
            f'  lang:       {json.dumps(lang)},\n'
            f'  report_identity: {json.dumps(body.report_identity)},\n'
            f'}};\n'
        )
        with open(os.path.join(ext_dir, 'config.js'), 'w') as f:
            f.write(config_js)

        if body.report_identity:
            _require_identity_permissions(os.path.join(ext_dir, 'manifest.json'))

        # Otherwise manifest.json stays unchanged.
        # config.js is loaded by background.js (service worker) via importScripts('config.js')
        # — content scripts do NOT need it, since there is no ANTIPASTAR_CONFIG there.
        # Earlier versions wrongly registered config.js as a content script
        # — that worked, but was semantically wrong and never reached the SW.

        # Pack all files into the ZIP
        with zipfile.ZipFile(zip_buffer, 'w', zipfile.ZIP_DEFLATED) as zf:
            for root, _dirs, files in os.walk(ext_dir):
                for fname in sorted(files):
                    filepath = os.path.join(root, fname)
                    arcname = os.path.relpath(filepath, tmpdir)
                    zf.write(filepath, arcname)
        # with block ends here – tmpdir is deleted, but the ZIP is already in BytesIO

    # Rewind BytesIO and send – AFTER the with block
    zip_buffer.seek(0)
    filename = f'{PRODUCT_SLUG}-extension-{lang}.zip'
    return StreamingResponse(
        zip_buffer,
        media_type='application/zip',
        headers={'Content-Disposition': f'attachment; filename="{filename}"'},
    )


# ── Settings ──────────────────────────────────────────────────────


class SettingsUpdate(BaseModel):
    default_lang: str = Field(pattern=LANG_PATTERN)


@router.get('/settings')
def get_app_settings(
    db: Session = Depends(get_db),
    access: Access = RequireOrgAdmin,
):
    return {'default_lang': get_default_lang(db)}


@router.put('/settings')
def update_app_settings(
    body: SettingsUpdate,
    request: Request,
    db: Session = Depends(get_db),
    access: Access = RequireOrgAdmin,
):
    user = access.user
    previous = get_default_lang(db)
    set_default_lang(db, body.default_lang)
    db.add(
        AuditLog(
            actor_id=user.id,
            action='settings_update',
            reason=f'default_lang: {previous} -> {body.default_lang}',
            ip_address=request.client.host if request.client else None,
        )
    )
    db.commit()
    return {'default_lang': body.default_lang}


# ── Users ─────────────────────────────────────────────────────────
# Accounts are global; an organisation lists its members (org_members) and
# grants roles through role_assignments. "role" is the org-wide role of the
# member in this organisation (viewer: none, device or group assignments only).
# The organisation always keeps one active admin whose assignment does not
# expire (scope.is_last_admin).


def _assignment_out(a: RoleAssignment) -> dict:
    return {
        'id': str(a.id),
        'user_id': str(a.user_id),
        'role': a.role.value,
        'scope_type': a.scope_type,
        'scope_id': str(a.scope_id) if a.scope_id else None,
        'granted_by': str(a.granted_by) if a.granted_by else None,
        'granted_at': a.granted_at.isoformat() if a.granted_at else None,
        'expires_at': a.expires_at.isoformat() if a.expires_at else None,
        'note': a.note,
    }


def _org_role(assignments: list[RoleAssignment]) -> str:
    now = datetime.now(UTC)
    roles = {a.role for a in assignments if a.scope_type == 'org' and (a.expires_at is None or a.expires_at > now)}
    for role in (UserRole.itsec, UserRole.infosec, UserRole.admin, UserRole.management, UserRole.dataprivacy):
        if role in roles:
            return role.value
    return UserRole.viewer.value


def _audit(db: Session, request: Request, actor: User, action: str, reason: str | None, target: str | None = None):
    db.add(
        AuditLog(
            actor_id=actor.id,
            action=action,
            target_hash=target,
            reason=reason,
            ip_address=request.client.host if request.client else None,
        )
    )


def _last_admin_error() -> HTTPException:
    return HTTPException(status_code=409, detail=_('users.last_admin'))


@router.get('/users')
def list_users(
    db: Session = Depends(get_db),
    access: Access = RequireOrgAdmin,
):
    users = db.scalars(select(User).order_by(User.created_at, User.id)).all()
    by_user: dict = {}
    for a in db.scalars(select(RoleAssignment).order_by(RoleAssignment.granted_at, RoleAssignment.id)).all():
        by_user.setdefault(a.user_id, []).append(a)
    return [
        {
            'id': str(u.id),
            'username': u.username,
            'email': u.email,
            'role': _org_role(by_user.get(u.id, [])),
            'assignments': [_assignment_out(a) for a in by_user.get(u.id, [])],
            'totp_enabled': u.totp_enabled,
            'is_active': u.is_active,
            'created_at': u.created_at.isoformat(),
            'last_login': u.last_login.isoformat() if u.last_login else None,
        }
        for u in users
    ]


# ── User Create / Role / Deactivate ───────────────────────────────

_ROLE_PATTERN = '^(itsec|infosec|admin|management|dataprivacy|viewer)$'


class UserCreate(BaseModel):
    username: str = Field(min_length=2, max_length=64)
    email: str = Field(max_length=256)
    password: str = Field(min_length=12, max_length=256)
    role: str = Field(pattern=_ROLE_PATTERN)


def set_org_role(db: Session, user_id: uuid.UUID, role: UserRole, granted_by: uuid.UUID | None) -> bool:
    """Make `role` the member's only org-wide role (viewer: none). Device and
    group assignments stay. Returns False (and changes nothing) when it would
    remove the last permanent admin. Does not commit."""
    current = db.scalars(
        select(RoleAssignment).where(RoleAssignment.user_id == user_id, RoleAssignment.scope_type == 'org')
    ).all()
    if role != UserRole.admin and any(a.role == UserRole.admin for a in current) and scope.is_last_admin(db, user_id):
        return False
    keep = None
    for a in current:
        if a.role == role and a.delegation_id is None and a.expires_at is None and keep is None:
            keep = a
        elif a.delegation_id is None:
            db.delete(a)
    db.flush()
    if role != UserRole.viewer and keep is None:
        db.add(RoleAssignment(user_id=user_id, role=role, scope_type='org', granted_by=granted_by))
    return True


@router.post('/users', status_code=201)
def create_user(
    body: UserCreate,
    request: Request,
    db: Session = Depends(get_db),
    access: Access = RequireOrgAdmin,
):
    from app.core import tenancy
    from app.core.security import hash_password

    # Accounts are global: the name and the address are unique across organisations
    if tenancy.user_id_by_name(db, body.username):
        raise HTTPException(status_code=409, detail=_('users.username_taken'))
    if tenancy.user_id_by_email(db, body.email):
        raise HTTPException(status_code=409, detail=_('users.email_taken'))
    role = UserRole(body.role)
    user = User(
        username=body.username,
        email=body.email,
        password_hash=hash_password(body.password),
        is_active=True,
    )
    db.add(user)
    db.flush()
    db.add(OrgMember(user_id=user.id))
    db.flush()
    set_org_role(db, user.id, role, access.user.id)
    _audit(db, request, access.user, 'user_created', f'{body.username}: {role.value}')
    db.commit()
    return {'id': str(user.id), 'username': body.username, 'role': role.value}


class RoleUpdate(BaseModel):
    role: str = Field(pattern=_ROLE_PATTERN)


def _member(db: Session, user_id: str) -> User:
    try:
        uid = uuid.UUID(user_id)
    except ValueError:
        raise HTTPException(status_code=404, detail=_('users.not_found')) from None
    user = db.get(User, uid)  # members of this organisation only
    if not user:
        raise HTTPException(status_code=404, detail=_('users.not_found'))
    return user


@router.put('/users/{user_id}/role')
def update_user_role(
    user_id: str,
    body: RoleUpdate,
    request: Request,
    db: Session = Depends(get_db),
    access: Access = RequireOrgAdmin,
):
    """Set the member's org-wide role in this organisation (viewer: none)."""
    user = _member(db, user_id)
    role = UserRole(body.role)
    if not set_org_role(db, user.id, role, access.user.id):
        raise _last_admin_error()
    _audit(db, request, access.user, 'role_changed', f'{user.username}: {role.value}')
    db.commit()
    return {'id': str(user.id), 'role': role.value}


@router.post('/users/{user_id}/deactivate', status_code=204)
def deactivate_user(
    user_id: str,
    request: Request,
    db: Session = Depends(get_db),
    access: Access = RequireOrgAdmin,
):
    from app.core import tenancy

    actor = access.user
    user = _member(db, user_id)
    # Prevent self-lockout
    if user.id == actor.id:
        raise HTTPException(status_code=400, detail=_('users.cannot_deactivate_self'))
    # Accounts are global: one that also belongs to another organisation is not
    # deactivated from here (remove its roles in this organisation instead);
    # a suspended organisation counts too
    if set(tenancy.user_all_org_ids(db, user.id)) - {access.org_id}:
        raise HTTPException(status_code=409, detail=_('users.member_elsewhere'))
    # Do not deactivate the last admin (otherwise no admin access is left)
    if user.is_active and scope.is_last_admin(db, user.id):
        raise HTTPException(status_code=400, detail=_('users.cannot_deactivate_last_admin'))
    user.is_active = False
    _audit(db, request, actor, 'user_deactivated', user.username)
    db.commit()


# ── Role assignments (admin) ──────────────────────────────────────


class AssignmentCreate(BaseModel):
    user_id: uuid.UUID
    role: str = Field(pattern=_ROLE_PATTERN)
    scope_type: str = Field(pattern='^(org|group|device)$')
    scope_id: uuid.UUID | None = None
    expires_at: datetime | None = None
    note: str | None = Field(default=None, max_length=256)


class AssignmentUpdate(BaseModel):
    expires_at: datetime | None = None


def _scope_exists(db: Session, scope_type: str, scope_id: uuid.UUID | None) -> bool:
    if scope_type == 'org':
        return scope_id is None
    if scope_id is None:
        return False
    if scope_type == 'device':
        return scope.device(db, scope.Scope(all=True), scope_id) is not None
    return db.get(Group, scope_id) is not None


def _aware(ts: datetime | None) -> datetime | None:
    return ts.replace(tzinfo=UTC) if ts is not None and ts.tzinfo is None else ts


@router.get('/role-assignments')
def list_role_assignments(db: Session = Depends(get_db), access: Access = RequireOrgAdmin):
    rows = db.scalars(select(RoleAssignment).order_by(RoleAssignment.granted_at, RoleAssignment.id)).all()
    return [_assignment_out(a) for a in rows]


@router.post('/role-assignments', status_code=201)
def create_role_assignment(
    body: AssignmentCreate,
    request: Request,
    db: Session = Depends(get_db),
    access: Access = RequireOrgAdmin,
):
    from sqlalchemy.exc import IntegrityError

    role = UserRole(body.role)
    if not scope.valid_grant(role, body.scope_type):
        raise HTTPException(
            status_code=422, detail=_('roles.scope_not_allowed', role=role.value, scope=body.scope_type)
        )
    if not _scope_exists(db, body.scope_type, body.scope_id):
        raise HTTPException(status_code=422, detail=_('roles.scope_unknown'))
    user = db.get(User, body.user_id)
    if not user:
        raise HTTPException(status_code=404, detail=_('users.not_found'))
    a = RoleAssignment(
        user_id=user.id,
        role=role,
        scope_type=body.scope_type,
        scope_id=body.scope_id,
        granted_by=access.user.id,
        expires_at=_aware(body.expires_at),
        note=body.note,
    )
    db.add(a)
    try:
        db.flush()
    except IntegrityError:
        db.rollback()
        raise HTTPException(status_code=409, detail=_('roles.conflict')) from None
    _audit(db, request, access.user, 'role_granted', f'{user.username}: {role.value} ({body.scope_type})')
    db.commit()
    return _assignment_out(a)


def _assignment(db: Session, assignment_id: uuid.UUID) -> RoleAssignment | None:
    a = db.get(RoleAssignment, assignment_id)
    return a if a is not None and a.delegation_id is None else None


@router.patch('/role-assignments/{assignment_id}')
def update_role_assignment(
    assignment_id: uuid.UUID,
    body: AssignmentUpdate,
    request: Request,
    db: Session = Depends(get_db),
    access: Access = RequireOrgAdmin,
):
    """Change the expiry of an assignment (null: never expires)."""
    a = _assignment(db, assignment_id)
    if a is None:
        raise HTTPException(status_code=404, detail=_('roles.not_found'))
    expires_at = _aware(body.expires_at)
    if (
        expires_at is not None
        and a.role == UserRole.admin
        and a.scope_type == 'org'
        and a.expires_at is None
        and scope.is_last_admin(db, a.user_id)
    ):
        raise _last_admin_error()
    a.expires_at = expires_at
    _audit(db, request, access.user, 'role_updated', f'{a.role.value} ({a.scope_type}): expires {expires_at}')
    db.commit()
    return _assignment_out(a)


@router.delete('/role-assignments/{assignment_id}', status_code=204)
def delete_role_assignment(
    assignment_id: uuid.UUID,
    request: Request,
    db: Session = Depends(get_db),
    access: Access = RequireOrgAdmin,
):
    a = _assignment(db, assignment_id)
    if a is None:
        return
    if (
        a.role == UserRole.admin
        and a.scope_type == 'org'
        and a.expires_at is None
        and scope.is_last_admin(db, a.user_id)
    ):
        raise _last_admin_error()
    _audit(db, request, access.user, 'role_revoked', f'{a.role.value} ({a.scope_type})')
    db.delete(a)
    db.commit()


# ── Viewer endpoints ──────────────────────────────────────────────
# A viewer only sees events of the devices of their assignments. A member
# without assignments is a viewer without devices: an empty state, nothing of
# the organisation.


@router.get('/viewer/events')
def viewer_events(
    db: Session = Depends(get_db),
    # Viewers (their own devices) and itsec/infosec/admin (their scope).
    # management/dataprivacy intentionally get NO raw event data through this path
    # — consistent with the role policy of list_events.
    access: Access = Depends(require('events.own')),
):
    s = access.scope('events.own')
    if s.empty:
        return {'items': [], 'note': _('viewer.no_devices'), 'no_devices': True}
    items = db.scalars(scope.events(s).order_by(PasteEvent.ts.desc(), PasteEvent.id).limit(50 if s.all else 200)).all()

    # Load findings for all events in ONE query (no N+1).
    findings_map: dict = {}
    if items:
        event_ids = [ev.id for ev in items]
        for f in scope.findings_of(db, s, event_ids):
            findings_map.setdefault(f.event_id, []).append(f)

    result = []
    for ev in items:
        result.append(
            {
                'ts': ev.ts.isoformat(),
                'host': ev.host,
                'action': ev.action,
                'findings': [{'rule_id': f.rule_id, 'severity': f.severity} for f in findings_map.get(ev.id, [])],
            }
        )
    return {'items': result, 'no_devices': False}


# ── Viewer device assignment ──────────────────────────────────────
# Device-scoped viewer assignments (role_assignments). admin manages all of
# them; itsec/infosec only for devices inside their own scope. The target must
# be a viewer: a member without an org-wide or group role in this organisation.

RequireViewerManager = require('viewers.manage')


class AssignDeviceRequest(BaseModel):
    user_id: str
    device_id: str
    note: str | None = Field(default=None, max_length=256)


def _viewer_assignments(s: scope.Scope):
    return select(RoleAssignment).where(
        RoleAssignment.role == UserRole.viewer,
        RoleAssignment.scope_type == 'device',
        s.clause(RoleAssignment.scope_id),
    )


def _is_viewer(db: Session, user_id: uuid.UUID) -> bool:
    """No other role in force (an expired assignment grants nothing)."""
    return (
        db.scalar(
            select(RoleAssignment.id).where(
                RoleAssignment.user_id == user_id, RoleAssignment.role != UserRole.viewer, scope.active_assignment()
            )
        )
        is None
    )


@router.get('/viewer-assignments')
def list_assignments(
    db: Session = Depends(get_db),
    access: Access = Depends(RequireViewerManager),
):
    items = db.scalars(
        _viewer_assignments(access.scope('viewers.manage')).order_by(RoleAssignment.granted_at, RoleAssignment.id)
    ).all()
    return [
        {
            'id': str(a.id),
            'user_id': str(a.user_id),
            'device_id': str(a.scope_id),
            'assigned_at': a.granted_at.isoformat() if a.granted_at else None,
            'expires_at': a.expires_at.isoformat() if a.expires_at else None,
            'note': a.note,
        }
        for a in items
    ]


@router.get('/viewer-assignments/viewers')
def list_assignable_viewers(
    db: Session = Depends(get_db),
    access: Access = Depends(RequireViewerManager),
):
    """Active viewers of this organisation for the assignment page: id and
    username only (the full user list stays admin-only)."""
    other_role = (
        select(RoleAssignment.id)
        .where(RoleAssignment.user_id == User.id, RoleAssignment.role != UserRole.viewer, scope.active_assignment())
        .exists()
    )
    viewers = db.scalars(select(User).where(User.is_active.is_(True), ~other_role).order_by(User.username)).all()
    return [{'id': str(v.id), 'username': v.username} for v in viewers]


def _audit_assignment(db: Session, request: Request, actor: User, action: str, a: RoleAssignment) -> None:
    """Audit entry for a viewer assignment: device hash as target, viewer name as reason."""
    device = scope.device(db, scope.Scope(all=True), a.scope_id)
    viewer = db.get(User, a.user_id)
    _audit(
        db,
        request,
        actor,
        action,
        f'viewer: {viewer.username}' if viewer else None,
        device.device_hash if device else None,
    )


@router.post('/viewer-assignments', status_code=201)
def assign_device(
    body: AssignDeviceRequest,
    request: Request,
    db: Session = Depends(get_db),
    access: Access = Depends(RequireViewerManager),
):
    from sqlalchemy.exc import IntegrityError

    try:
        user_uuid = uuid.UUID(body.user_id)
        device_uuid = uuid.UUID(body.device_id)
    except (ValueError, AttributeError, TypeError):
        raise HTTPException(status_code=422, detail=_('assignments.invalid_ids')) from None
    # Unknown user, device outside the caller's scope or unknown: as a conflict (0.2)
    device = scope.device(db, access.scope('viewers.manage'), device_uuid)
    viewer = db.get(User, user_uuid)
    if device is None or viewer is None:
        raise HTTPException(status_code=409, detail=_('assignments.conflict'))
    if not _is_viewer(db, viewer.id):
        raise HTTPException(status_code=422, detail=_('assignments.not_a_viewer'))
    assignment = RoleAssignment(
        user_id=viewer.id,
        role=UserRole.viewer,
        scope_type='device',
        scope_id=device.id,
        granted_by=access.user.id,
        note=body.note,
    )
    db.add(assignment)
    try:
        db.flush()
        _audit_assignment(db, request, access.user, 'viewer_assigned', assignment)
        db.commit()
    except IntegrityError:
        db.rollback()
        raise HTTPException(status_code=409, detail=_('assignments.conflict')) from None
    return {'id': str(assignment.id)}


@router.delete('/viewer-assignments/{assignment_id}', status_code=204)
def remove_assignment(
    assignment_id: str,
    request: Request,
    db: Session = Depends(get_db),
    access: Access = Depends(RequireViewerManager),
):
    try:
        aid = uuid.UUID(assignment_id)
    except (ValueError, AttributeError, TypeError):
        raise HTTPException(status_code=422, detail=_('assignments.invalid_id')) from None
    # Outside the caller's scope: as unknown (no-op)
    a = db.scalar(_viewer_assignments(access.scope('viewers.manage')).where(RoleAssignment.id == aid))
    if a:
        _audit_assignment(db, request, access.user, 'viewer_unassigned', a)
        db.delete(a)
        db.commit()

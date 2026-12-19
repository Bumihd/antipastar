# app/api/sso.py
# Azure SSO (OIDC) + LDAP authentication, per organisation (ADR-0001 §2, D5).
#
# The settings of an organisation's identity provider are read from the
# database (app/core/sso_config.py; the default organisation falls back to
# .env). A sign-in through organisation A's provider only ever creates or
# changes membership and roles in A, and the JWT it issues is bound to A
# (claim auth = 'sso:<A>', so /auth/switch-org cannot leave A). An account
# that belongs to other organisations but not to A is refused: A's provider
# cannot take over an account of another organisation.
#
# Without an organisation in the request the default organisation is used.

import base64
import hashlib
import hmac
import re
import secrets
import time
import uuid
from urllib.parse import quote, urlencode

import httpx
from fastapi import APIRouter, Depends, HTTPException, Request, status
from fastapi.responses import RedirectResponse
from pydantic import BaseModel, Field, field_validator
from sqlalchemy.orm import Session

from app.api.setup import clear_token_after_login, complete_on_admin_login
from app.core import scope, secretbox, sso_config, tenancy
from app.core.brand import LEGACY_SLUG, PRODUCT_SLUG
from app.core.config import get_settings
from app.core.database import get_db
from app.core.deps import require
from app.core.i18n import _
from app.core.scope import Access
from app.core.security import create_access_token, hash_password
from app.models.models import AuditLog, OrgMember, OrgSettings, User, UserRole

router = APIRouter(prefix='/api/v1/auth', tags=['sso'])
admin_router = APIRouter(prefix='/api/v1/admin', tags=['sso'])
settings = get_settings()

# ── Azure SSO state (signed, with TTL and organisation) ───────────
# Prevents CSRF, works with multiple workers and after restarts
STATE_TTL = 300  # 5 minutes


# Directory groups that grant a role: antipastar-<role>. The names of the
# former product name, pastegate-<role>, stay valid until 0.4 (identifiers that
# exist in customers' Entra ID and AD).
ROLE_GROUP_PREFIXES = (f'{PRODUCT_SLUG}-', f'{LEGACY_SLUG}-')
_GROUP_ROLES = (UserRole.itsec, UserRole.infosec, UserRole.admin, UserRole.management, UserRole.dataprivacy)
_ROLE_GROUPS = {f'{prefix}{role.value}': role for prefix in ROLE_GROUP_PREFIXES for role in _GROUP_ROLES}


def _role_group_names(names: list[str]) -> list[str]:
    """The names that may be role groups (by prefix), in their order."""
    return [name for name in names if name.startswith(ROLE_GROUP_PREFIXES)]


def _azure_role_from_groups(groups: list[str]) -> UserRole:
    """Map Azure AD / LDAP groups to roles: the first role group wins."""
    for group in groups:
        if group in _ROLE_GROUPS:
            return _ROLE_GROUPS[group]
    return UserRole.viewer


def _org(db: Session, org: uuid.UUID | None) -> uuid.UUID:
    """The organisation of the sign-in (default: the default organisation),
    bound to the session. Unknown or inactive → 404."""
    if org is None:
        org = tenancy.default_org_id(db)
    elif org not in tenancy.active_org_ids(db):
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=_('sso.unknown_org'))
    tenancy.set_session_org(db, org)
    return org


def _sign_state(ts: str, org: uuid.UUID) -> str:
    return hmac.new(settings.secret_key.encode(), f'{ts}.{org}'.encode(), hashlib.sha256).hexdigest()[:32]


def sso_sign_in(
    db: Session, org: uuid.UUID, user_id: uuid.UUID | None, username: str, email: str, role: UserRole, action: str
) -> tuple[str, str]:
    """Create or update the account and its org-wide role in `org` only
    (`db` is bound to it); returns (JWT, role). Commits."""
    if user_id is not None:
        # Every organisation of the account, suspended ones included
        orgs = tenancy.user_all_org_ids(db, user_id)
        if org not in orgs:
            if orgs:  # an account of other organisations: never taken over
                raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail=_('sso.account_in_other_org'))
            db.add(OrgMember(user_id=user_id))
            db.flush()
        tenancy.set_session_user(db, user_id)  # signed in by the organisation's provider
        user = db.get(User, user_id)
        user.is_active = True
    else:
        if tenancy.user_id_by_name(db, username) or tenancy.user_id_by_email(db, email):
            raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=_('users.username_taken'))
        user = User(
            username=username,
            email=email,
            password_hash=hash_password(secrets.token_hex(32)),  # no local login
            is_active=True,
        )
        db.add(user)
        db.flush()  # the membership and audit entry below need the new user's ID
        db.add(OrgMember(user_id=user.id))
        db.flush()

    from app.api.admin import set_org_role

    # The provider's groups decide the org-wide role; the last admin stays admin
    set_org_role(db, user.id, role, None)
    db.flush()
    access = scope.load_access(db, user, org)
    db.add(AuditLog(actor_id=user.id, action=action))
    complete_on_admin_login(db, UserRole.admin in {g.role for g in access.grants if g.scope_type == 'org'})
    username = user.username
    db.commit()
    clear_token_after_login(db)
    jwt, _jti = create_access_token(subject=username, claims={'org': str(org), 'auth': f'sso:{org}'})
    return jwt, access.role


# ── Azure OIDC ────────────────────────────────────────────────────


@router.get('/azure/login')
async def azure_login(request: Request, org: uuid.UUID | None = None, db: Session = Depends(get_db)):
    """Start the Azure OIDC flow of an organisation – redirects to the Microsoft login page."""
    org = _org(db, org)
    config = sso_config.load(db)
    if not config.azure_tenant_id or not config.azure_client_id:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail=_('sso.azure_not_configured'),
        )

    ts = str(time.time())
    state = f'{base64.b64encode(ts.encode()).rstrip(b"=").decode()}.{org.hex}.{_sign_state(ts, org)}'

    redirect_uri = f'{settings.server_url}/api/v1/auth/azure/callback'
    params = {
        'client_id': config.azure_client_id,
        'response_type': 'code',
        'redirect_uri': redirect_uri,
        'response_mode': 'query',
        'scope': 'openid profile email https://graph.microsoft.com/GroupMember.Read.All',
        'state': state,
    }
    tenant = quote(config.azure_tenant_id, safe='')
    auth_url = f'https://login.microsoftonline.com/{tenant}/oauth2/v2.0/authorize?{urlencode(params)}'
    return RedirectResponse(auth_url)


def _verify_state(state: str) -> uuid.UUID:
    """The organisation of a valid, unexpired state. Format:
    base64(timestamp).<org hex>.hmac(secret, "timestamp.org")"""
    try:
        ts_b64, org_hex, sig = state.split('.')
        ts = base64.b64decode(ts_b64 + '==').decode()
        org = uuid.UUID(hex=org_hex)
        if not hmac.compare_digest(sig, _sign_state(ts, org)):
            raise ValueError
        if time.time() - float(ts) > STATE_TTL:
            raise ValueError('State expired')
        return org
    except Exception:
        raise HTTPException(status_code=400, detail=_('sso.invalid_state')) from None


@router.get('/azure/callback')
async def azure_callback(code: str, state: str, db: Session = Depends(get_db)):
    """Azure OIDC callback – exchanges the code for a token, creates/updates the user in the state's organisation."""
    org = _org(db, _verify_state(state))
    config = sso_config.load(db)
    tenant_id, client_id, client_secret = config.azure_tenant_id, config.azure_client_id, config.azure_client_secret
    redirect_uri = f'{settings.server_url}/api/v1/auth/azure/callback'

    # Token endpoint
    async with httpx.AsyncClient() as client:
        token_res = await client.post(
            f'https://login.microsoftonline.com/{quote(tenant_id or "", safe="")}/oauth2/v2.0/token',
            data={
                'grant_type': 'authorization_code',
                'client_id': client_id,
                'client_secret': client_secret,
                'code': code,
                'redirect_uri': redirect_uri,
            },
        )
        if not token_res.is_success:
            raise HTTPException(status_code=400, detail=_('sso.token_exchange_failed'))
        tokens = token_res.json()

    access_token = tokens.get('access_token', '')

    # User info + groups from Microsoft Graph
    async with httpx.AsyncClient() as client:
        me_res = await client.get(
            'https://graph.microsoft.com/v1.0/me',
            headers={'Authorization': f'Bearer {access_token}'},
        )
        groups_res = await client.get(
            'https://graph.microsoft.com/v1.0/me/memberOf',
            headers={'Authorization': f'Bearer {access_token}'},
        )

    if not me_res.is_success:
        raise HTTPException(status_code=400, detail=_('sso.profile_failed'))

    me = me_res.json()
    email = me.get('mail') or me.get('userPrincipalName', '')
    username = email.split('@')[0]

    groups: list[str] = []
    if groups_res.is_success:
        groups = _role_group_names([g.get('displayName', '') for g in groups_res.json().get('value', [])])

    role = _azure_role_from_groups(groups)
    jwt, role_name = sso_sign_in(db, org, tenancy.user_id_by_email(db, email), username, email, role, 'azure_sso_login')

    # Redirect to the dashboard with the token
    return RedirectResponse(f'{settings.server_url}/auth/callback?token={jwt}&role={role_name}')


# ── LDAP Authentication ───────────────────────────────────────────


class LdapLoginRequest(BaseModel):
    username: str
    password: str
    # Organisation whose directory is asked (default: the default organisation)
    org_id: uuid.UUID | None = None


@router.post('/ldap/login')
async def ldap_login(body: LdapLoginRequest, db: Session = Depends(get_db)):
    """LDAP login – authenticates against the organisation's Active Directory."""
    org = _org(db, body.org_id)
    config = sso_config.load(db)
    ldap_host = config.ldap_host
    ldap_port = int(config.ldap_port or 636)
    ldap_base = config.ldap_base_dn
    ldap_bind = config.ldap_bind_dn
    ldap_pw = config.ldap_bind_password
    ldap_attr = config.ldap_user_attr or 'sAMAccountName'

    if not ldap_host or not ldap_base:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail=_('sso.ldap_not_configured'),
        )

    try:
        import ldap3
        from ldap3 import ALL
    except ImportError:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail=_('sso.ldap_lib_missing'),
        ) from None

    use_ssl = ldap_port == 636
    server = ldap3.Server(ldap_host, port=ldap_port, use_ssl=use_ssl, get_info=ALL)

    # Step 1: service account bind
    try:
        svc_conn = ldap3.Connection(
            server, user=ldap_bind, password=ldap_pw, authentication=ldap3.SIMPLE, auto_bind=True
        )
    except Exception:
        raise HTTPException(status_code=503, detail=_('sso.ldap_bind_failed')) from None

    # Step 2: look up the user
    svc_conn.search(
        search_base=ldap_base,
        search_filter=f'({ldap_attr}={ldap3.utils.conv.escape_filter_chars(body.username)})',
        attributes=['mail', 'memberOf', 'displayName', ldap_attr],
    )

    if not svc_conn.entries:
        raise HTTPException(status_code=401, detail=_('auth.invalid_credentials'))

    entry = svc_conn.entries[0]
    user_dn = entry.entry_dn
    email = str(entry.mail) if 'mail' in entry else f'{body.username}@local'

    # Step 3: user bind (password check: auto_bind raises on a wrong password)
    try:
        ldap3.Connection(server, user=user_dn, password=body.password, authentication=ldap3.SIMPLE, auto_bind=True)
    except Exception:
        raise HTTPException(status_code=401, detail=_('auth.invalid_credentials')) from None

    # Groups → role
    member_of: list[str] = []
    if 'memberOf' in entry:
        for dn in entry.memberOf:
            # CN=antipastar-itsec,OU=... → antipastar-itsec
            cn = str(dn).split(',')[0].replace('CN=', '')
            member_of.append(cn)

    role = _azure_role_from_groups(member_of)
    jwt, role_name = sso_sign_in(
        db, org, tenancy.user_id_by_name(db, body.username), body.username, email, role, 'ldap_login'
    )
    return {
        'access_token': jwt,
        'token_type': 'bearer',
        'role': role_name,
        'totp_required': False,
        'org_id': str(org),
    }


# ── SSO settings of the organisation (admin) ──────────────────────
# Secrets are write-only: omitted or "" keeps the stored value, null removes
# it. The default organisation shows which values come from .env. A change of
# the endpoint a secret belongs to (Azure tenant or client id; LDAP host, port
# or bind DN) clears the stored secret unless the request sends a new one: a
# secret is never sent to an endpoint it was not entered for.

# Azure tenant: a directory id (GUID) or a verified domain name
_TENANT_ID = re.compile(
    r'^(?:[0-9a-fA-F]{8}-(?:[0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}'
    r'|(?=.{1,253}$)(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z]{2,63})$'
)
# Azure client (application) id: always a GUID
_CLIENT_ID = re.compile(r'^[0-9a-fA-F]{8}-(?:[0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}$')


class SsoSettingsIn(BaseModel):
    azure_tenant_id: str | None = Field(default=None, max_length=128)
    azure_client_id: str | None = Field(default=None, max_length=128)
    azure_client_secret: str | None = Field(default=None, max_length=512)
    ldap_host: str | None = Field(default=None, max_length=255)
    ldap_port: int | None = Field(default=None, ge=1, le=65535)
    ldap_base_dn: str | None = Field(default=None, max_length=512)
    ldap_bind_dn: str | None = Field(default=None, max_length=512)
    ldap_bind_password: str | None = Field(default=None, max_length=512)
    ldap_user_attr: str | None = Field(default=None, max_length=64)

    @field_validator('azure_tenant_id')
    @classmethod
    def _tenant_id(cls, value: str | None) -> str | None:
        if value and not _TENANT_ID.fullmatch(value):
            raise ValueError('a directory id (GUID) or a domain name')
        return value

    @field_validator('azure_client_id')
    @classmethod
    def _client_id(cls, value: str | None) -> str | None:
        if value and not _CLIENT_ID.fullmatch(value):
            raise ValueError('an application id (GUID)')
        return value


def _sso_out(db: Session, row: OrgSettings) -> dict:
    env = sso_config.fallback(db)
    is_default = env is not None
    config = sso_config.fields(row, env)
    out: dict = {name: getattr(row, f'sso_{name}') for name in sso_config.FIELDS}
    for name, setting in sso_config.SECRETS.items():
        out[f'{name}_set'] = bool(getattr(row, f'sso_{name}_enc'))
        out[f'{name}_from_env'] = (
            not out[f'{name}_set']
            and is_default
            and bool(getattr(env, setting))
            and sso_config.env_secret_applies(config, env, name)
        )
    out['env_fallback'] = is_default
    return out


@admin_router.get('/sso')
def get_sso_settings(db: Session = Depends(get_db), access: Access = Depends(require('org.admin'))):
    return _sso_out(db, sso_config.org_row(db))


@admin_router.put('/sso')
def update_sso_settings(
    body: SsoSettingsIn,
    request: Request,
    db: Session = Depends(get_db),
    access: Access = Depends(require('org.admin')),
):
    row = sso_config.org_row(db)
    sent = body.model_fields_set
    env = sso_config.fallback(db)
    before = sso_config.fields(row, env)
    for name in sso_config.FIELDS:
        if name in sent:
            value = getattr(body, name)
            setattr(row, f'sso_{name}', value if value not in ('',) else None)
    after = sso_config.fields(row, env)
    cleared = []
    for name, binding in sso_config.SECRET_BINDING.items():
        moved = any(getattr(before, f) != getattr(after, f) for f in binding)
        if moved and not getattr(body, name) and getattr(row, f'sso_{name}_enc'):
            sso_config.set_secret(row, name, None)  # not for the new endpoint
            cleared.append(name)
    for name in sso_config.SECRETS:
        if name not in sent or getattr(body, name) == '':
            continue  # keep
        value = getattr(body, name)
        if value is not None and not secretbox.is_configured():
            raise HTTPException(status_code=422, detail=_('sso.secret_store_missing'))
        sso_config.set_secret(row, name, value)
    db.add(
        AuditLog(
            actor_id=access.user.id,
            action='sso_settings_update',
            reason=(', '.join(sorted(sent)) + (f' (cleared: {", ".join(cleared)})' if cleared else '')) or None,
            ip_address=request.client.host if request.client else None,
        )
    )
    db.commit()
    return _sso_out(db, row)

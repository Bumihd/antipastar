# app/api/auth.py
#
# Login binds the session to one organisation: the JWT carries its id ('org').
# Without MULTI_TENANT that is always the default organisation (as before
# 0.3). With MULTI_TENANT, a member of several organisations gets the list and
# a short-lived select_token instead of a JWT; POST /select-org with it and the
# chosen organisation issues the JWT (or the login names org_id directly).
# POST /switch-org issues a JWT for another organisation of the same user.

import uuid
from datetime import UTC, datetime, timedelta

import pyotp
from fastapi import APIRouter, Depends, HTTPException, Request, status
from pydantic import BaseModel, Field
from sqlalchemy import select, update
from sqlalchemy.orm import Session

from app.api.setup import clear_token_after_login, complete_on_admin_login
from app.core import scope, tenancy
from app.core.brand import PRODUCT_NAME
from app.core.config import get_settings
from app.core.database import SessionLocal, get_db
from app.core.deps import get_access, get_current_user, get_token_claims
from app.core.i18n import _
from app.core.qr import totp_qr_data_uri
from app.core.security import (
    create_access_token,
    decode_access_token,
    decode_token,
    hash_password,
    verify_no_password,
    verify_password,
)
from app.models.models import AuditLog, Organization, RevokedToken, User, UserRole

router = APIRouter(prefix='/api/v1/auth', tags=['auth'])
settings = get_settings()
R_ADMIN = UserRole.admin

# ── TOTP brute-force protection ───────────────────────────────────
# Counter + lock live on the user record → apply across all workers/replicas.
TOTP_MAX_ATTEMPTS = 5
TOTP_LOCKOUT_SECONDS = 900  # 15 minutes


def _check_totp_lockout(db: Session, user: User) -> None:
    if not user.totp_locked_until:
        return
    remaining = (user.totp_locked_until - datetime.now(UTC)).total_seconds()
    if remaining > 0:
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail=_('auth.totp_locked', minutes=int(remaining / 60) + 1),
            headers={'Retry-After': str(int(remaining))},
        )
    # Lockout expired – reset
    _reset_totp_failures(db, user)


def _record_totp_failure(db: Session, user: User) -> None:
    # Increment atomically in the DB (concurrent requests across multiple workers)
    fails = db.execute(
        update(User)
        .where(User.id == user.id)
        .values(totp_failed_attempts=User.totp_failed_attempts + 1)
        .returning(User.totp_failed_attempts)
    ).scalar_one()
    if fails >= TOTP_MAX_ATTEMPTS:
        db.execute(
            update(User)
            .where(User.id == user.id)
            .values(totp_locked_until=datetime.now(UTC) + timedelta(seconds=TOTP_LOCKOUT_SECONDS))
        )
    db.commit()


def _reset_totp_failures(db: Session, user: User) -> None:
    user.totp_failed_attempts = 0
    user.totp_locked_until = None
    db.commit()


# ── Schemas ───────────────────────────────────────────────────────


class LoginRequest(BaseModel):
    username: str = Field(max_length=64)
    password: str = Field(max_length=256)
    totp_code: str | None = Field(default=None, max_length=6)
    # MULTI_TENANT: the organisation to sign in to (else chosen afterwards)
    org_id: uuid.UUID | None = None


class OrgChoice(BaseModel):
    id: str
    name: str
    slug: str


class LoginResponse(BaseModel):
    access_token: str
    token_type: str = 'bearer'
    role: str
    totp_required: bool = False
    org_id: str | None = None
    # Several organisations: choose one with POST /select-org
    org_required: bool = False
    select_token: str | None = None
    orgs: list[OrgChoice] | None = None


class SelectOrgRequest(BaseModel):
    select_token: str = Field(max_length=2048)
    org_id: uuid.UUID


class SwitchOrgRequest(BaseModel):
    org_id: uuid.UUID


class TotpConfirmRequest(BaseModel):
    totp_code: str = Field(max_length=6)


class ChangePasswordRequest(BaseModel):
    current_password: str = Field(max_length=256)
    new_password: str = Field(min_length=12, max_length=256)


# ── Endpoints ─────────────────────────────────────────────────────


SELECT_TOKEN_MINUTES = 5


def login_orgs(db: Session, user_id: uuid.UUID) -> list[uuid.UUID]:
    """Organisations the account may sign in to: its active memberships;
    without MULTI_TENANT only the default organisation."""
    orgs = tenancy.user_org_ids(db, user_id)
    if not settings.multi_tenant:
        default = tenancy.default_org_id(db)
        return [default] if default in orgs else []
    return orgs


def org_choices(orgs: list[uuid.UUID]) -> list[OrgChoice]:
    """Name and slug of each organisation, each read in its own context."""
    out = []
    for org in orgs:
        with SessionLocal() as s:
            tenancy.set_session_org(s, org)
            o = s.get(Organization, org)
            if o is not None:
                out.append(OrgChoice(id=str(o.id), name=o.name, slug=o.slug))
    return out


def issue_session(db: Session, user: User, org: uuid.UUID, request: Request, action: str, auth: str) -> LoginResponse:
    """Audit entry in the organisation, setup lock, JWT bound to the organisation.
    `db` is bound to `org`; commits."""
    access = scope.load_access(db, user, org)
    user.last_login = datetime.now(UTC)
    db.add(AuditLog(actor_id=user.id, action=action, ip_address=request.client.host if request.client else None))
    complete_on_admin_login(db, R_ADMIN in {g.role for g in access.grants if g.scope_type == 'org'})
    db.commit()
    clear_token_after_login(db)
    token, _jti = create_access_token(subject=user.username, claims={'org': str(org), 'auth': auth})
    return LoginResponse(access_token=token, role=access.role, org_id=str(org))


@router.post('/login', response_model=LoginResponse)
def login(body: LoginRequest, request: Request, db: Session = Depends(get_db)):
    user_id = tenancy.user_id_by_name(db, body.username)
    orgs = login_orgs(db, user_id) if user_id else []
    # The users row is readable in an organisation the account belongs to
    org = body.org_id if body.org_id in orgs else (orgs[0] if orgs else None)
    user = None
    if org is not None:
        tenancy.set_session_org(db, org)
        user = db.scalar(select(User).where(User.id == user_id, User.is_active == True))
    # Unknown, inactive and wrong password take the same time: one bcrypt check each
    ok = verify_password(body.password, user.password_hash) if user else verify_no_password(body.password)
    if not ok:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail=_('auth.invalid_credentials'),
        )
    # The password is verified: the account may change its own row (2FA counters, last login)
    tenancy.set_session_user(db, user.id)

    # Check 2FA if enabled
    if user.totp_enabled:
        if not user.totp_secret:
            raise HTTPException(
                status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
                detail=_('auth.totp_misconfigured'),
            )
        if not body.totp_code:
            return LoginResponse(
                access_token='',
                role=scope.load_access(db, user, org).role,
                totp_required=True,
            )

        # Brute-force check before verification
        _check_totp_lockout(db, user)

        totp = pyotp.TOTP(user.totp_secret)
        if not totp.verify(body.totp_code, valid_window=1):
            _record_totp_failure(db, user)
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail=_('auth.totp_invalid'),
            )
        _reset_totp_failures(db, user)

    if body.org_id is not None and body.org_id not in orgs:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail=_('auth.org_forbidden'))
    if body.org_id is None and len(orgs) > 1:
        # Password (and 2FA) are verified: the choice of organisation completes the login
        select_token, _jti = create_access_token(
            subject=user.username, expires_delta=timedelta(minutes=SELECT_TOKEN_MINUTES), claims={'typ': 'org_select'}
        )
        db.commit()
        return LoginResponse(
            access_token='',
            role=scope.load_access(db, user, org).role,
            org_required=True,
            select_token=select_token,
            orgs=org_choices(orgs),
        )
    return issue_session(db, user, org, request, 'login', 'local')


def _revoke(db: Session, jti: str, user_id: uuid.UUID, expires_at: datetime) -> None:
    if not db.scalar(select(RevokedToken).where(RevokedToken.jti == jti)):
        db.add(RevokedToken(jti=jti, user_id=user_id, expires_at=expires_at))


@router.post('/select-org', response_model=LoginResponse)
def select_org(body: SelectOrgRequest, request: Request, db: Session = Depends(get_db)):
    """Second step of a login with several organisations. The select_token is
    used once."""
    claims = decode_token(body.select_token)
    if not claims or claims.get('typ') != 'org_select' or not claims.get('sub') or not claims.get('jti'):
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail=_('auth.token_invalid'))
    if db.scalar(select(RevokedToken).where(RevokedToken.jti == claims['jti'])):
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail=_('auth.token_revoked'))
    user_id = tenancy.user_id_by_name(db, claims['sub'])
    if not user_id or body.org_id not in login_orgs(db, user_id):
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail=_('auth.org_forbidden'))
    tenancy.set_session_org(db, body.org_id)
    user = db.scalar(select(User).where(User.id == user_id, User.is_active == True))
    if not user:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail=_('auth.user_not_found'))
    tenancy.set_session_user(db, user.id)
    _revoke(db, claims['jti'], user.id, datetime.fromtimestamp(claims['exp'], UTC))
    return issue_session(db, user, body.org_id, request, 'login', 'local')


@router.get('/orgs')
def list_orgs(
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
):
    """Organisations the user can switch to (the current one included)."""
    return [o.model_dump() for o in org_choices(login_orgs(db, user.id))]


@router.post('/switch-org', response_model=LoginResponse)
def switch_org(
    body: SwitchOrgRequest,
    request: Request,
    claims: dict = Depends(get_token_claims),
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
):
    """Issue a JWT for another organisation of the same user. A session that
    came from an organisation's identity provider stays in that organisation:
    sign in through the other organisation instead."""
    if body.org_id not in login_orgs(db, user.id):
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail=_('auth.org_forbidden'))
    auth = claims.get('auth', 'local')
    if auth != 'local' and auth != f'sso:{body.org_id}':
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail=_('auth.org_switch_sso'))
    with SessionLocal() as target:
        tenancy.set_session_org(target, body.org_id)
        tenancy.set_session_user(target, user.id)
        member = target.get(User, user.id)
        if member is None or not member.is_active:
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail=_('auth.org_forbidden'))
        session = issue_session(target, member, body.org_id, request, 'org_switched', auth)
    # The token of the previous organisation ends with the switch, like on logout
    _revoke_access_token(db, claims.get('jti'), user.id)
    return session


@router.post('/logout', status_code=status.HTTP_204_NO_CONTENT)
def logout(
    request: Request,
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
):
    """Revoke the current JWT server-side (jti in revoked_tokens)."""
    auth_header = request.headers.get('Authorization', '')
    token = auth_header.removeprefix('Bearer ').strip()
    if token:
        _sub, jti = decode_access_token(token)
        _revoke_access_token(db, jti, user.id)


def _revoke_access_token(db: Session, jti: str | None, user_id) -> None:
    """Put a JWT id on the revocation list (idempotent)."""
    if not jti:
        return
    expires_at = datetime.now(UTC) + timedelta(minutes=settings.access_token_expire_minutes)
    # Ignore duplicate inserts (on repeated logout clicks)
    if not db.scalar(select(RevokedToken).where(RevokedToken.jti == jti)):
        db.add(RevokedToken(jti=jti, user_id=user_id, expires_at=expires_at))
        db.commit()


def local_session_user(
    claims: dict = Depends(get_token_claims),
    user: User = Depends(get_current_user),
) -> User:
    """The user of a session signed in with the Antipastar password. The
    password and the second factor belong to the global account: a session
    from an organisation's identity provider (auth 'sso:<org>') must not
    change them, since the account may also belong to other organisations."""
    if claims.get('auth') != 'local':
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail=_('auth.local_session_required'))
    return user


@router.post('/change-password', status_code=status.HTTP_204_NO_CONTENT)
def change_password(
    body: ChangePasswordRequest,
    request: Request,
    db: Session = Depends(get_db),
    user: User = Depends(local_session_user),
):
    if not verify_password(body.current_password, user.password_hash):
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=_('auth.current_password_wrong'))

    # Revoke the current token (invalid immediately after a password change)
    auth_header = request.headers.get('Authorization', '')
    token = auth_header.removeprefix('Bearer ').strip()
    if token:
        _sub, jti = decode_access_token(token)
        if jti:
            expires_at = datetime.now(UTC) + timedelta(minutes=settings.access_token_expire_minutes)
            existing = db.scalar(select(RevokedToken).where(RevokedToken.jti == jti))
            if not existing:
                db.add(RevokedToken(jti=jti, user_id=user.id, expires_at=expires_at))

    user.password_hash = hash_password(body.new_password)
    db.add(
        AuditLog(
            actor_id=user.id,
            action='change_password',
            ip_address=request.client.host if request.client else None,
        )
    )
    db.commit()


@router.get('/me')
def me(db: Session = Depends(get_db), access: scope.Access = Depends(get_access)):
    """The user, the organisation of the session and the effective permissions
    there (permission → 'org' for the whole organisation or 'scoped' for the
    devices of the user's assignments). empty_scope: no devices at all (viewer
    without devices → empty state). admin_count (org admins only): permanent
    admins of the organisation (last-admin rule), for the "only one admin" warning."""
    user = access.user
    org = db.get(Organization, access.org_id)
    permissions = access.permissions()
    return {
        'username': user.username,
        'email': user.email,
        'role': access.role,
        'roles': sorted({g.role.value for g in access.grants}),
        'totp_enabled': user.totp_enabled,
        'org': {'id': str(org.id), 'name': org.name, 'slug': org.slug},
        'multi_tenant': settings.multi_tenant,
        'permissions': permissions,
        'empty_scope': all(access.scope(p).empty for p in permissions),
        'admin_count': scope.admin_count(db) if access.can('org.admin') else None,
    }


# ── TOTP Setup ────────────────────────────────────────────────────


@router.post('/totp/setup')
def totp_setup(
    db: Session = Depends(get_db),
    user: User = Depends(local_session_user),
):
    """Generate a new TOTP secret and return it."""
    secret = pyotp.random_base32()
    totp = pyotp.TOTP(secret)
    qr_uri = totp.provisioning_uri(name=user.email, issuer_name=PRODUCT_NAME)
    user.totp_secret = secret
    user.totp_enabled = False
    db.commit()
    return {'secret': secret, 'qr_uri': qr_uri, 'qr_image': totp_qr_data_uri(qr_uri)}


@router.post('/totp/confirm')
def totp_confirm(
    body: TotpConfirmRequest,
    db: Session = Depends(get_db),
    user: User = Depends(local_session_user),
):
    """Confirm the TOTP secret with the first code."""
    if not user.totp_secret:
        raise HTTPException(status_code=400, detail=_('auth.totp_no_secret'))
    totp = pyotp.TOTP(user.totp_secret)
    if not totp.verify(body.totp_code, valid_window=1):
        raise HTTPException(status_code=400, detail=_('auth.totp_invalid_code'))
    user.totp_enabled = True
    db.commit()
    return {'totp_enabled': True}

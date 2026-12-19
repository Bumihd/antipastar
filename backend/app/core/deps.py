# app/core/deps.py
# FastAPI dependencies for auth and permissions.
#
# Every auth dependency binds the request's Session to the organisation of
# the caller (app.core.tenancy.set_session_org) before it reads tenant data:
# an API key or personal token to the organisation of its row (found through
# an id lookup), a dashboard JWT to the organisation in its 'org' claim. The
# Session is the one object that sync dependencies and endpoints share, so
# the endpoint sees the organisation whichever thread it runs in.
#
# A request may name the organisation it means in the X-Antipastar-Org header
# (the dashboard sends it); a token of another organisation is then refused.
# The header of the former name, X-Pastegate-Org, is still read when the new
# one is absent; both with different values → 400.
# Permissions: require(<permission>) (app/core/scope.py) instead of role lists.

import uuid
from datetime import UTC, datetime
from typing import Annotated

from fastapi import Depends, HTTPException, Request, Security, status
from fastapi.security import APIKeyHeader, HTTPAuthorizationCredentials, HTTPBearer
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core import ratelimit, scope, tenancy
from app.core.brand import LEGACY_SLUG, PRODUCT_NAME
from app.core.database import get_db
from app.core.i18n import _
from app.core.security import ACCESS_TOKEN_PREFIXES, decode_token, hash_api_key
from app.models.models import AccessToken, ApiKey, Organization, User

ORG_HEADER = f'X-{PRODUCT_NAME}-Org'
# Former name Pastegate, still read for older dashboards and scripts (removed in 0.4)
LEGACY_ORG_HEADER = f'X-{LEGACY_SLUG.capitalize()}-Org'

# ── API key auth (for the extension) ──────────────────────────────

api_key_header = APIKeyHeader(name='X-API-Key', auto_error=False)


def get_api_key(
    key: Annotated[str | None, Security(api_key_header)],
    db: Session = Depends(get_db),
) -> ApiKey:
    if not key:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail=_('auth.api_key_missing'))

    found = tenancy.api_key_org(db, hash_api_key(key))
    if not found:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail=_('auth.api_key_invalid'))
    key_id, org_id = found
    tenancy.set_session_org(db, org_id)
    api_key = db.get(ApiKey, key_id)
    if not api_key or not api_key.is_active:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail=_('auth.api_key_invalid'))

    # update last_used
    api_key.last_used = datetime.now(UTC)
    db.commit()

    return api_key


# ── JWT auth (for the dashboard) ──────────────────────────────────

bearer = HTTPBearer(auto_error=False)


def _unauthorized(key: str) -> HTTPException:
    return HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail=_(key))


def _same_org(a: str, b: str) -> bool:
    try:
        return uuid.UUID(a) == uuid.UUID(b)
    except ValueError:
        return a.strip() == b.strip()


def requested_org(request: Request | None) -> str | None:
    """The organisation the request names: ORG_HEADER, else the legacy
    header. Both present with different values → 400."""
    if request is None:
        return None
    wanted = request.headers.get(ORG_HEADER)
    legacy = request.headers.get(LEGACY_ORG_HEADER)
    if wanted and legacy and not _same_org(wanted, legacy):
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=_('auth.org_header_conflict'))
    return wanted or legacy


def bind_org(db: Session, request: Request | None, org) -> uuid.UUID:
    """Bind the session to the caller's organisation. Refused when the request
    names another organisation, or the organisation is not active."""
    try:
        org = uuid.UUID(str(org))
    except ValueError:
        raise _unauthorized('auth.token_invalid') from None
    wanted = requested_org(request)
    if wanted:
        try:
            if uuid.UUID(wanted) != org:
                raise _unauthorized('auth.org_mismatch')
        except ValueError:
            raise _unauthorized('auth.org_mismatch') from None
    tenancy.set_session_org(db, org)
    organization = db.get(Organization, org)
    if organization is None or organization.status != 'active':
        raise _unauthorized('auth.org_inactive')
    return org


def get_token_claims(
    credentials: Annotated[HTTPAuthorizationCredentials | None, Depends(bearer)],
) -> dict:
    """Claims of the dashboard JWT (type access, with an organisation)."""
    if not credentials:
        raise _unauthorized('auth.not_authenticated')
    claims = decode_token(credentials.credentials)
    # Tokens from before 0.3 have no organisation: sign in again
    if not claims or not claims.get('sub') or claims.get('typ', 'access') != 'access' or not claims.get('org'):
        raise _unauthorized('auth.token_invalid')
    return claims


def get_current_user(
    request: Request,
    credentials: Annotated[HTTPAuthorizationCredentials | None, Depends(bearer)],
    db: Session = Depends(get_db),
) -> User:
    claims = get_token_claims(credentials)

    # Revocation check
    from app.models.models import RevokedToken

    if jti := claims.get('jti'):
        revoked = db.scalar(select(RevokedToken).where(RevokedToken.jti == jti))
        if revoked:
            raise _unauthorized('auth.token_revoked')

    bind_org(db, request, claims['org'])
    # Readable only while the user is a member of the organisation
    user = db.scalar(select(User).where(User.username == claims['sub'], User.is_active == True))
    if not user:
        raise _unauthorized('auth.user_not_found')
    tenancy.set_session_user(db, user.id)
    return user


# ── Reporting API: personal token OR dashboard JWT ────────────────
# Personal tokens (apr_…, before the rename pgr_…) are only valid here – get_current_user rejects them
# because they are not JWTs. So a token can only read what /data/* returns.
# A token belongs to the organisation it was created in.

_DATA_MAX, _DATA_WINDOW = 120, 60


def get_data_user(
    request: Request,
    credentials: Annotated[HTTPAuthorizationCredentials | None, Depends(bearer)],
    db: Session = Depends(get_db),
) -> User:
    if not credentials or not credentials.credentials.startswith(ACCESS_TOKEN_PREFIXES):
        return get_current_user(request, credentials, db)

    now = datetime.now(UTC)
    found = tenancy.access_token_org(db, hash_api_key(credentials.credentials))
    if not found:
        raise _unauthorized('auth.token_invalid')
    token_id, org_id = found
    bind_org(db, request, org_id)
    token = db.get(AccessToken, token_id)
    # token.user is None once the user is no member of the organisation any more
    if (
        not token
        or not token.is_active
        or (token.expires_at and token.expires_at <= now)
        or token.user is None
        or not token.user.is_active
    ):
        raise _unauthorized('auth.token_invalid')

    if ratelimit.hit(db, f'data:{token.id}', _DATA_MAX, _DATA_WINDOW):
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail=_('data.rate_limited'),
            headers={'Retry-After': str(_DATA_WINDOW)},
        )
    token.last_used = now
    db.commit()
    return token.user


# ── Permissions ───────────────────────────────────────────────────


def get_access(user: User = Depends(get_current_user), db: Session = Depends(get_db)) -> scope.Access:
    return scope.load_access(db, user, tenancy.session_org(db))


def get_data_access(user: User = Depends(get_data_user), db: Session = Depends(get_db)) -> scope.Access:
    return scope.load_access(db, user, tenancy.session_org(db))


def require(permission: str, data: bool = False):
    """Dependency factory: the caller has `permission` in the current
    organisation (data=True: personal token or dashboard JWT). Returns the
    caller's Access; access.scope(permission) gives the devices it reaches."""
    if permission not in scope.PERMISSIONS:
        raise ValueError(f'unknown permission {permission}')

    def _check(access: scope.Access = Depends(get_data_access if data else get_access)) -> scope.Access:
        if not access.can(permission):
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail=_('auth.forbidden_permission'))
        return access

    _check.permission = permission  # read by the role/scope matrix test
    return _check


def require_user(permission: str):
    """As require(), for an organisation-wide permission: returns the User."""
    check = require(permission)

    def _user(access: scope.Access = Depends(check)) -> User:
        return access.user

    _user.permission = permission
    return _user

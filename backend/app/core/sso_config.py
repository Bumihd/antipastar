# app/core/sso_config.py
# SSO settings per organisation (ADR-0001 §2, decision D5).
#
# They live in org_settings (0017_auth); secrets only as secretbox blobs
# (INTEGRATIONS_KEY). The default organisation falls back to .env for every
# value it does not set itself: 0017_auth copied the non-secret .env values
# once, the secrets (AZURE_CLIENT_SECRET, LDAP_BIND_PASSWORD) stay in .env
# until an admin stores them in the dashboard. Other organisations use their
# own values only.
#
# A .env secret belongs to the .env endpoint: the default organisation uses
# AZURE_CLIENT_SECRET only while its tenant and client id are the .env values,
# and LDAP_BIND_PASSWORD only while its LDAP host, port (and with it TLS) and
# bind DN are the .env values. Otherwise the secret must be stored for the
# organisation; an admin who points the provider elsewhere never sends the
# .env secret there.

import uuid
from dataclasses import dataclass

from sqlalchemy.orm import Session

from app.core import secretbox, tenancy
from app.core.config import get_settings
from app.models.models import OrgSettings

# field → .env setting of the fallback
FIELDS = {
    'azure_tenant_id': 'azure_tenant_id',
    'azure_client_id': 'azure_client_id',
    'ldap_host': 'ldap_host',
    'ldap_port': 'ldap_port',
    'ldap_base_dn': 'ldap_base_dn',
    'ldap_bind_dn': 'ldap_bind_dn',
    'ldap_user_attr': 'ldap_user_attr',
}
SECRETS = {'azure_client_secret': 'azure_client_secret', 'ldap_bind_password': 'ldap_bind_password'}
# secret → the fields it is bound to: the .env secret applies only while these
# equal their .env values, and a change of one of them clears a stored secret
SECRET_BINDING = {
    'azure_client_secret': ('azure_tenant_id', 'azure_client_id'),
    'ldap_bind_password': ('ldap_host', 'ldap_port', 'ldap_bind_dn'),
}


def _aad(org: uuid.UUID, name: str) -> str:
    return f'sso:{org}:{name}'


@dataclass
class SsoConfig:
    azure_tenant_id: str = ''
    azure_client_id: str = ''
    azure_client_secret: str = ''
    ldap_host: str = ''
    ldap_port: int = 636
    ldap_base_dn: str = ''
    ldap_bind_dn: str = ''
    ldap_bind_password: str = ''
    ldap_user_attr: str = 'sAMAccountName'


def org_row(db: Session) -> OrgSettings | None:
    """The settings row of the session's organisation."""
    return db.get(OrgSettings, tenancy.session_org(db))


def fallback(db: Session):
    """The .env settings for the default organisation, None for any other."""
    return get_settings() if tenancy.session_org(db) == tenancy.default_org_id(db) else None


def fields(row: OrgSettings | None, env) -> SsoConfig:
    """The non-secret values in force: the row's, else (env given) the .env value."""
    config = SsoConfig()
    for name, setting in FIELDS.items():
        value = getattr(row, f'sso_{name}', None) if row is not None else None
        if value in (None, '') and env is not None:
            value = getattr(env, setting)
        if value not in (None, ''):
            setattr(config, name, value)
    return config


def env_secret_applies(config: SsoConfig, env, name: str) -> bool:
    """The .env secret `name` may be used: the fields it is bound to are the .env values."""
    if env is None:
        return False
    return all(str(getattr(config, f)) == str(getattr(env, FIELDS[f])) for f in SECRET_BINDING[name])


def load(db: Session) -> SsoConfig:
    """SSO settings of the organisation `db` is bound to."""
    org = tenancy.session_org(db)
    row = org_row(db)
    env = fallback(db)
    config = fields(row, env)
    for name, setting in SECRETS.items():
        blob = getattr(row, f'sso_{name}_enc', None) if row is not None else None
        value = secretbox.decrypt(blob, _aad(org, name)) if blob else ''
        if not value and env_secret_applies(config, env, name):
            value = getattr(env, setting)
        setattr(config, name, value or '')
    return config


def set_secret(row: OrgSettings, name: str, value: str | None) -> None:
    """Store (or with None remove) a secret of the row's organisation."""
    setattr(row, f'sso_{name}_enc', secretbox.encrypt(value, _aad(row.org_id, name)) if value else None)

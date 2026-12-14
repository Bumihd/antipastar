# app/core/config.py
# All configuration values come from environment variables or the .env file.
# Never hardcode secrets in the source code.

import re
from functools import lru_cache

from pydantic import Field, field_validator, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

_AES_KEY_RE = re.compile(r'^[0-9a-fA-F]{64}$')


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file='.env',
        env_file_encoding='utf-8',
        case_sensitive=False,
    )

    # Database
    database_url: str = 'postgresql+psycopg2://pastegate:changeme@localhost:5432/pastegate'

    @field_validator('database_url')
    @classmethod
    def _explicit_driver(cls, url: str) -> str:
        # SQLAlchemy 2.1 maps a plain postgresql:// URL to psycopg 3. Installations
        # write postgresql:// into .env and use psycopg2: name the driver explicitly.
        for prefix in ('postgresql://', 'postgres://'):
            if url.startswith(prefix):
                return 'postgresql+psycopg2://' + url[len(prefix) :]
        return url

    # Security
    secret_key: str = 'CHANGE_THIS_IN_PRODUCTION'
    hmac_salt: str = 'CHANGE_THIS_IN_PRODUCTION'  # Used for the device hash
    algorithm: str = 'HS256'
    access_token_expire_minutes: int = 60

    # Server
    host: str = '127.0.0.1'
    port: int = 8000
    debug: bool = False
    # Evaluated by uvicorn itself (proxy headers); only declared here so the
    # variable is allowed in .env.
    forwarded_allow_ips: str = '127.0.0.1'

    # Public server URL (for the extension builder)
    server_url: str = 'https://pastegate.example.com'

    # Azure SSO (OIDC)
    azure_tenant_id: str = ''
    azure_client_id: str = ''
    azure_client_secret: str = ''

    # LDAP / Active Directory
    ldap_host: str = ''
    ldap_port: int = 636
    ldap_base_dn: str = ''
    ldap_bind_dn: str = ''
    ldap_bind_password: str = ''
    ldap_user_attr: str = 'sAMAccountName'

    # Event retention (days)
    event_retention_days: int = 90
    # Devices without a report for X days are deleted with all their data (0 = off)
    device_retention_days: int = 30
    # New devices one API key may register per hour. A deploy key is shared by all
    # devices of an organization; this caps a flood of made-up device IDs with a
    # leaked key. Known devices are never limited by it.
    ingest_new_devices_per_key_hour: int = Field(default=100, ge=1)

    # Time budget (ms) per sample string for the ReDoS check of custom regex rules.
    # The upper bound keeps the per-sample abort (2x budget) inside the hard limit
    # of the check process (REGEX_CHECK_TIMEOUT_S in app/core/custom_rules.py).
    custom_regex_budget_ms: int = Field(default=100, ge=10, le=1000)

    # Default language as long as nothing is set in app_settings
    default_lang: str = 'en'

    # Encrypts the secrets of SIEM integrations (AES-256-GCM, 64 hex characters).
    # Independent of SECRET_KEY/HMAC_SALT so it can be rotated on its own: the old
    # key goes to INTEGRATIONS_KEY_PREVIOUS (decrypt only) until everything is
    # re-encrypted. Empty = integrations cannot store secrets.
    integrations_key: str = ''
    integrations_key_previous: str = ''

    # SIEM delivery (app/siem/worker.py). The worker runs in every uvicorn process.
    siem_worker_enabled: bool = True
    siem_max_retry_hours: int = 24  # undelivered for longer → dead
    siem_delivered_retention_hours: int = 24  # delivered rows are kept this long
    siem_dead_retention_days: int = 7  # dead rows stay visible this long
    siem_max_backlog: int = 500_000  # pending rows per destination; oldest dropped
    # Directory of the 'file' destination (systemd LogsDirectory=pastegate)
    siem_file_dir: str = '/var/log/pastegate'

    @field_validator('integrations_key', 'integrations_key_previous')
    @classmethod
    def _aes_key(cls, v: str, info) -> str:
        v = v.strip()
        if v and not _AES_KEY_RE.match(v):
            raise ValueError(
                f'{info.field_name.upper()} must be 64 hex characters (generate with: openssl rand -hex 32)'
            )
        return v.lower()

    @model_validator(mode='after')
    def _independent_keys(self):
        key = self.integrations_key
        if key and key in (self.secret_key.lower(), self.hmac_salt.lower()):
            raise ValueError('INTEGRATIONS_KEY must not reuse SECRET_KEY or HMAC_SALT')
        if key and key == self.integrations_key_previous:
            raise ValueError('INTEGRATIONS_KEY_PREVIOUS must differ from INTEGRATIONS_KEY')
        return self


_DEFAULT_SECRET = 'CHANGE_THIS_IN_PRODUCTION'


@lru_cache
def get_settings() -> Settings:
    s = Settings()
    using_defaults = s.secret_key == _DEFAULT_SECRET or s.hmac_salt == _DEFAULT_SECRET
    if using_defaults:
        if not s.debug:
            # In production a default secret/salt is a security failure
            # (predictable JWT signatures / device hashes) – abort hard.
            raise RuntimeError(
                'SECRET_KEY/HMAC_SALT are set to default values. This is not allowed '
                'in production (DEBUG=false) - set both in .env '
                '(64 random hex characters each).'
            )
        import warnings

        warnings.warn(
            'SECRET_KEY/HMAC_SALT use default values - only acceptable for development (DEBUG=true).',
            RuntimeWarning,
            stacklevel=2,
        )
    return s

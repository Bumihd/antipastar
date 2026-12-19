# app/cli.py
# Operational commands for the server (requires access to .env + DB).
#
#   python -m app.cli reset-password <username> [--disable-2fa]
#   python -m app.cli cleanup [--dry-run]
#   python -m app.cli migrate          (schema to head as the owner; installer)
#   python -m app.cli check-db         (application login and schema; JSON, exit 0 = ok)
#   python -m app.cli rotate-integrations-key [--dry-run]
#   python -m app.cli rotate-org-key <organisation id or slug>
#
# For emergencies when no admin can log in anymore. The password is prompted
# interactively and hidden, never passed as an argument.
#
# Commands that touch tenant data work per organisation (one transaction each).

import argparse
import getpass
import json
import logging
import sys

from sqlalchemy import func, select

from app.core import keys, retention, secretbox, tenancy
from app.core.brand import PRODUCT_SLUG
from app.core.config import get_settings
from app.core.database import SessionLocal
from app.core.security import hash_password
from app.models.models import AuditLog, Organization, SiemIntegration, User
from app.siem import credentials

MIN_PASSWORD_LENGTH = 12


def reset_password(username: str, disable_2fa: bool) -> int:
    with SessionLocal() as db:
        # users is readable in an organisation of the account (0017_auth),
        # also a suspended one; the reset acts for the account itself (its
        # row may belong to several organisations)
        user_id = tenancy.user_id_by_name(db, username)
        orgs = tenancy.user_all_org_ids(db, user_id) if user_id else []
        if orgs:
            tenancy.set_session_org(db, orgs[0])
            tenancy.set_session_user(db, user_id)
        user = db.get(User, user_id) if orgs else None
        if not user:
            print(f'User "{username}" not found.', file=sys.stderr)
            return 1

        password = getpass.getpass('New password: ')
        if len(password) < MIN_PASSWORD_LENGTH:
            print(f'Password must be at least {MIN_PASSWORD_LENGTH} characters.', file=sys.stderr)
            return 1
        if getpass.getpass('Repeat new password: ') != password:
            print('Passwords do not match.', file=sys.stderr)
            return 1

        user.password_hash = hash_password(password)
        user.is_active = True
        user.totp_failed_attempts = 0
        user.totp_locked_until = None
        if disable_2fa:
            user.totp_enabled = False
            user.totp_secret = None
        db.add(AuditLog(actor_id=user.id, action='password_reset_cli', reason='2fa_disabled' if disable_2fa else None))
        db.commit()

    print(f'Password for "{username}" has been reset.' + (' 2FA disabled.' if disable_2fa else ''))
    return 0


def cleanup(dry_run: bool) -> int:
    """Run the cleanup now (otherwise runs automatically at startup and every 6 h)."""
    days = get_settings().device_retention_days
    if dry_run:
        if days <= 0:
            print('DEVICE_RETENTION_DAYS=0 – device cleanup disabled.')
            return 0
        n = sum(
            db.scalar(select(func.count()).select_from(retention.stale_devices(days).subquery()))
            for _org, db in tenancy.org_sessions(SessionLocal)
        )
        print(f'{n} device(s) without contact for more than {days} days would be deleted.')
        return 0
    result = retention.run_cleanup(SessionLocal)
    if result is None:
        print('Another cleanup is running – try again later.', file=sys.stderr)
        return 1
    print(
        f'Deleted: {result["devices"]} device(s), {result["events"]} event(s) past retention, '
        f'{result["revoked_tokens"]} expired token revocation(s), '
        f'{result["org_keys"]} retired data key version(s).'
    )
    return 0


def migrate(url_stdin: bool = False) -> int:
    """Bring the schema to head, then give every organisation without one its
    data key (needs DATA_KEK; checked before anything is changed). An unstamped schema (older container installation)
    is first stamped at the revision it matches. With url_stdin the owner login is
    the first line of stdin (the installer's way: never in argv or the environment)."""
    from app.core import migrations

    if url_stdin:
        url = sys.stdin.readline().rstrip('\r\n')
        if not url:
            print('No owner login on stdin.', file=sys.stderr)
            return 2
        migrations.use_migration_url(url)

    # Log lines of the revisions themselves (e.g. 0016_rls: no grants needed)
    mlog = logging.getLogger(f'{PRODUCT_SLUG}.migrations')
    if not mlog.handlers:
        handler = logging.StreamHandler(sys.stderr)
        handler.setFormatter(logging.Formatter('%(message)s'))
        mlog.addHandler(handler)
        mlog.setLevel(logging.INFO)
    try:
        adopted, before, created = migrations.migrate()
    except keys.KeyStoreError as exc:
        print(f'{exc} Nothing was changed.', file=sys.stderr)
        return 1
    if adopted:
        print(f'Unstamped schema detected, stamped as {adopted}.')
    head = migrations.head_revision()
    print(f'Schema: {before or "empty"} -> {head}' if before != head else f'Schema up to date ({head}).')
    print(f'Data keys created for {len(created)} organisation(s).' if created else 'Data keys present.')
    return 0


def check_db() -> int:
    """Check the application login (DATABASE_URL) and the schema. Prints one
    JSON object; exit 0 only when everything is right."""
    from app.core import dbcheck
    from app.core.database import engine

    report = dbcheck.check(engine)
    print(json.dumps(report, sort_keys=True))
    return 0 if report['ok'] else 1


def rotate_integrations_key(dry_run: bool) -> int:
    """Re-encrypt integration secrets that still use INTEGRATIONS_KEY_PREVIOUS.

    Rotation: move the old key to INTEGRATIONS_KEY_PREVIOUS, set a new
    INTEGRATIONS_KEY, restart, run this command, then remove the previous key.
    Pass 1 checks every secret of every organisation: if one opens with neither
    key, nothing is written. Pass 2 commits per organisation; if it stops
    half-way, the organisations before are re-encrypted and the rest is not –
    nothing is lost, both keys still open every secret, and running the
    command again finishes the rest."""
    if not secretbox.is_configured():
        print('INTEGRATIONS_KEY is not set.', file=sys.stderr)
        return 1
    # Pass 1 checks every organisation before anything is written
    changed, failed = 0, []
    for _org, db in tenancy.org_sessions(SessionLocal):
        for integration in db.scalars(select(SiemIntegration).order_by(SiemIntegration.name)).all():
            try:
                changed += credentials.rotate(integration)
            except secretbox.SecretBoxError:
                failed.append(integration.name)
        db.rollback()
    if failed:
        print(
            'Secrets of these integrations open with neither INTEGRATIONS_KEY nor '
            f'INTEGRATIONS_KEY_PREVIOUS: {", ".join(failed)}. Nothing was changed.',
            file=sys.stderr,
        )
        return 1
    if dry_run:
        print(f'{changed} secret(s) would be re-encrypted.')
        return 0

    # Pass 2 writes, one transaction (and audit entry) per organisation
    changed, done, org = 0, 0, None
    try:
        for org, db in tenancy.org_sessions(SessionLocal):  # noqa: B007 (org: error message)
            integrations = db.scalars(select(SiemIntegration).order_by(SiemIntegration.name).with_for_update()).all()
            org_changed = sum(credentials.rotate(integration) for integration in integrations)
            db.add(
                AuditLog(actor_kind='system', action='siem_key_rotated', reason=f'{org_changed} secret(s) re-encrypted')
            )
            db.commit()
            changed += org_changed
            done += 1
    except Exception as exc:
        print(
            f'Re-encryption stopped ({type(exc).__name__}) at organisation {org}. '
            f'{changed} secret(s) of {done} organisation(s) were re-encrypted and saved; the secrets of '
            'the other organisations were not changed. Both keys still open every secret: keep '
            'INTEGRATIONS_KEY_PREVIOUS in .env and run this command again.',
            file=sys.stderr,
        )
        return 1

    print(
        f'{changed} secret(s) re-encrypted.'
        + (
            ' INTEGRATIONS_KEY_PREVIOUS can now be removed from .env (restart afterwards).'
            if get_settings().integrations_key_previous
            else ''
        )
    )
    return 0


def _find_org(ref: str):
    """Id of the organisation with this id or slug, whatever its status (a
    suspended organisation's key can be rotated too). None: not found."""
    with SessionLocal() as db:
        orgs = tenancy.all_org_ids(db)
    for org in orgs:
        with SessionLocal() as db:
            tenancy.set_session_org(db, org)
            row = db.get(Organization, org)
            if row is not None and ref in (str(row.id), row.slug):
                return row.id
    return None


def rotate_org_key(ref: str) -> int:
    """New version of the organisation's identity key, then re-encryption of
    the device identities in batches. Resumable: if it stops (or some
    identities do not open), the old version stays usable and running the
    command again finishes the same rotation instead of starting a new one.

    Only the identity key rotates. The device hash key (hmac subkey) cannot:
    the raw device UUID is never stored, so a new key would make every device
    a new one (its events, labels and viewer assignments would no longer be
    found when it reports again)."""
    try:
        keys.provider()
    except keys.KeyStoreError as exc:
        print(str(exc), file=sys.stderr)
        return 1
    org = _find_org(ref)
    if org is None:
        print(f'No organisation with id or slug "{ref}".', file=sys.stderr)
        return 1
    try:
        result = keys.rotate_org_key(SessionLocal, org)
    except keys.KeyStoreError as exc:
        print(str(exc), file=sys.stderr)
        return 1
    except Exception as exc:
        print(
            f'Re-encryption stopped ({type(exc).__name__}). The identities re-encrypted so far are saved; '
            'every identity still opens. Run this command again to finish the rotation.',
            file=sys.stderr,
        )
        return 1
    what = 'Rotation to' if result.started else 'Resumed rotation to'
    print(f'{what} key version {result.version}: {result.reencrypted} identities re-encrypted.')
    if result.failed:
        print(
            f'{result.failed} identities open with no key version and were left as they are; '
            'the older versions stay active. Run the command again after checking them.',
            file=sys.stderr,
        )
        return 1
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog='python -m app.cli')
    sub = parser.add_subparsers(dest='command', required=True)
    p = sub.add_parser('reset-password', help='Reset a user password (interactive)')
    p.add_argument('username')
    p.add_argument('--disable-2fa', action='store_true', help='also remove the TOTP secret')
    c = sub.add_parser('cleanup', help='Run the retention cleanup now')
    c.add_argument('--dry-run', action='store_true', help='only count stale devices')
    m = sub.add_parser('migrate', help='Bring the database schema to the latest revision')
    m.add_argument('--url-stdin', action='store_true', help='read the owner login from the first line of stdin')
    sub.add_parser('check-db', help='Check the database login and schema (JSON, exit 0 = ok)')
    r = sub.add_parser(
        'rotate-integrations-key', help='Re-encrypt integration secrets with the current INTEGRATIONS_KEY'
    )
    r.add_argument('--dry-run', action='store_true', help='only count, write nothing')
    k = sub.add_parser(
        'rotate-org-key', help='New identity key version of an organisation, re-encrypt its identities (resumable)'
    )
    k.add_argument('org', help='organisation id or slug (the default organisation: default)')
    args = parser.parse_args(argv)

    if args.command == 'reset-password':
        return reset_password(args.username, args.disable_2fa)
    if args.command == 'cleanup':
        return cleanup(args.dry_run)
    if args.command == 'migrate':
        return migrate(args.url_stdin)
    if args.command == 'check-db':
        return check_db()
    if args.command == 'rotate-integrations-key':
        return rotate_integrations_key(args.dry_run)
    if args.command == 'rotate-org-key':
        return rotate_org_key(args.org)
    return 2


if __name__ == '__main__':
    sys.exit(main())

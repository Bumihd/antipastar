# app/main.py

import asyncio
import os as _os
import time
from contextlib import asynccontextmanager

from fastapi import FastAPI, Request, status
from fastapi.concurrency import run_in_threadpool
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from sqlalchemy.exc import OperationalError, SQLAlchemyError

import app.siem.transports  # noqa: F401  (registers the transports with the worker)
from app import __version__
from app.api import admin, auth, config, custom_rules, data, events, meta, setup, siem, sso
from app.core import dbcheck, keys, ratelimit, retention, tenancy
from app.core.brand import PRODUCT_NAME, PRODUCT_SLUG
from app.core.config import get_settings
from app.core.database import SessionLocal, engine
from app.core.i18n import _, parse_accept_language, request_lang, translate
from app.core.logging import configure_logging, new_request_id, request_id_var
from app.siem import worker as siem_worker

settings = get_settings()

# ── Login rate limit (per client IP, shared across all workers) ───
RATE_LIMIT_WINDOW = 60
RATE_LIMIT_MAX = 10


# ── Cleanup / data minimisation ───────────────────────────────────
# At startup and every 6 h afterwards (see app/core/retention.py).


def run_startup_cleanup() -> dict | None:
    return retention.run_cleanup(SessionLocal)


async def _cleanup_loop(log) -> None:
    while True:
        await asyncio.sleep(retention.INTERVAL_SECONDS)
        try:
            await run_in_threadpool(run_startup_cleanup)
        except Exception:
            log.warning('Cleanup failed – will retry later.', extra={'event': 'cleanup_failed'})


# ── SIEM delivery ─────────────────────────────────────────────────
# Every uvicorn process runs one worker; SKIP LOCKED + leases keep them apart
# (see app/siem/worker.py). Busy: next pass at once; idle: short pause.


async def _siem_loop(log) -> None:
    worker = siem_worker.Worker()
    try:
        while True:
            try:
                handled = await run_in_threadpool(worker.run_once)
            except Exception:
                log.warning('SIEM worker pass failed – retrying.', exc_info=True, extra={'event': 'siem_worker_failed'})
                handled = 0
            await asyncio.sleep(0 if handled else siem_worker.IDLE_SECONDS)
    finally:
        worker.close()


# ── Database login and schema check (app/core/dbcheck.py) ─────────
DB_CHECK_WAIT_SECONDS = 30


def check_database(log) -> None:
    deadline = time.monotonic() + DB_CHECK_WAIT_SECONDS
    while True:
        try:
            report = dbcheck.check(engine)
            break
        except OperationalError:
            if time.monotonic() >= deadline:
                if settings.debug:
                    log.warning('Database check failed: database not reachable.', extra={'event': 'db_check_failed'})
                    return
                raise
            time.sleep(2)
    if report['ok']:
        return
    message = (
        'Database check failed: ' + '; '.join(report['problems']) + ' – run "python -m app.cli check-db". '
        'DATABASE_URL must be the application login (not the owner), and the schema must be '
        'migrated with "python -m app.cli migrate".'
    )
    extra = {'event': 'db_check_failed', **{k: v for k, v in report.items() if k != 'ok'}}
    if settings.debug:
        log.warning(message, extra=extra)
        return
    log.error(message, extra=extra)
    raise RuntimeError(message)


# ── Data keys (app/core/keys.py) ──────────────────────────────────
# DATA_KEK must be set and valid, and every active organisation must have a
# data key it opens. Also with DEBUG: without them no device can be hashed
# and no identity opened. Only an unreachable database is tolerated in DEBUG
# (as in check_database).


def check_keys(log) -> None:
    try:
        problems = keys.check_org_keys(SessionLocal)
    except keys.KeyStoreError as exc:
        problems = [str(exc)]
    except OperationalError:
        if settings.debug:
            log.warning('Data key check failed: database not reachable.', extra={'event': 'key_check_failed'})
            return
        raise
    if not problems:
        return
    message = (
        'Data key check failed: ' + '; '.join(problems) + ' – DATA_KEK in .env must be the key the data keys '
        'were created with, and "python -m app.cli migrate" must have run.'
    )
    log.error(message, extra={'event': 'key_check_failed'})
    raise RuntimeError(message)


@asynccontextmanager
async def lifespan(app: FastAPI):
    configure_logging(debug=settings.debug)
    import logging

    log = logging.getLogger(PRODUCT_SLUG)
    log.info('startup', extra={'event': 'startup', 'version': app.version})

    # The schema comes from Alembic only (app.cli migrate / alembic upgrade head,
    # run by the installer before the app starts), never from create_all() here.
    # The app refuses to start on an outdated schema or a login that could
    # bypass row-level security (DEBUG: warning only).
    check_database(log)
    # Before anything writes (cleanup, SIEM worker)
    check_keys(log)
    try:
        run_startup_cleanup()
    except Exception:
        log.warning('Startup cleanup failed – ignored.', extra={'event': 'startup_cleanup_failed'})
    cleanup_task = asyncio.create_task(_cleanup_loop(log))
    siem_task = asyncio.create_task(_siem_loop(log)) if settings.siem_worker_enabled else None
    yield
    cleanup_task.cancel()
    if siem_task:
        siem_task.cancel()
    log.info('shutdown', extra={'event': 'shutdown'})


app = FastAPI(
    title=f'{PRODUCT_NAME} API',
    version=__version__,
    docs_url='/api/docs' if settings.debug else None,
    redoc_url=None,
    lifespan=lifespan,
)

# ── CORS ──────────────────────────────────────────────────────────
# Dashboard origin explicitly; extensions go through allow_origin_regex (not via
# wildcard literals in allow_origins – Starlette ignores those).
# If no server_url is set (default/dev), '*' remains as a fallback.
allowed_origins = [settings.server_url] if settings.server_url else ['*']

app.add_middleware(
    CORSMiddleware,
    allow_origins=allowed_origins,
    allow_origin_regex=r'^(chrome-extension|moz-extension)://.*$',
    allow_methods=['GET', 'POST', 'PUT', 'DELETE', 'PATCH'],
    allow_headers=['Authorization', 'Content-Type', 'X-API-Key', 'Accept-Language'],
)

# ── Exception handlers ────────────────────────────────────────────
# Language taken directly from the header: the generic 500 handler runs outside the
# middleware chain, where request_lang has already been reset.


def _req_lang(request: Request) -> str:
    return parse_accept_language(request.headers.get('accept-language'))


@app.exception_handler(OperationalError)
async def db_operational_error(request: Request, exc: OperationalError):
    return JSONResponse(
        status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
        content={'detail': translate('errors.db_unavailable', _req_lang(request))},
    )


@app.exception_handler(SQLAlchemyError)
async def db_error(request: Request, exc: SQLAlchemyError):
    return JSONResponse(
        status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
        content={'detail': translate('errors.db_internal', _req_lang(request))},
    )


@app.exception_handler(Exception)
async def generic_error(request: Request, exc: Exception):
    if settings.debug:
        raise exc
    return JSONResponse(
        status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
        content={'detail': translate('errors.internal', _req_lang(request))},
    )


# ── Request ID middleware ─────────────────────────────────────────


@app.middleware('http')
async def request_id_middleware(request: Request, call_next):
    """Set a request ID per request and write it to the response headers.
    If the client sends an X-Request-ID header, that value is used."""
    rid = request.headers.get('X-Request-ID') or new_request_id()
    token = request_id_var.set(rid)
    try:
        import logging
        import time

        start = time.monotonic()
        response = await call_next(request)
        duration_ms = round((time.monotonic() - start) * 1000, 1)

        # Access log only for API endpoints, not for static assets
        if request.url.path.startswith('/api/'):
            logging.getLogger(f'{PRODUCT_SLUG}.access').info(
                f'{request.method} {request.url.path} {response.status_code}',
                extra={
                    'event': 'http_request',
                    'method': request.method,
                    'path': request.url.path,
                    'status': response.status_code,
                    'duration_ms': duration_ms,
                    'client_ip': request.client.host if request.client else None,
                },
            )

        response.headers['X-Request-ID'] = rid
        return response
    finally:
        request_id_var.reset(token)


# ── Rate limiting middleware ──────────────────────────────────────


def _login_rate_limited(ip: str) -> bool:
    with SessionLocal() as db:
        return ratelimit.hit(db, f'login:{ip}', RATE_LIMIT_MAX, RATE_LIMIT_WINDOW)


# Setup: only failed token checks (401) count. Once an IP has RATE_LIMIT_MAX
# failures in the window, every setup POST is rejected – also with the correct
# token, otherwise 429 vs. 200 would still tell a guesser which token is right.
# GET /setup/status is never limited (the dashboard calls it on every page load).


def _setup_failures(ip: str) -> int:
    with SessionLocal() as db:
        return ratelimit.count(db, f'setup:{ip}', RATE_LIMIT_WINDOW)


def _record_setup_failure(ip: str) -> None:
    with SessionLocal() as db:
        ratelimit.hit(db, f'setup:{ip}', RATE_LIMIT_MAX, RATE_LIMIT_WINDOW)


def _too_many(message: str) -> JSONResponse:
    return JSONResponse(
        status_code=status.HTTP_429_TOO_MANY_REQUESTS,
        content={'detail': _(message, seconds=RATE_LIMIT_WINDOW)},
        headers={'Retry-After': str(RATE_LIMIT_WINDOW)},
    )


@app.middleware('http')
async def rate_limit_middleware(request: Request, call_next):
    path = request.url.path
    ip = request.client.host if request.client else 'unknown'

    if path in ('/api/v1/auth/login', '/api/v1/auth/select-org', '/api/v1/auth/ldap/login'):
        try:
            limited = await run_in_threadpool(_login_rate_limited, ip)
        except SQLAlchemyError:
            # DB down → login fails anyway; do not additionally block with a 500
            limited = False
        if limited:
            return _too_many('auth.too_many_login_attempts')

    elif path.startswith('/api/v1/setup/') and request.method == 'POST':
        try:
            limited = await run_in_threadpool(_setup_failures, ip) >= RATE_LIMIT_MAX
        except SQLAlchemyError:
            limited = False
        if limited:
            return _too_many('setup.too_many_attempts')
        response = await call_next(request)
        if response.status_code == status.HTTP_401_UNAUTHORIZED:
            try:
                await run_in_threadpool(_record_setup_failure, ip)
            except SQLAlchemyError:
                pass
        return response

    return await call_next(request)


# ── Language middleware ───────────────────────────────────────────
# Registered last = outermost middleware → also applies to the 429 above.


@app.middleware('http')
async def language_middleware(request: Request, call_next):
    lang = parse_accept_language(request.headers.get('accept-language'))
    token = request_lang.set(lang)
    try:
        response = await call_next(request)
    finally:
        request_lang.reset(token)
    if request.url.path.startswith('/api/'):
        response.headers['Content-Language'] = lang
        response.headers['Vary'] = ', '.join(filter(None, [response.headers.get('Vary'), 'Accept-Language']))
    return response


# ── Router ────────────────────────────────────────────────────────

app.include_router(auth.router)
app.include_router(config.router)
app.include_router(events.router)
app.include_router(admin.router)
app.include_router(data.router)
app.include_router(custom_rules.router)
app.include_router(siem.router)
app.include_router(sso.router)
app.include_router(sso.admin_router)
app.include_router(setup.router)
app.include_router(meta.router)


@app.get('/api/v1/ping')
def ping():
    return {'pong': True}


@app.get('/api/v1/healthz')
def healthz():
    """
    Liveness/readiness check for monitoring (Uptime Kuma, Wazuh, Kubernetes).
    Public — no auth required so external monitoring tools can use it.
    Returns 200 if the DB is reachable, 503 otherwise.
    """
    start = time.monotonic()
    db_ok = False
    db_error = None
    try:
        with SessionLocal() as db:
            tenancy.ping(db)
            db_ok = True
    except Exception as e:
        db_error = type(e).__name__

    db_latency_ms = round((time.monotonic() - start) * 1000, 1)

    payload = {
        'status': 'ok' if db_ok else 'degraded',
        'version': app.version,
        'db': {'ok': db_ok, 'latency_ms': db_latency_ms},
    }
    if db_error:
        payload['db']['error_type'] = db_error

    if not db_ok:
        return JSONResponse(status_code=status.HTTP_503_SERVICE_UNAVAILABLE, content=payload)
    return payload


# ── SPA / static files ────────────────────────────────────────────
# Serves the built dashboard if a static/ build is present. Applies to every
# deployment: nginx proxies all paths ('/' and '/api/') to uvicorn and serves
# no files itself, native as well as container.
_STATIC_DIR = _os.path.join(_os.path.dirname(_os.path.dirname(_os.path.abspath(__file__))), 'static')
_ASSETS_DIR = _os.path.join(_STATIC_DIR, 'assets')
_INDEX_HTML = _os.path.join(_STATIC_DIR, 'index.html')

if _os.path.isdir(_ASSETS_DIR):
    app.mount('/assets', StaticFiles(directory=_ASSETS_DIR), name='assets')


@app.get('/{full_path:path}')
def spa_fallback(full_path: str):
    """SPA fallback: unknown (non-API) paths return index.html so that
    client-side routing (e.g. /setup, /dashboard) also works on reload."""
    if full_path.startswith('api/'):
        return JSONResponse(status_code=status.HTTP_404_NOT_FOUND, content={'detail': _('errors.not_found')})
    if _os.path.isfile(_INDEX_HTML):
        return FileResponse(_INDEX_HTML)
    return JSONResponse(status_code=status.HTTP_404_NOT_FOUND, content={'detail': 'Not found'})

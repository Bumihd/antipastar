# Contributing to Antipastar

Thanks for your interest in improving Antipastar. This guide covers local setup
and the checks CI runs on every change.

## Repository layout

```
extension/   Chrome/Edge MV3 extension (local detection)
backend/     FastAPI + PostgreSQL (auth, event ingest, stats, extension builder)
dashboard/   React + Vite + TypeScript admin/reporting UI
scripts/     Release package build, rule-name sync for the dashboard, CI install tests
install.sh / uninstall.sh   Distro-agnostic installer / uninstaller
```

## Local development

### Backend
Python 3.13 (CI and the container image use it; the native installer uses the system
Python from 3.11 on and otherwise installs a pinned Python 3.13 with uv).
```bash
cd backend
python -m venv ../venv && source ../venv/bin/activate
pip install -r requirements.txt
# configure backend/.env from backend/.env.example
uvicorn app.main:app --reload
```

### Dashboard
Node.js 26 (CI and the release build; Vite needs 22.12 or newer). Servers installed from
a release package need no Node.js: the package contains the build in `backend/static`.
```bash
cd dashboard
npm install
npm run dev          # proxies /api to http://127.0.0.1:8000
npm run build        # outputs into backend/static
```

### Extension
Load `extension/` as an unpacked extension via `chrome://extensions`
(developer mode). An admin-built package embeds `config.js`
(server URL + API key); never commit a generated `config.js`.

## Checks (run before opening a PR)

These mirror CI:

```bash
# backend imports cleanly
cd backend && python -c "from app.main import app"

# dashboard typechecks and builds
cd dashboard && npx tsc --noEmit && npm run build

# extension detection tests
node extension/tests/detect.test.js

# lint and formatting (ruff for the backend, ESLint/Prettier from the repository root)
cd backend && ruff check . && ruff format --check .
npm ci && npm run lint && npm run format:check   # `npm run format` / `ruff format .` fix the style
```

Dashboard smoke test: every role opens its pages against a real backend (Playwright).
It needs an empty throwaway database whose name ends in `_test`:

```bash
cd dashboard/tests/smoke && npm ci && npx playwright install chromium
DATABASE_URL=postgresql:///pastegate_test SECRET_KEY=… HMAC_SALT=… ./run.sh
```

Install and upgrade test: CI runs `install.sh` on fresh GitHub runners: native on
Ubuntu 22.04 (Python 3.10, so the installer provides Python 3.13) and 24.04, Docker and
Podman on 24.04. `upgrade` installs the previous release with test data and updates it
from the release package of the change; `fresh` installs the package directly. Node.js
is removed first in both cases. The script removes Node.js and installs into
`/opt/antipastar`, so it refuses to run outside CI or a container unless you set
`ANTIPASTAR_THROWAWAY_HOST=yes` on a disposable machine. For native runs,
`ANTIPASTAR_EXPECT_UV=yes` (or `no`) also checks whether the installer had to provide
Python with uv. The former names `PASTEGATE_THROWAWAY_HOST` and `PASTEGATE_EXPECT_UV`
are still read, with a warning. Run it as root:

```bash
scripts/build-release.sh HEAD /tmp
sudo ANTIPASTAR_THROWAWAY_HOST=yes bash scripts/ci/upgrade-test.sh native /tmp/antipastar-HEAD.zip   # or podman, docker
sudo ANTIPASTAR_THROWAWAY_HOST=yes bash scripts/ci/upgrade-test.sh native /tmp/antipastar-HEAD.zip --fresh
```

## Conventions

- **Database**: schema changes only via Alembic migrations, never manual SQL.
- **Secrets**: never commit `.env`, `SETUP_TOKEN`, generated `extension/config.js`
  or `*.pem/*.key`. They are gitignored — keep it that way.
- **i18n**: every new UI string must exist in **both** German and English in
  `dashboard/src/lib/i18n.ts`, otherwise the UI shows the raw key.
- **Commits**: Conventional Commits (`feat:`, `fix:`, `chore:` …).
- **Security**: see [SECURITY.md](SECURITY.md). Do not reintroduce a third-party
  service for TOTP QR rendering — it is rendered server-side on purpose.

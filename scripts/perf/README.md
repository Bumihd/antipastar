# Performance baseline

Two scripts to measure the main read paths and the ingest on a large data set.
They run against a test database only (the name must end in `_test`) and use the
backend's virtual environment.

```sh
cd backend
python ../scripts/perf/seed_large.py postgresql:///pastegate_test        # about 1 M events, 2,000 devices
python ../scripts/perf/bench.py postgresql:///pastegate_test --runs 20   # JSON on stdout
python ../scripts/perf/seed_large.py postgresql:///pastegate_test --drop # empty the database again
```

`seed_large.py` brings the schema to the Alembic head, empties all data tables and
fills them with SQL `generate_series`: 2,000 devices, 1 M events over the last 89
days, one finding for every second event and a second finding for every tenth.
`--events` and `--devices` change the size.

`bench.py` creates an itsec user, an API key and a personal token, then times each
case in-process with the FastAPI test client (one warm-up call, then `--runs` calls)
and prints median and p95 in milliseconds:

| Case | Request |
| --- | --- |
| `admin_events_page1` | `GET /api/v1/admin/events?limit=25` (itsec, events page) |
| `admin_events_host_page1` | same with `host=claude.ai` |
| `overview_admin_stats` | `GET /api/v1/admin/stats` (overview page) |
| `overview_recent_events` | `GET /api/v1/admin/events?limit=8` (overview page) |
| `data_stats` | `GET /api/v1/data/stats` (personal token) |
| `data_events_page1` | `GET /api/v1/data/events` (personal token, first page of 100) |
| `ingest_batch_50` | `POST /api/v1/events/batch` with 50 events (API key) |

`host_filter_applied` in the output tells whether the server filtered by host.
0.2 has no host filter and ignores the parameter, so there both event cases
measure the same query.

The test suite expects an empty test database: run `--drop` when you are done.

## Baseline 0.2 (2026-12-14)

Test VM (2 vCPUs, PostgreSQL 14 on the same machine), 1,000,000 events,
600,000 findings, 2,000 devices, 20 runs. Milliseconds; compare new runs only on
the same machine.

| Case | Median | p95 |
| --- | ---: | ---: |
| `admin_events_page1` | 764.8 | 768.6 |
| `admin_events_host_page1` | 764.8 | 772.7 |
| `overview_admin_stats` | 344.4 | 351.7 |
| `overview_recent_events` | 761.4 | 767.6 |
| `data_stats` | 1153.8 | 1177.0 |
| `data_events_page1` | 780.4 | 784.7 |
| `ingest_batch_50` | 54.7 | 62.6 |

Not analysed yet. The event lists run an exact `count(*)` for `total` on every page.

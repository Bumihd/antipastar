# The raw-SQL guard of the app filter (tenancy._raw_sql) only sees statements
# executed through a Session. This source check covers the rest: raw SQL in
# the application lives in tenancy.py (allowlisted lookups), dbcheck.py
# (catalog queries on its own connection) and models.py (server defaults).

import re
from pathlib import Path

APP = Path(__file__).resolve().parents[2] / 'app'

ALLOWED_FILES = {'core/tenancy.py', 'core/dbcheck.py', 'models/models.py'}

# Raw SQL fragment inside an ORM UPDATE (removes the url_hash key from the
# JSON payload); the statement itself goes through the app filter
ALLOWED_LINES = {
    ('api/siem.py', ".values(payload=SiemOutbox.payload.op('#-')(text(\"'{antipastar,url_hash}'::text[]\")))"),
}

RAW = re.compile(r'\b_?text\(|\.connection\(\)\.execute|exec_driver_sql|from_statement')


def test_no_raw_sql_outside_the_allowed_modules():
    found, used = [], set()
    for path in sorted(APP.rglob('*.py')):
        name = path.relative_to(APP).as_posix()
        if name in ALLOWED_FILES:
            continue
        for number, line in enumerate(path.read_text(encoding='utf-8').splitlines(), 1):
            if RAW.search(line):
                if (name, line.strip()) in ALLOWED_LINES:
                    used.add((name, line.strip()))
                else:
                    found.append(f'{name}:{number}: {line.strip()}')
    assert found == [], 'raw SQL outside tenancy.py/dbcheck.py/models.py'
    assert used == ALLOWED_LINES, 'allowed line no longer exists'


def test_the_pattern_finds_raw_sql():
    for line in (
        "db.execute(text('SELECT 1'))",
        "db.execute(sa.text('x'))",
        "db.execute(_text('x'))",
        'db.connection().execute(q)',
        "conn.exec_driver_sql('x')",
        'select(X).from_statement(q)',
    ):
        assert RAW.search(line), line
    for line in ("path.read_text(encoding='utf-8')", 'self._tls_context()', 'context(x)'):
        assert not RAW.search(line), line

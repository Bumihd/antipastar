# File transport (app/siem/transports/file.py): JSON Lines, permissions,
# rotation by inode, file name restrictions.

import json
import os
import stat

import pytest
from pydantic import ValidationError

from app.models.models import SiemIntegration
from app.siem.transports import file as ft
from app.siem.worker import TransientError

DOC = {'event': {'id': 'e1'}, 'url': {'domain': 'bücher.example'}, 'note': 'line\nbreak'}


def _transport(tmp_path, name='events.jsonl') -> ft.FileTransport:
    return ft.FileTransport(ft.FileConfig(filename=name), directory=str(tmp_path))


def test_one_compact_utf8_line_per_event(tmp_path):
    t = _transport(tmp_path)
    t.send([DOC, {'event': {'id': 'e2'}}])
    t.send([{'event': {'id': 'e3'}}])
    raw = (tmp_path / 'events.jsonl').read_bytes()
    lines = raw.split(b'\n')
    assert lines[-1] == b'' and len(lines) == 4  # LF-terminated, no blank lines
    assert lines[0] == '{"event":{"id":"e1"},"url":{"domain":"bücher.example"},"note":"line\\nbreak"}'.encode()
    assert [json.loads(line)['event']['id'] for line in lines[:-1]] == ['e1', 'e2', 'e3']
    assert b'\r' not in raw
    t.close()


def test_new_file_is_0640_regardless_of_umask(tmp_path):
    old = os.umask(0o077)
    try:
        _transport(tmp_path).send([DOC])
    finally:
        os.umask(old)
    assert stat.S_IMODE(os.stat(tmp_path / 'events.jsonl').st_mode) == 0o640


def test_fsync_before_success(tmp_path, monkeypatch):
    synced = []
    real = os.fsync
    monkeypatch.setattr(ft.os, 'fsync', lambda fd: (synced.append(fd), real(fd)))
    _transport(tmp_path).send([DOC])
    assert len(synced) == 1


def test_reopens_after_rotation(tmp_path):
    t = _transport(tmp_path)
    t.send([{'event': {'id': 'before'}}])
    os.rename(tmp_path / 'events.jsonl', tmp_path / 'events.jsonl.1')  # logrotate without copytruncate
    (tmp_path / 'events.jsonl').touch()  # 'create'
    t.send([{'event': {'id': 'after'}}])
    assert json.loads((tmp_path / 'events.jsonl').read_text())['event']['id'] == 'after'
    assert json.loads((tmp_path / 'events.jsonl.1').read_text())['event']['id'] == 'before'


def test_recreates_a_deleted_file(tmp_path):
    t = _transport(tmp_path)
    t.send([DOC])
    os.unlink(tmp_path / 'events.jsonl')
    t.send([DOC])
    assert (tmp_path / 'events.jsonl').read_text().count('\n') == 1


def test_symlink_is_not_followed(tmp_path):
    target = tmp_path / 'elsewhere'
    target.write_text('')
    (tmp_path / 'events.jsonl').symlink_to(target)
    with pytest.raises(TransientError, match='cannot write'):
        _transport(tmp_path).send([DOC])
    assert target.read_text() == ''


def test_missing_directory_is_transient(tmp_path):
    t = ft.FileTransport(ft.FileConfig(), directory=str(tmp_path / 'missing'))
    with pytest.raises(TransientError, match='cannot write'):
        t.send([DOC])


@pytest.mark.parametrize(
    'name',
    [
        '../etc/passwd.jsonl',
        'a/b.jsonl',
        '.hidden.jsonl',
        'events.log',
        'events.jsonl.1',
        '',
        'x' * 70 + '.jsonl',
        'ev ents.jsonl',
    ],
)
def test_only_plain_jsonl_names(name):
    with pytest.raises(ValidationError):
        ft.FileConfig(filename=name)


def test_stored_name_is_checked_again(tmp_path):
    cfg = ft.FileConfig.model_construct(filename='../escape.jsonl')  # bypasses validation
    with pytest.raises(ValueError):
        ft.FileTransport(cfg, directory=str(tmp_path))


def test_from_integration_uses_the_configured_directory(tmp_path, monkeypatch):
    from app.core.config import get_settings

    monkeypatch.setattr(get_settings(), 'siem_file_dir', str(tmp_path))
    t = ft.from_integration(SiemIntegration(name='f', kind='file', config={'filename': 'wazuh.jsonl'}))
    assert t.path == str(tmp_path / 'wazuh.jsonl')


def test_registered_with_the_worker():
    import app.siem.transports  # noqa: F401
    from app.siem.worker import TRANSPORTS

    assert TRANSPORTS['file'] is ft.from_integration


def test_failed_batch_is_cut_off_before_the_retry(tmp_path, monkeypatch):
    """Disk full half-way through a batch: the partial line must not be glued
    to the lines of the retry."""
    t = _transport(tmp_path)
    t.send([{'event': {'id': 'before'}}])

    real_write = os.write
    calls = []

    def failing_write(fd, data):
        calls.append(len(data))
        if len(calls) == 1:
            return real_write(fd, bytes(data[:30]))  # part of the first line
        raise OSError(28, 'No space left on device')

    monkeypatch.setattr(ft.os, 'write', failing_write)
    with pytest.raises(TransientError, match='No space left'):
        t.send([{'event': {'id': 'a' * 40}}, {'event': {'id': 'b'}}])
    monkeypatch.setattr(ft.os, 'write', real_write)

    t.send([{'event': {'id': 'a' * 40}}, {'event': {'id': 'b'}}])  # the worker's retry
    lines = (tmp_path / 'events.jsonl').read_bytes().split(b'\n')
    assert lines[-1] == b''
    assert [json.loads(line)['event']['id'] for line in lines[:-1]] == ['before', 'a' * 40, 'b']


def test_batch_is_written_under_an_exclusive_lock(tmp_path, monkeypatch):
    """All server processes append to the same file; the cut-off of a failed
    batch must not remove lines another process wrote meanwhile."""
    import fcntl

    ops = []
    real_flock, real_write = fcntl.flock, os.write
    monkeypatch.setattr(ft.fcntl, 'flock', lambda fd, op: (ops.append(op), real_flock(fd, op))[1])
    monkeypatch.setattr(ft.os, 'write', lambda fd, data: (ops.append('write'), real_write(fd, data))[1])
    _transport(tmp_path).send([DOC])
    assert ops == [fcntl.LOCK_EX, 'write', fcntl.LOCK_UN]

# app/siem/transports/file.py
# JSON Lines file for a local agent (e.g. Wazuh: localfile, log_format json).
#
# One event per line: the document as compact JSON, UTF-8, LF. The file lives
# in SIEM_FILE_DIR (systemd LogsDirectory=antipastar → /var/log/antipastar,
# owned by the service user); only a plain file name is configurable, so no
# path can leave that directory. New files are created 0640.
#
# Delivered = written and fsync'ed. A batch that fails half-way is cut off
# again (ftruncate to the size before the batch), so a retry never continues a
# partial line. The batch is written under an exclusive flock: every server
# process writes the same file, and the cut-off must not remove lines another
# process appended in the meantime. Rotation (logrotate with 'create', no
# copytruncate) renames the file: before every batch the inode behind the path
# is compared with the open one, and the file is opened again if it changed.

import fcntl
import json
import os
import re

from pydantic import BaseModel, Field

from app.core.config import get_settings
from app.models.models import SiemIntegration
from app.siem.worker import TransientError

FILE_MODE = 0o640
# Plain file name ending in .jsonl (the logrotate template matches *.jsonl)
FILENAME_PATTERN = r'^[A-Za-z0-9][A-Za-z0-9._-]{0,63}\.jsonl$'


class FileConfig(BaseModel):
    filename: str = Field(default='events.jsonl', pattern=FILENAME_PATTERN)


def encode_line(doc: dict) -> bytes:
    return json.dumps(doc, ensure_ascii=False, separators=(',', ':')).encode('utf-8') + b'\n'


class FileTransport:
    batch_size = 500

    def __init__(self, cfg: FileConfig, directory: str | None = None):
        if not re.fullmatch(FILENAME_PATTERN, cfg.filename):  # never trust a stored value
            raise ValueError('invalid file name')
        self.path = os.path.join(directory or get_settings().siem_file_dir, cfg.filename)
        self._fd: int | None = None

    @classmethod
    def from_integration(cls, integration: SiemIntegration) -> 'FileTransport':
        return cls(FileConfig.model_validate(integration.config))

    def _open(self) -> int:
        # O_NOFOLLOW: a symlink planted under the name is refused, not followed
        fd = os.open(self.path, os.O_WRONLY | os.O_APPEND | os.O_CREAT | os.O_NOFOLLOW | os.O_CLOEXEC, FILE_MODE)
        os.fchmod(fd, FILE_MODE)  # independent of the umask
        return fd

    def _rotated(self) -> bool:
        try:
            on_disk = os.stat(self.path, follow_symlinks=False)
        except FileNotFoundError:
            return True
        current = os.fstat(self._fd)
        return (on_disk.st_dev, on_disk.st_ino) != (current.st_dev, current.st_ino)

    def send(self, documents: list[dict], deadline: float | None = None) -> None:
        # deadline: not needed, a local write is not slowed down by a receiver
        data = b''.join(encode_line(d) for d in documents)
        try:
            if self._fd is not None and self._rotated():
                self.close()
            if self._fd is None:
                self._fd = self._open()
            fcntl.flock(self._fd, fcntl.LOCK_EX)
            try:
                start = os.fstat(self._fd).st_size
                try:
                    view = memoryview(data)
                    while view:
                        view = view[os.write(self._fd, view) :]
                    os.fsync(self._fd)
                except OSError:
                    self._cut(start)
                    raise
            finally:
                fcntl.flock(self._fd, fcntl.LOCK_UN)
        except OSError as exc:
            self.close()
            raise TransientError(f'cannot write {self.path}: {exc.strerror or exc}') from None

    def _cut(self, size: int) -> None:
        """Remove a partly written batch (best effort: the disk may be the problem)."""
        try:
            os.ftruncate(self._fd, size)
        except OSError:
            pass

    def close(self) -> None:
        if self._fd is not None:
            try:
                os.close(self._fd)
            finally:
                self._fd = None


def from_integration(integration: SiemIntegration) -> FileTransport:
    return FileTransport.from_integration(integration)

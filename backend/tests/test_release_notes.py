"""scripts/ci/release_notes.py: release notes from CHANGELOG.md without hard line breaks."""

import importlib.util
import re
import subprocess
import sys
from pathlib import Path

from app import __version__

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / 'scripts' / 'ci' / 'release_notes.py'

_spec = importlib.util.spec_from_file_location('release_notes', SCRIPT)
release_notes = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(release_notes)


def _unwrap(text: str) -> str:
    return '\n'.join(release_notes.unwrap(text.splitlines()))


def test_paragraph_and_list_item_lines_are_joined():
    src = """### Added

- First item that is
  wrapped over
  three lines.
- Second item.
1. Numbered item
   continues here.
   - Nested item
     continues too.

A paragraph
over two lines.
"""
    assert (
        _unwrap(src)
        == """### Added

- First item that is wrapped over three lines.
- Second item.
1. Numbered item continues here.
   - Nested item continues too.

A paragraph over two lines.
"""[:-1]
    )


def test_paragraph_after_a_blank_line_stays_in_its_list_item():
    src = '- Item\n  - sub item\n\n  Closing words of the\n  item.'
    assert _unwrap(src) == '- Item\n  - sub item\n\n  Closing words of the item.'


def test_code_blocks_and_tables_are_kept():
    src = 'Text\n```\nline one\nline two\n```\n| a | b |\n| - | - |'
    assert _unwrap(src) == src


def test_the_current_version_has_release_notes():
    r = subprocess.run(
        [sys.executable, str(SCRIPT), f'v{__version__}', str(ROOT / 'CHANGELOG.md')],
        capture_output=True,
        text=True,
    )
    assert r.returncode == 0, r.stderr
    raw = '\n'.join(release_notes.section((ROOT / 'CHANGELOG.md').read_text(encoding='utf-8'), __version__))
    # Same words, fewer lines
    assert re.sub(r'\s+', ' ', r.stdout).strip() == re.sub(r'\s+', ' ', raw).strip()
    assert r.stdout.count('\n') < raw.count('\n')


def test_a_missing_version_fails():
    r = subprocess.run(
        [sys.executable, str(SCRIPT), '0.0.0-none', str(ROOT / 'CHANGELOG.md')], capture_output=True, text=True
    )
    assert r.returncode == 1
    assert 'No CHANGELOG section for 0.0.0-none' in r.stderr

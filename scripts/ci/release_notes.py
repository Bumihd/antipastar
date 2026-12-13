"""Print the CHANGELOG section of a version as release notes.

CHANGELOG.md wraps lines at about 90 characters. GitHub shows every line break in
release notes and pull request texts as a real break, so the lines of a paragraph or
list item are joined here. Headings, blank lines, list items (also nested ones) and
code blocks stay as they are.

Usage: python3 scripts/ci/release_notes.py <version> [CHANGELOG.md]
Exit 1 if the version has no section or the section is empty.
"""

import re
import sys

HEADING = re.compile(r'#{1,6} ')
LIST_ITEM = re.compile(r'\s*(?:[-*+]|\d+[.)]) ')
FENCE = re.compile(r'\s*(```|~~~)')


def section(text: str, version: str) -> list[str]:
    lines: list[str] = []
    inside = False
    for line in text.splitlines():
        if line.startswith('## ['):
            if inside:
                break
            inside = line.startswith(f'## [{version}]')
            continue
        if inside:
            lines.append(line)
    return lines


def unwrap(lines: list[str]) -> list[str]:
    out: list[str] = []
    in_code = False
    joinable = False  # the last output line is text that a continuation line belongs to
    for line in lines:
        if FENCE.match(line):
            in_code = not in_code
            out.append(line)
            joinable = False
        elif in_code or not line.strip() or HEADING.match(line) or line.lstrip().startswith('|'):
            out.append(line)
            joinable = False
        elif LIST_ITEM.match(line) or not joinable:
            out.append(line.rstrip())
            joinable = True
        else:
            out[-1] += ' ' + line.strip()
    return out


def main(argv: list[str]) -> int:
    if len(argv) not in (2, 3):
        print(__doc__.strip().splitlines()[-2], file=sys.stderr)
        return 2
    version = argv[1].removeprefix('v')
    path = argv[2] if len(argv) == 3 else 'CHANGELOG.md'
    with open(path, encoding='utf-8') as f:
        notes = '\n'.join(unwrap(section(f.read(), version))).strip()
    if not notes:
        print(f'No CHANGELOG section for {version} in {path}', file=sys.stderr)
        return 1
    print(notes)
    return 0


if __name__ == '__main__':
    sys.exit(main(sys.argv))

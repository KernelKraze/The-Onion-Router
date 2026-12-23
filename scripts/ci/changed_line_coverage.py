#!/usr/bin/env python3
"""Report how much of the code this branch adds is executed by the tests.

usage: changed_line_coverage.py BASE GCOV_DIR [--fail-under PCT]

"How much of tor is covered" is dominated by code we never touched. This asks
"of the lines this branch adds to src/, how many does anything execute".
GCOV_DIR holds the output of scripts/test/coverage. When GITHUB_OUTPUT is set,
the figures are written there too.
"""

import argparse
import os
import re
import subprocess
import sys

SOURCE_DIRS = ['src/lib/', 'src/core/', 'src/feature/', 'src/app/']


def git(*args):
    return subprocess.run(['git', *args], check=True, text=True,
                          stdout=subprocess.PIPE).stdout


def added_lines(base, path):
    """Line numbers this branch adds to <path>, taken from the diff."""
    out = set()
    cur = None
    for line in git('diff', '-U0', base, 'HEAD', '--', path).splitlines():
        m = re.match(r'^@@ -\S+ \+(\d+)', line)
        if m:
            cur = int(m.group(1))
        elif cur is not None and line.startswith('+'):
            out.add(cur)
            cur += 1
    return out


def excluded(source):
    """Lines the source itself marks as not to be covered.

    gcov knows nothing about LCOV_EXCL; only lcov and genhtml read those
    markers. Counting raw .gcov without them charges us for code the project
    has declared unreachable, such as assert-unreached branches.
    """
    ex = set()
    start = None
    for n, line in enumerate(source, 1):
        if 'LCOV_EXCL_LINE' in line:
            ex.add(n)
        elif 'LCOV_EXCL_START' in line:
            start = n
        elif 'LCOV_EXCL_STOP' in line and start is not None:
            ex.update(range(start, n + 1))
            start = None
    return ex


def looks_executable(text):
    """Whether a line is the sort gcov would attach a count to."""
    t = text.strip()
    if not t or t.startswith(('//', '/*', '*', '#')):
        return False
    return t not in ('{', '}', '};', ');', ')', 'else', 'do')


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('base')
    parser.add_argument('gcov_dir')
    parser.add_argument('--fail-under', type=float, metavar='PCT')
    args = parser.parse_args()

    # The branch may be behind BASE. Comparing with BASE itself would then
    # count the lines BASE has since replaced as lines this branch adds.
    base = git('merge-base', args.base, 'HEAD').strip()
    files = [f for f in git('diff', '--name-only', base, 'HEAD', '--',
                            *SOURCE_DIRS).split() if f.endswith('.c')]

    hits = misses = set_aside = unbuilt = 0
    missed_lines = []
    unbuilt_files = []
    print(f"base {base[:16]}")
    print(f"{'file':<44}{'exec':>6}{'hit':>6}{'miss':>6}{'excl':>6}")
    print('-' * 68)
    for path in files:
        added = added_lines(base, path)
        if not added or not os.path.exists(path):
            continue
        with open(path, errors='replace') as fh:
            source = fh.read().splitlines()
        ex = excluded(source)
        gcov_path = os.path.join(args.gcov_dir,
                                 os.path.basename(path) + '.gcov')
        if not os.path.exists(gcov_path):
            # This build never compiled the file, so nothing in it ran.
            # Dropping it would quietly raise the percentage.
            n = sum(1 for ln in added
                    if ln not in ex and looks_executable(source[ln - 1]))
            unbuilt += n
            unbuilt_files.append((path, n))
            print(f"{path:<44}   {n} line(s), no coverage data")
            continue
        # One source line can appear several times, once per instantiation.
        # The line counts as run if any of them ran.
        ran = {}
        with open(gcov_path, errors='replace') as fh:
            for line in fh:
                m = re.match(r'\s*([^:\s]+)\s*:\s*(\d+):', line)
                if not m or m.group(1) == '-' or int(m.group(2)) not in added:
                    continue
                ln = int(m.group(2))
                ran[ln] = ran.get(ln, False) or m.group(1)[0] not in '#='
        hit = sum(1 for ln in ran if ln not in ex and ran[ln])
        miss = sorted(ln for ln in ran if ln not in ex and not ran[ln])
        aside = sum(1 for ln in ran if ln in ex)
        hits += hit
        misses += len(miss)
        set_aside += aside
        print(f"{path:<44}{hit + len(miss):>6}{hit:>6}{len(miss):>6}"
              f"{aside:>6}")
        if miss:
            missed_lines.append((path, miss, source))
    print('-' * 68)

    # Two figures, not one. The first is over the lines this build can
    # measure; the second also charges us for the LCOV_EXCL regions and for
    # files it never compiled. Publishing only the first would be reporting
    # the more flattering of two numbers we already know.
    total = hits + misses
    pct = hits / total * 100 if total else 100.0
    strict_total = total + set_aside + unbuilt
    strict = hits / strict_total * 100 if strict_total else 100.0
    print(f"{'total':<44}{total:>6}{hits:>6}{misses:>6}{set_aside:>6}"
          f"   {pct:.1f}%")
    print(f"{'strict (counts excluded and unbuilt)':<44}{strict_total:>6}"
          f"{hits:>6}{strict_total - hits:>6}{'':>6}   {strict:.1f}%")

    for path, lines, source in missed_lines:
        print(f"\n  {path} not executed:")
        for ln in lines:
            print(f"    {ln}: {source[ln - 1].strip()}")
    for path, n in unbuilt_files:
        print(f"\n  {path}: {n} line(s) with no coverage data, "
              "counted as missed in the strict figure")

    if os.environ.get('GITHUB_OUTPUT'):
        with open(os.environ['GITHUB_OUTPUT'], 'a') as fh:
            fh.write(f"pct={pct:.1f}\ntotal={total}\nhit={hits}\n"
                     f"excluded={set_aside}\nnodata={unbuilt}\n"
                     f"strict={strict:.1f}\nstrict_total={strict_total}\n")

    if args.fail_under is not None and pct < args.fail_under:
        print(f"::error::{pct:.1f}% of the added lines are covered, "
              f"below {args.fail_under:g}%")
        return 1
    return 0


if __name__ == '__main__':
    sys.exit(main())

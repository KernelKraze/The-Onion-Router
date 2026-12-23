#!/usr/bin/env python3
"""Compare the tornettools results of the baseline and the patched arm.

usage: shadow_compare.py BASELINE_DIR PATCHED_DIR [--converge-time SECONDS]

Each DIR holds tornet.plot.data/*.json and may hold tor-bugs.txt. Prints a
Markdown table of medians, then the tor [err] and Bug: messages that only the
patched arm produced. Exits 1 if there are any, or if the patched arm has no
tornet.plot.data at all.
"""

import argparse
import json
import os
import statistics
import sys

CIRCUIT_TYPES = ('exit', 'onionservice')
PLOT_DATA = 'tornet.plot.data'
BUGS_FILE = 'tor-bugs.txt'


def load_json(directory, name):
    try:
        with open(os.path.join(directory, PLOT_DATA, name)) as fh:
            return json.load(fh)
    except (OSError, ValueError):
        return None


def numbers(values):
    if not isinstance(values, list):
        return []
    return [v for v in values
            if isinstance(v, (int, float)) and not isinstance(v, bool)]


def samples_under(data, key):
    # time_to_*_byte_recv files are dicts of lists: ALL, plus one per size.
    if not isinstance(data, dict):
        return []
    return numbers(data.get(key))


def error_rates(data):
    # Each entry is [rate in percent, resolution]; only the rate is compared.
    if not isinstance(data, dict) or not isinstance(data.get('ALL'), list):
        return []
    return [e[0] for e in data['ALL']
            if isinstance(e, list) and e and isinstance(e[0], (int, float))]


def relay_goodput(data, converge_time):
    # Keys are simulated seconds, as strings once the file went through JSON.
    if not isinstance(data, dict):
        return []
    out = []
    for sec, value in data.items():
        try:
            late = float(sec) >= converge_time
        except ValueError:
            continue
        if late and isinstance(value, (int, float)):
            out.append(value)
    return out


def size_keys(*datasets):
    keys = set()
    for data in datasets:
        if isinstance(data, dict):
            keys.update(k for k in data if k != 'ALL')
    return ['ALL'] + sorted(keys, key=lambda k: (0, int(k), k) if k.isdigit()
                            else (1, 0, k))


def usage_value(data, group, field):
    if not isinstance(data, dict) or not isinstance(data.get(group), dict):
        return []
    return numbers([data[group].get(field)])


def metric_rows(base_dir, patch_dir, converge_time):
    """Yield (label, baseline samples, patched samples, stat, points)."""
    def both(name):
        return load_json(base_dir, name), load_json(patch_dir, name)

    for ctype in CIRCUIT_TYPES:
        b, p = both(f"time_to_first_byte_recv.{ctype}.json")
        yield (f"{ctype} time_to_first_byte_recv (s)",
               samples_under(b, 'ALL'), samples_under(p, 'ALL'),
               'median', False)

        b, p = both(f"time_to_last_byte_recv.{ctype}.json")
        for key in size_keys(b, p):
            yield (f"{ctype} time_to_last_byte_recv {key} (s)",
                   samples_under(b, key), samples_under(p, key),
                   'median', False)

        for name, label in (('round_trip_time', 'round_trip_time (s)'),
                            ('perfclient_circuit_build_time',
                             'perfclient_circuit_build_time (s)'),
                            ('perfclient_goodput',
                             'perfclient_goodput (Mibit/s)'),
                            ('perfclient_goodput_5MiB',
                             'perfclient_goodput_5MiB (Mibit/s)')):
            b, p = both(f"{name}.{ctype}.json")
            yield (f"{ctype} {label}", numbers(b), numbers(p),
                   'median', False)

        b, p = both(f"error_rate.{ctype}.json")
        yield (f"{ctype} error_rate (mean of rate, %)",
               error_rates(b), error_rates(p), 'mean', True)

    b, p = both('relay_goodput.json')
    yield (f"relay_goodput (mean bytes/s over s >= {converge_time:g})",
           relay_goodput(b, converge_time), relay_goodput(p, converge_time),
           'mean', False)

    b, p = both('resource_usage.json')
    yield ('run_time (minutes)', usage_value(b, 'run_time', 'minutes'),
           usage_value(p, 'run_time', 'minutes'), 'median', False)
    yield ('ram gib_used_max (GiB)', usage_value(b, 'ram', 'gib_used_max'),
           usage_value(p, 'ram', 'gib_used_max'), 'median', False)


def center(samples, stat):
    if not samples:
        return None
    if stat == 'median':
        return statistics.median(samples)
    return statistics.fmean(samples)


def fmt(value):
    if value is None:
        return '-'
    if abs(value) >= 1000:
        return f"{value:,.0f}"
    return f"{value:.4g}"


def change(base, patched, points):
    if base is None or patched is None:
        return '-'
    if points:
        return f"{patched - base:+.2f} pp"
    if base == 0:
        return '-'
    return f"{(patched - base) / base * 100:+.1f}%"


def read_messages(directory):
    try:
        with open(os.path.join(directory, BUGS_FILE)) as fh:
            return {line.strip() for line in fh if line.strip()}, True
    except OSError:
        return set(), False


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('baseline')
    parser.add_argument('patched')
    parser.add_argument('--converge-time', type=float, default=600)
    args = parser.parse_args()

    if not os.path.isdir(os.path.join(args.patched, PLOT_DATA)):
        print(f"shadow_compare.py: {args.patched}/{PLOT_DATA} does not exist; "
              "the patched arm produced no results to compare",
              file=sys.stderr)
        return 1

    print('| metric | baseline median | patched median | change '
          '| samples (b / p) |')
    print('|---|---:|---:|---:|---:|')
    for label, b, p, stat, points in metric_rows(args.baseline, args.patched,
                                                 args.converge_time):
        cb = center(b, stat)
        cp = center(p, stat)
        print(f"| {label} | {fmt(cb)} | {fmt(cp)} | {change(cb, cp, points)} "
              f"| {len(b) or '-'} / {len(p) or '-'} |")
    print()
    print("Each arm ran one seed, so a small difference is noise.")
    print()

    base_msgs, base_found = read_messages(args.baseline)
    patch_msgs, patch_found = read_messages(args.patched)
    print(f"tor [err] and Bug: messages: {len(base_msgs)} distinct in "
          f"baseline, {len(patch_msgs)} in patched.")
    for arm, found in (('baseline', base_found), ('patched', patch_found)):
        if not found:
            print(f"{arm} has no {BUGS_FILE}, so its messages were not "
                  "checked.")
    new = sorted(patch_msgs - base_msgs)
    if new:
        print()
        print("## Messages only in the patched arm")
        print()
        print('```')
        for msg in new:
            print(msg)
        print('```')
        return 1
    return 0


if __name__ == '__main__':
    sys.exit(main())

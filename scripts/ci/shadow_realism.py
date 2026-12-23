#!/usr/bin/env python3
"""Make a tornettools network exercise tor's thread pool.

usage: shadow_realism.py NETDIR --stop-time STR --converge-time SECONDS
       --seed N --num-cpus N --restart-fraction F

tornettools writes "NumCPUs 1" for every host, so the pool under test hardly
runs, and no relay ever stops. This raises the worker count, switches on the
syscall latency model, and stops and restarts a share of the relays while the
simulation runs. Run it on the output of "tornettools generate".
"""

import argparse
import copy
import os
import random
import re
import sys

import yaml

TORRC = 'conf/tor.common.torrc'
CONFIG = 'shadow.config.yaml'

# A restarted relay needs room to come back before the run ends: 60 s of
# downtime, then 180 s of running.
RESTART_TAIL_SECONDS = 240
DOWNTIME_SECONDS = 60

UNIT_SECONDS = {
    's': 1, 'sec': 1, 'second': 1, 'seconds': 1,
    'm': 60, 'min': 60, 'minute': 60, 'minutes': 60,
    'h': 3600, 'hour': 3600, 'hours': 3600,
}


class NoAliasDumper(yaml.SafeDumper):
    # yaml.dump writes an anchor and an alias when one object occurs twice;
    # keep the file free of them so each host can be edited on its own.
    def ignore_aliases(self, data):
        return True


def fail(message):
    sys.exit(f"shadow_realism.py: {message}")


def stop_seconds(text):
    m = re.fullmatch(r'\s*(\d+)\s*([a-z]*)\s*', text)
    if not m or (m.group(2) and m.group(2) not in UNIT_SECONDS):
        fail(f"cannot read --stop-time {text!r}")
    return int(m.group(1)) * UNIT_SECONDS.get(m.group(2) or 's')


def set_num_cpus(netdir, num_cpus):
    path = os.path.join(netdir, TORRC)
    with open(path) as fh:
        lines = fh.read().split('\n')
    hits = [i for i, line in enumerate(lines) if line.rstrip() == 'NumCPUs 1']
    if len(hits) != 1:
        fail(f"{path} has {len(hits)} 'NumCPUs 1' lines, expected exactly 1")
    lines[hits[0]] = f"NumCPUs {num_cpus}"
    return path, '\n'.join(lines)


def process_named(processes, name):
    return [p for p in processes
            if os.path.basename(str(p.get('path', ''))) == name]


def restart_relays(hosts, seed, fraction, lo, hi):
    """Stop the tor of some relays with SIGINT and start a fresh one later."""
    relays = sorted(h for h in hosts if h.startswith('relay'))
    count = round(fraction * len(relays))
    if fraction > 0:
        count = max(1, count)
    if count > len(relays):
        fail(f"cannot restart {count} relays, the network has {len(relays)}")
    if count and hi < lo:
        fail(f"no restart window: converge time {lo} s leaves nothing before "
             f"{hi} s (stop time minus {RESTART_TAIL_SECONDS} s)")

    rng = random.Random(seed)
    chosen = sorted(rng.sample(relays, count))
    restarted = []
    for name in chosen:
        when = rng.randint(lo, hi)
        processes = hosts[name]['processes']
        tor = process_named(processes, 'tor')
        if len(tor) != 1:
            fail(f"host {name} has {len(tor)} tor processes, expected 1")
        tor = tor[0]
        fresh = copy.deepcopy(tor)

        # tor exits 0 on SIGINT once ShutdownWaitLength has passed, which is
        # also how systemd stops it.
        tor['shutdown_time'] = when
        tor['shutdown_signal'] = 'SIGINT'
        tor['expected_final_state'] = {'exited': 0}

        # oniontrace holds a control connection to the old tor and cannot
        # follow a new one, so it goes first, a second ahead of the signal.
        for trace in process_named(processes, 'oniontrace'):
            trace['shutdown_time'] = when - 1
            trace['shutdown_signal'] = 'SIGKILL'
            trace['expected_final_state'] = {'signaled': 'SIGKILL'}

        fresh['start_time'] = when + DOWNTIME_SECONDS
        fresh['expected_final_state'] = 'running'
        processes.append(fresh)
        restarted.append((name, when))
    return restarted


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('netdir')
    parser.add_argument('--stop-time', required=True)
    parser.add_argument('--converge-time', type=int, required=True)
    parser.add_argument('--seed', type=int, required=True)
    parser.add_argument('--num-cpus', type=int, required=True)
    parser.add_argument('--restart-fraction', type=float, required=True)
    args = parser.parse_args()

    if args.num_cpus < 1:
        fail("--num-cpus must be at least 1")
    if not 0 <= args.restart_fraction <= 1:
        fail("--restart-fraction must be between 0 and 1")

    stop = stop_seconds(args.stop_time)
    torrc_path, torrc_text = set_num_cpus(args.netdir, args.num_cpus)

    config_path = os.path.join(args.netdir, CONFIG)
    with open(config_path) as fh:
        cfg = yaml.safe_load(fh)
    hosts = cfg['hosts']

    onion = [h for h in hosts if 'onionservice' in h]
    if not onion:
        fail("no onion-service hosts generated; every .onionservice metric "
             "would come back empty")

    cfg['general']['stop_time'] = (int(args.stop_time)
                                   if args.stop_time.strip().isdigit()
                                   else args.stop_time)
    cfg['general']['seed'] = args.seed
    # Shadow otherwise runs a thread until it blocks, so the threads of a pool
    # hardly interleave.
    cfg['general']['model_unblocked_syscall_latency'] = True
    cfg.setdefault('host_option_defaults', {})['pcap_enabled'] = False

    restarted = restart_relays(hosts, args.seed, args.restart_fraction,
                               args.converge_time,
                               stop - RESTART_TAIL_SECONDS)

    with open(torrc_path, 'w') as fh:
        fh.write(torrc_text)
    with open(config_path, 'w') as fh:
        yaml.dump(cfg, fh, Dumper=NoAliasDumper, sort_keys=False)

    n_relays = sum(1 for h in hosts if h.startswith('relay'))
    n_clients = sum(1 for h in hosts if 'client' in h)
    listing = ' '.join(f"{name}@{when}s" for name, when in restarted)
    print(f"{len(hosts)} hosts, {n_relays} relays, {len(onion)} onion-service "
          f"hosts, {n_clients} client hosts, {args.num_cpus} CPUs per tor, "
          f"restarted: {listing or 'none'}")
    return 0


if __name__ == '__main__':
    sys.exit(main())

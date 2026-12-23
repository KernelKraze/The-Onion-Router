#!/usr/bin/env python3
"""Check that each fix in this tree has a test that notices its removal.

usage: mutation_check.py KIND [--only SUBSTRING] [--list]

KIND is plain, asan, tsan or valgrind and names how the tree in the current
directory was configured, or explore, for which any configuration will do. Run
it from the top of a configured tree. For each entry of that kind the script
puts one fix back to its broken form, rebuilds, and runs the test that is
meant to guard it. A test that still passes means the fix could be reverted
unnoticed, and the entry is reported as MISSED.

One change has no entry: compiler_a64.c writes 4-byte instructions only, so
its stores are aligned with and without the memcpy().

Set MUTATION_MAKE_ARGS to pass extra arguments to make (the Apple archiver
override on macOS, for example). Exits 1 if any entry is MISSED, stale or
broken, and 2 if the unchanged tree already fails.
"""

import argparse
import os
import platform
import shlex
import signal
import subprocess
import sys
import time
from dataclasses import dataclass, field
from typing import Callable, Dict, List, Optional, Tuple, Union

MUTATION_TIMEOUT = 300
BUILD_TIMEOUT = 1800
BASELINE_TIMEOUT = 1800
# A suite that already takes minutes would time out on every entry and have
# each one counted as caught.
TIMEOUT_PER_BASELINE_SECOND = 3

T = './src/test/test'
SD = 'sh src/test/test_workqueue_shutdown.sh'
UBSAN_GATE = 'scripts/ci/ubsan_gate.sh ./src/test/test'
EXPLORE = 'scripts/ci/explore_workqueue.sh run 2'

ASAN_LEAKS = {'ASAN_OPTIONS': 'detect_leaks=1'}
ASAN_NO_LEAKS = {'ASAN_OPTIONS': 'detect_leaks=0'}
# Fifty rounds as in ci.yml: a race that shows in one round of ten is luck.
TSAN = {'TSAN_OPTIONS': 'halt_on_error=1', 'TOR_TEST_WORKQUEUE_ROUNDS': '50'}

W = 'src/lib/evloop/workqueue.c'
CPUWORKER = 'src/core/mainloop/cpuworker.c'
CIRCUITBUILD = 'src/core/or/circuitbuild.c'
CIRCUITMUX = 'src/core/or/circuitmux.c'
CONSDIFFMGR = 'src/feature/dircache/consdiffmgr.c'
MICRODESC = 'src/feature/nodelist/microdesc.c'
RELAY_MSG = 'src/core/or/relay_msg.c'
BINASCII = 'src/lib/encoding/binascii.c'
EQUIX_X86 = 'src/ext/equix/hashx/src/compiler_x86.c'
OPENSSL_MGT = 'src/lib/crypt_ops/crypto_openssl_mgt.c'

Command = Union[str, Callable[[Dict[str, str], int], Tuple[Optional[int], str]]]


def valgrind_alert_fds(env, timeout):
    # Valgrind's own total also counts the std streams, whatever the runner
    # inherited, and libevent's epoll and signal pipes, so only a descriptor
    # whose backtrace names alert_sockets_create is ours. ci.yml does the same.
    env = dict(env, TOR_TEST_WORKQUEUE_ROUNDS='2',
               TOR_TEST_WORKQUEUE_DEADLINE='0')
    rc, out = run(['valgrind', '--track-fds=yes', '--leak-check=full',
                   '--errors-for-leak-kinds=definite', '--error-exitcode=99',
                   './src/test/test_workqueue_shutdown'], env, timeout)
    if rc != 0:
        return rc, out
    if 'FILE DESCRIPTORS:' not in out:
        return 98, out + '\nno descriptor report; did --track-fds work?\n'
    lines = out.splitlines()
    for i, line in enumerate(lines):
        if 'Open file descriptor' in line and any(
                'alert_sockets_create' in l for l in lines[i:i + 7]):
            return 1, out + '\nalert_sockets_create still holds a descriptor\n'
    return 0, out


@dataclass
class Entry:
    name: str
    file: str
    old: str
    new: str
    kind: str
    command: Command
    env: Dict[str, str] = field(default_factory=dict)
    arch: Optional[Tuple[str, ...]] = None
    caught_by_compiler: bool = False


X86_64 = ('x86_64', 'AMD64')

ENTRIES: List[Entry] = [
    Entry('microdesc: reconcile on cache load', MICRODESC,
          '  update_microdescs_from_networkstatus_impl(cache, time(NULL));\n'
          '\n  microdesc_cache_rebuild',
          '  microdesc_cache_rebuild',
          'plain', T + ' dir/md/..'),
    Entry('microdesc: refresh when consensus applied',
          'src/feature/nodelist/networkstatus.c',
          '  update_microdescs_from_networkstatus(now);\n\n  nodelist_set',
          '  nodelist_set',
          'plain', T + ' dir/md/..'),
    Entry('microdesc: NULL routerstatus_list guard', MICRODESC,
          'if (! ns || ! ns->routerstatus_list)', 'if (! ns)',
          'plain', T + ' dir/md/..'),
    Entry('circuitmux: inbound side of an OR circuit', CIRCUITMUX,
          '    direction = CELL_DIRECTION_IN;\n', '    return NULL;\n',
          'plain', T + ' circuitmux/..'),
    Entry('circuitmux: never-attached mux', CIRCUITMUX,
          '    tor_assert(HT_EMPTY(cmux->chanid_circid_map));\n'
          '    return NULL;',
          '    tor_assert(0);',
          'plain', T + ' circuitmux/..'),
    Entry('circuitbuild: missing n_chan guard', CIRCUITBUILD,
          '  if (BUG(!circ->base_.n_chan))\n'
          '    return - END_CIRC_REASON_INTERNAL;\n',
          '',
          'plain', T + ' circuitbuild/..'),
    Entry('cpuworker: drop pending count on free', CPUWORKER,
          '  tor_assert(total_pending_tasks > 0);\n'
          '  --total_pending_tasks;\n'
          '\n'
          '  if (circ->base_.magic == DEAD_CIRCUIT_MAGIC) {\n'
          '    /* circuit_free_()',
          '  if (circ->base_.magic == DEAD_CIRCUIT_MAGIC) {\n'
          '    /* circuit_free_()',
          'plain', T + ' cpuworker_restart_when_full'),
    Entry('cpuworker: clear circuit workqueue_entry', CPUWORKER,
          '  } else {\n'
          '    circ->workqueue_entry = NULL;\n'
          '  }\n'
          '\n'
          '  memwipe(job',
          '  }\n'
          '\n'
          '  memwipe(job',
          'plain', T + ' cpuworker_free_pending'),
    # An empty body rather than a NULL free_fn: with fatal warnings the
    # unused static function would stop the build instead of the test.
    Entry('consdiffmgr: diff job free_fn', CONSDIFFMGR,
          'consensus_diff_worker_job_free_void(void *job)\n'
          '{\n'
          '  consensus_diff_worker_job_free_(job);',
          'consensus_diff_worker_job_free_void(void *job)\n'
          '{\n'
          '  (void)job;',
          'plain', T + ' consdiffmgr/..'),
    Entry('workqueue: stop taking work on exit', W,
          'while (!pool->exit && worker_thread_has_work(thread))',
          'while (worker_thread_has_work(thread))',
          'plain', SD),
    Entry('workqueue: recheck exit before sleeping', W,
          '    if (pool->exit)\n      continue;\n', '',
          'plain', SD),
    Entry('workqueue: wait for every worker at stop', W,
          '  while (pool->n_workers_alive > 0)\n'
          '    tor_cond_wait(&pool->worker_count_cond, &pool->control_lock, '
          'NULL);\n',
          '',
          'plain', SD),
    Entry('workqueue: wait for threads that have not run', W,
          '  while (pool->n_workers_alive > 0)',
          '  while (pool->n_workers_running > 0)',
          'plain', SD),
    Entry('workqueue: uncount a thread that was not made', W,
          '      tor_mutex_acquire(&pool->control_lock);\n'
          '      pool->n_workers_alive--;\n',
          '      tor_mutex_acquire(&pool->control_lock);\n',
          'plain', SD),
    Entry('workqueue: free pending work', W,
          '      workqueue_entry_discard(work);\n    }\n  }',
          '      (void)work;\n    }\n  }',
          'plain', SD),
    Entry('workqueue: free unread replies', W,
          '    TOR_TAILQ_REMOVE(&queue->answers, work, next_work);\n'
          '    workqueue_entry_discard(work);',
          '    TOR_TAILQ_REMOVE(&queue->answers, work, next_work);\n'
          '    workqueue_entry_free(work);',
          'plain', SD),
    Entry('workqueue: crypto cleanup before exit report', W,
          '  crypto_thread_cleanup();\n', '',
          'plain', SD),
    Entry('crypto: OPENSSL_thread_stop', OPENSSL_MGT,
          '  OPENSSL_thread_stop();\n', '',
          'plain', T + ' crypto/openssl/..'),
    Entry('string: NULL terminator', 'src/lib/string/util_string.c',
          'non-zero len.",\n        NULL);', 'non-zero len.");',
          'plain', T + ' util/string_is_utf8_null', caught_by_compiler=True),

    Entry('consdiffmgr: compress job free_fn', CONSDIFFMGR,
          '                                '
          'consensus_compress_worker_job_free_void,',
          '                                NULL,',
          'asan', T + ' --no-fork consdiffmgr/free_pending',
          env=ASAN_LEAKS),
    Entry('hs_pow: job free_fn', 'src/feature/hs/hs_pow.c',
          '                              pow_worker_job_free_void,',
          '                              NULL,',
          'asan', T + ' --no-fork hs_pow/free_pending', env=ASAN_LEAKS),
    Entry('workqueue: free pending updates one by one', W,
          'pool->free_update_arg_fn(pool->update_args[i]);', '(void)i;',
          'asan', SD, env=ASAN_LEAKS),
    Entry('relay_msg: empty body in relay_msg_copy', RELAY_MSG,
          '  if (msg->length)\n    memcpy(body, msg->body, msg->length);\n',
          '  memcpy(body, msg->body, msg->length);\n',
          'asan', UBSAN_GATE, env=ASAN_NO_LEAKS),
    Entry('relay_msg: empty body in encode_v0_cell', RELAY_MSG,
          '  if (msg->length)\n'
          '    memcpy(out + RELAY_HEADER_SIZE_V0, msg->body, msg->length);\n',
          '  memcpy(out + RELAY_HEADER_SIZE_V0, msg->body, msg->length);\n',
          'asan', UBSAN_GATE, env=ASAN_NO_LEAKS),
    Entry('relay_msg: empty body in encode_v1_cell', RELAY_MSG,
          '  if (msg->length)\n'
          '    memcpy(out + payload_offset, msg->body, msg->length);\n',
          '  memcpy(out + payload_offset, msg->body, msg->length);\n',
          'asan', UBSAN_GATE, env=ASAN_NO_LEAKS),
    Entry('circuitbuild: qsort of no fields', CIRCUITBUILD,
          '  if (n_fields)\n'
          '    qsort(trn_extension_getarray_fields(ext),\n'
          '          n_fields, sizeof(trn_extension_field_t *),\n'
          '          ext_cmp);\n',
          '  qsort(trn_extension_getarray_fields(ext),\n'
          '        n_fields, sizeof(trn_extension_field_t *),\n'
          '        ext_cmp);\n',
          'asan', UBSAN_GATE, env=ASAN_NO_LEAKS),
    # Upstream computes eous before the NULL check, which is arithmetic on a
    # null pointer when src is NULL.
    Entry('binascii: end pointer before the NULL check', BINASCII,
          '  const unsigned char *usrc = (unsigned char *)src;\n'
          '  char *d = dest;\n'
          '  uint32_t n = 0;\n'
          '  size_t linelen = 0;\n'
          '  size_t enclen;\n'
          '  int n_idx = 0;\n'
          '\n'
          '  if (!src || !dest)\n'
          '    return -1;\n'
          '\n'
          '  const unsigned char *eous = usrc + srclen;\n',
          '  const unsigned char *usrc = (unsigned char *)src;\n'
          '  const unsigned char *eous = usrc + srclen;\n'
          '  char *d = dest;\n'
          '  uint32_t n = 0;\n'
          '  size_t linelen = 0;\n'
          '  size_t enclen;\n'
          '  int n_idx = 0;\n'
          '\n'
          '  if (!src || !dest)\n'
          '    return -1;\n',
          'asan', UBSAN_GATE, env=ASAN_NO_LEAKS),
    Entry('equix: unaligned immediates (x86_64)', EQUIX_X86,
          '#define EMIT_UINT(p,type,x) do {     \\\n'
          '\t\ttype emit_val_ = (type)(x);  \\\n'
          '\t\tmemcpy(p, &emit_val_, sizeof(emit_val_)); \\\n'
          '\t\tp += sizeof(emit_val_);      \\\n'
          '\t} while (0)\n'
          '#define EMIT_U16(p,x) EMIT_UINT(p, uint16_t, x)\n'
          '#define EMIT_U32(p,x) EMIT_UINT(p, uint32_t, x)\n'
          '#define EMIT_U64(p,x) EMIT_UINT(p, uint64_t, x)\n',
          '#define EMIT_U16(p,x) *((uint16_t*)(p)) = x; '
          'p += sizeof(uint16_t)\n'
          '#define EMIT_U32(p,x) *((uint32_t*)(p)) = x; '
          'p += sizeof(uint32_t)\n'
          '#define EMIT_U64(p,x) *((uint64_t*)(p)) = x; '
          'p += sizeof(uint64_t)\n',
          'asan', UBSAN_GATE, env=ASAN_NO_LEAKS, arch=X86_64),
    Entry('equix: branch displacement shift', EQUIX_X86,
          '((uint32_t)(target - pos) << 8)', '((target - pos) << 8)',
          'asan', UBSAN_GATE, env=ASAN_NO_LEAKS, arch=X86_64),

    Entry('crypto: AES prefetch at init', OPENSSL_MGT,
          '  aes_prefetch_ciphers();\n', '',
          'tsan', SD, env=TSAN),
    Entry('log: atomic minimum severity', 'src/lib/log/log.h',
          'typedef atomic_int log_min_severity_t;',
          'typedef int log_min_severity_t;',
          'tsan', SD, env=TSAN),

    Entry('workqueue: close alert sockets', W,
          '  if (queue->alert.alert_fn)\n    alert_sockets_close(&queue->alert);\n',
          '',
          'valgrind', valgrind_alert_fds),

    # These check explore_workqueue.c: it has to notice each of them.
    Entry('explore: recheck exit before sleeping', W,
          '    if (pool->exit)\n      continue;\n', '',
          'explore', EXPLORE),
    Entry('explore: shutdown wakes every worker', W,
          'let them continue to exit */\n'
          '    tor_cond_signal_all(&pool->condition);',
          'let them continue to exit */\n'
          '    tor_cond_signal_one(&pool->condition);',
          'explore', EXPLORE),
    Entry('explore: wait for threads that have not run', W,
          '  while (pool->n_workers_alive > 0)',
          '  while (pool->n_workers_running > 0)',
          'explore', EXPLORE),
    Entry('explore: wait in a loop', W,
          '  while (pool->n_workers_alive > 0)',
          '  if (pool->n_workers_alive > 0)',
          'explore', EXPLORE),
    Entry('explore: worker reports its exit', W,
          '  tor_cond_signal_one(&pool->worker_count_cond);\n\n'
          '  tor_mutex_release(&pool->control_lock);\n}',
          '  tor_mutex_release(&pool->control_lock);\n}',
          'explore', EXPLORE),
    Entry('explore: report is the last use of the pool', W,
          '  tor_cond_signal_one(&pool->worker_count_cond);\n\n'
          '  tor_mutex_release(&pool->control_lock);\n}',
          '  tor_mutex_release(&pool->control_lock);\n'
          '  tor_cond_signal_one(&pool->worker_count_cond);\n}',
          'explore', EXPLORE),
    Entry('explore: new work wakes a worker', W,
          '  tor_cond_signal_one(&pool->condition);\n', '',
          'explore', EXPLORE),
    Entry('explore: update wakes every worker', W,
          '  ++pool->generation;\n\n  tor_cond_signal_all(',
          '  ++pool->generation;\n\n  tor_cond_signal_one(',
          'explore', EXPLORE),
    Entry('explore: uncount a thread that was not made', W,
          '      tor_mutex_acquire(&pool->control_lock);\n'
          '      pool->n_workers_alive--;\n',
          '      tor_mutex_acquire(&pool->control_lock);\n',
          'explore', EXPLORE),
    Entry('explore: free the state of that thread', W,
          '      pool->free_thread_state_fn(state);\n', '',
          'explore', EXPLORE),
    Entry('explore: alert the main thread', W,
          '  if (was_empty) {', '  if (!was_empty) {',
          'explore', EXPLORE),
    Entry('explore: cancel only work that has not begun', W,
          '  if (ent->pending) {', '  if (1) {',
          'explore', EXPLORE),
    Entry('explore: work is not pending once taken', W,
          '  work->pending = 0;\n', '',
          'explore', EXPLORE),
    Entry('explore: free pending updates', W,
          'pool->free_update_arg_fn(pool->update_args[i]);', '(void)i;',
          'explore', EXPLORE),
    Entry('explore: free pending work', W,
          '      workqueue_entry_discard(work);\n    }\n  }',
          '      (void)work;\n    }\n  }',
          'explore', EXPLORE),
    Entry('explore: free the crypto state', W,
          '  crypto_thread_cleanup();\n', '',
          'explore', EXPLORE),
]

KINDS = ('plain', 'asan', 'tsan', 'valgrind', 'explore')


def run(argv, env, timeout):
    """Run argv in its own process group; return (exit status or None, output).

    None means the timeout expired and the whole group was killed, so a test
    that forked helpers leaves nothing running into the next entry.
    """
    try:
        proc = subprocess.Popen(argv, stdout=subprocess.PIPE,
                                stderr=subprocess.STDOUT, env=env,
                                start_new_session=True, text=True,
                                errors='replace')
    except OSError as exc:
        return 127, '%s: %s\n' % (argv[0], exc)
    try:
        out, _ = proc.communicate(timeout=timeout)
    except subprocess.TimeoutExpired:
        try:
            os.killpg(proc.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        out, _ = proc.communicate()
        return None, out
    return proc.returncode, out


def execute(command, env, timeout):
    if callable(command):
        return command(env, timeout)
    return run(shlex.split(command), env, timeout)


def command_key(entry):
    name = entry.command if isinstance(entry.command, str) \
        else entry.command.__name__
    return (name, tuple(sorted(entry.env.items())))


def command_text(entry):
    if isinstance(entry.command, str):
        return entry.command
    return entry.command.__name__


def build(kind):
    if kind == 'explore':
        env = dict(os.environ,
                   MAKE_ARGS=os.environ.get('MUTATION_MAKE_ARGS', ''))
        rc, out = run(['scripts/ci/explore_workqueue.sh', 'build'], env,
                      BUILD_TIMEOUT)
        return rc == 0, out
    base = ['make', '-j%d' % (os.cpu_count() or 1)]
    base += shlex.split(os.environ.get('MUTATION_MAKE_ARGS', ''))
    if kind in ('tsan', 'valgrind'):
        steps = [['micro-revision.i'], ['src/test/test_workqueue_shutdown']]
    else:
        steps = [['src/test/test', 'src/test/test_workqueue_shutdown']]
    out = ''
    for targets in steps:
        rc, text = run(base + targets, os.environ.copy(), BUILD_TIMEOUT)
        out += text
        if rc != 0:
            return False, out
    return True, out


def first_error(out):
    lines = [l.strip() for l in out.splitlines() if l.strip()]
    for needle in ('error:', 'undefined', 'Error'):
        for line in lines:
            if needle in line:
                return line[:160]
    return lines[-1][:160] if lines else 'no output'


def evidence(out, rc):
    # ubsan_gate.sh repeats the reports that it does not accept.
    for line in out.splitlines():
        if line.startswith('::error::'):
            return line[len('::error::'):].strip()[:120]
    for line in out.splitlines():
        if any(k in line for k in ('FAIL', 'failed', 'Assertion',
                                   'runtime error:', 'Sanitizer',
                                   'still holds')):
            return line.strip()[:120]
    return 'timeout' if rc is None else 'exit %d' % rc


def read_bytes(path):
    with open(path, 'rb') as fh:
        return fh.read()


def write_bytes(path, data):
    with open(path, 'wb') as fh:
        fh.write(data)


def occurrences(entry):
    try:
        text = read_bytes(entry.file).decode('utf-8', 'surrogateescape')
    except OSError:
        return -1
    return text.count(entry.old)


def arch_matches(entry):
    return entry.arch is None or platform.machine() in entry.arch


def list_entries(entries):
    stale = 0
    for e in entries:
        n = occurrences(e)
        mark = '' if n == 1 else '  STALE(old occurs %d times)' % n
        stale += n != 1
        arch = e.arch[0] if e.arch else 'any'
        env = ' '.join('%s=%s' % kv for kv in sorted(e.env.items()))
        print('%-8s %-8s %s\n         file: %s\n         run: %s%s%s' % (
            e.kind, arch, e.name, e.file, command_text(e),
            ('  [%s]' % env) if env else '', mark))
    print('%d entries, %d stale' % (len(entries), stale))
    return 1 if stale else 0


def write_summary(kind, rows):
    path = os.environ.get('GITHUB_STEP_SUMMARY')
    if not path:
        return
    with open(path, 'a') as fh:
        fh.write('### Mutation check (%s)\n\n| Entry | Result | Detail |\n'
                 '| --- | --- | --- |\n' % kind)
        for name, result, detail in rows:
            fh.write('| %s | %s | %s |\n' % (
                name.replace('|', '\\|'), result,
                detail.replace('|', '\\|')))
        fh.write('\n')


def main():
    parser = argparse.ArgumentParser(description=__doc__.split('\n\n')[0])
    parser.add_argument('kind', choices=KINDS)
    parser.add_argument('--only', metavar='SUBSTRING',
                        help='run only entries whose name contains this')
    parser.add_argument('--list', action='store_true',
                        help='print the entries and check their old text')
    args = parser.parse_args()

    entries = [e for e in ENTRIES if e.kind == args.kind
               and (not args.only or args.only in e.name)]
    if not entries:
        print('no entry matches', file=sys.stderr)
        return 2
    if args.list:
        return list_entries(entries)
    if not (os.path.isfile('Makefile') and os.path.isdir('src/test')):
        print('run this from the top of a configured tree', file=sys.stderr)
        return 2
    # A cancelled workflow sends SIGTERM; exit through the finally blocks so
    # the source file is put back.
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(143))

    todo = [e for e in entries if arch_matches(e)]
    rows = [(e.name, 'skipped', 'machine is %s' % platform.machine())
            for e in entries if not arch_matches(e)]
    for name, _, detail in rows:
        print('%-8s %s (%s)' % ('skipped', name, detail), flush=True)

    ok, out = build(args.kind)
    if not ok:
        print('the unchanged tree does not build: ' + first_error(out))
        return 2

    seconds = {}
    for e in todo:
        key = command_key(e)
        if key in seconds:
            continue
        env = dict(os.environ, **e.env)
        start = time.monotonic()
        rc, out = execute(e.command, env, BASELINE_TIMEOUT)
        seconds[key] = time.monotonic() - start
        if rc != 0:
            print('the unchanged tree already fails: %s [%s] (%s)\n%s' % (
                command_text(e), ' '.join('%s=%s' % kv
                                          for kv in sorted(e.env.items())),
                'timeout' if rc is None else 'exit %d' % rc,
                ''.join(out.splitlines(True)[-40:])))
            return 2
        print('baseline passes in %4.0f s: %s' % (seconds[key],
                                                  command_text(e)), flush=True)

    failed = False
    for e in todo:
        original = None
        try:
            original = read_bytes(e.file)
            text = original.decode('utf-8', 'surrogateescape')
        except OSError:
            text = ''
        n = text.count(e.old) if original is not None else -1
        if n != 1:
            result, detail = 'stale', 'old text occurs %d times in %s' % (
                n, e.file)
        else:
            try:
                write_bytes(e.file, text.replace(e.old, e.new).encode(
                    'utf-8', 'surrogateescape'))
                built, out = build(args.kind)
                if not built:
                    if e.caught_by_compiler:
                        result, detail = 'caught', 'compiler: ' + \
                            first_error(out)
                    else:
                        result, detail = 'broken', first_error(out)
                else:
                    key = command_key(e)
                    limit = max(MUTATION_TIMEOUT, int(
                        seconds[key] * TIMEOUT_PER_BASELINE_SECOND))
                    rc, out = execute(e.command, dict(os.environ, **e.env),
                                      limit)
                    if rc == 0:
                        result, detail = 'MISSED', 'the test still passes'
                    else:
                        result, detail = 'caught', evidence(out, rc)
            finally:
                write_bytes(e.file, original)
        failed |= result in ('MISSED', 'stale', 'broken')
        rows.append((e.name, result, detail))
        print('%-8s %s | %s' % (result, e.name, detail), flush=True)

    write_summary(args.kind, rows)
    built, out = build(args.kind)
    if not built:
        print('the final rebuild failed: ' + first_error(out))
        return 2
    return 1 if failed else 0


if __name__ == '__main__':
    sys.exit(main())

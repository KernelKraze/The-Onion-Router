/* Copyright (c) 2026, The Tor Project, Inc. */
/* See LICENSE for licensing information */

/**
 * \file explore_workqueue.c
 * \brief Run workqueue.c under every order its threads can take turns in.
 *
 * workqueue.c is compiled into this file with its locks, condition variables
 * and thread creation replaced. The threads are coroutines, and whenever one
 * of them is about to take a lock, wait or wake the main thread, choose()
 * decides who runs next. A scenario is repeated until every combination of
 * decisions has been tried.
 *
 * What this relies on:
 *   - workqueue.c has no data race. Then a thread cannot see what another one
 *     does between two of those places, so there is no need to switch
 *     elsewhere. The ThreadSanitizer jobs check that.
 *   - MAX_SWITCHES is enough. It limits how often a run takes the turn away
 *     from a thread that could go on. Without a limit most scenarios do not
 *     finish.
 *   - The scenarios cover the way tor uses the pool. They have one to three
 *     workers and at most three pieces of work.
 *
 * usage: explore_workqueue SCENARIO [MAX_SWITCHES]
 *        explore_workqueue            (list the scenarios)
 **/

#ifdef __APPLE__
/* ucontext.h wants the first, and the second undoes what the first hides. */
#define _XOPEN_SOURCE 700
#define _DARWIN_C_SOURCE
#endif
#include "orconfig.h"
#include <signal.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <ucontext.h>
#include <unistd.h>

#include "lib/evloop/compat_libevent.h"
#include "lib/evloop/workqueue.h"
#include "lib/crypt_ops/crypto_init.h"
#include "lib/crypt_ops/crypto_rand.h"
#include "lib/intmath/weakrng.h"
#include "lib/log/ratelim.h"
#include "lib/log/log.h"
#include "lib/log/util_bug.h"
#include "lib/malloc/malloc.h"
#include "lib/net/alertsock.h"
#include "lib/net/socket.h"
#include "lib/thread/threads.h"
#include "lib/time/compat_time.h"
#include "ext/tor_queue.h"
#include <event2/event.h>

#define MAX_COROUTINES 12
#define STACK_SIZE (128 * 1024)
#define MAX_DEPTH 4096
#define MAX_STEPS 4000
/* How much of the run to print with a failure. */
#define TRACE_LINES 60
/* In a lock or condition variable between its init and its uninit. */
#define LIVE 0x600dbeef

/* Decisions: which of the possible next steps to take, and how many there
 * were. The next run repeats all of them but the last. */

static struct { short pick, n; } path[MAX_DEPTH];
static int path_len, depth;

/* Threads. Number 0 runs the scenario, like the main thread of tor. */

typedef struct sch_mutex_t { unsigned live; int owner; } sch_mutex_t;
typedef struct sch_cond_t { unsigned live; } sch_cond_t;

enum state { RUNNING, LOCKING, WAITING, WAITING_TIMED, ALERT, UPDATED, JOIN,
             DONE };
static struct thread_sim {
  enum state st;
  sch_mutex_t *m;
  sch_cond_t *c;
  int timed_out, n_held;
  void (*fn)(void *);
  void *arg;
  ucontext_t ctx;
  char *stack;
} T[MAX_COROUTINES];
static int n_sim, cur, n_switches, max_switches = -1, steps;
static ucontext_t explorer_ctx;

/* What the scenario allows. */
static int allow_spawn_failure, allow_timeout, allow_coin, n_spurious;
static int alerted, n_cleanups, n_started;
static int updates_wanted, update_args_done;

/* What happened in this run. */

static struct { signed char who; const char *op, *what; int line; }
  trace[MAX_STEPS * 4];
static int n_trace;
static const char *scenario_name;
static unsigned long n_runs;

static void
note(const char *op, const char *what, int line)
{
  if (n_trace < (int)(sizeof(trace)/sizeof(trace[0]))) {
    trace[n_trace].who = cur; trace[n_trace].op = op;
    trace[n_trace].what = what; trace[n_trace++].line = line;
  }
}

static void
sch_fail(const char *fmt, ...)
{
  va_list ap;
  printf("FAIL %s, run %lu: ", scenario_name, n_runs + 1);
  va_start(ap, fmt); vprintf(fmt, ap); va_end(ap);
  printf("\n");
  for (int i = n_trace > TRACE_LINES ? n_trace - TRACE_LINES : 0;
       i < n_trace; i++) {
    printf("  %3d %s%d %s", i, trace[i].who ? "worker" : "main",
           trace[i].who, trace[i].op);
    if (trace[i].line)
      printf(" %s (workqueue.c:%d)", trace[i].what, trace[i].line);
    printf("\n");
  }
  static const char *names[] = { "running", "waits for lock", "waits on cond",
    "waits on cond (timed)", "waits for a reply",
    "waits for every worker to run the update", "finished scenario",
    "exited" };
  for (int i = 0; i < n_sim; i++)
    printf("  at the end: %s%d %s\n", i ? "worker" : "main", i,
           names[T[i].st]);
  fflush(stdout);
  _exit(1);
}

/* Freed memory is filled with 0xdd, so a pointer read from it leads here. */
static void
crash_handler(int sig)
{
  sch_fail("signal %d: probably a pointer from freed memory", sig);
}

/* Return a number below n, a different one each time the run gets here with
 * the same decisions behind it. */
static int
choose(int n)
{
  if (n <= 1)
    return 0;
  if (depth >= MAX_DEPTH)
    sch_fail("too many decisions");
  if (depth == path_len) {
    path[depth].pick = 0;
    path[depth].n = n;
    path_len++;
  } else if (path[depth].n != n) {
    sch_fail("the run is not reproducible");
  }
  return path[depth++].pick;
}

/* Move to the next untried combination. Return 0 when there is none. */
static int
next_path(void)
{
  while (path_len && path[path_len-1].pick + 1 == path[path_len-1].n)
    path_len--;
  if (!path_len)
    return 0;
  path[path_len-1].pick++;
  return 1;
}

static int
enabled(int i)
{
  switch (T[i].st) {
    case RUNNING: return 1;
    case LOCKING: return T[i].m->owner < 0;
    case WAITING: return n_spurious > 0;
    case WAITING_TIMED: return allow_timeout || n_spurious > 0;
    case ALERT: return alerted;
    case UPDATED: return update_args_done >= updates_wanted;
    case JOIN:
      for (int j = 1; j < n_sim; j++)
        if (T[j].st != DONE)
          return 0;
      return 1;
    default: return 0;
  }
}

/* Let any thread that can run continue. The caller has set its own state. */
static void
schedule(int yielding)
{
  int me = cur;
  for (;;) {
    int list[MAX_COROUTINES], n = 0, self = enabled(me);
    if (++steps > MAX_STEPS)
      sch_fail("no end after %d steps", MAX_STEPS);
    if (self && !yielding)
      list[n++] = me;
    if (!self || yielding || max_switches < 0 || n_switches < max_switches)
      for (int i = 0; i < n_sim; i++)
        if (i != me && enabled(i))
          list[n++] = i;
    if (!n && yielding && self)
      sch_fail("a thread polls for something that cannot happen any more");
    if (!n) {
      /* Time passes only when nothing else can happen. */
      for (int i = 0; i < n_sim && !n; i++)
        if (T[i].st == WAITING_TIMED)
          list[n++] = i;
    }
    if (!n)
      sch_fail("hang: no thread can continue");
    int next = list[choose(n)];
    if (self && !yielding && next != me)
      n_switches++;
    yielding = 0;
    /* Waking a thread that nobody signaled: a timeout, or a spurious one. */
    if (T[next].st == WAITING || T[next].st == WAITING_TIMED) {
      if (T[next].st == WAITING_TIMED && (allow_timeout || !n_spurious))
        T[next].timed_out = 1;
      else
        n_spurious--;
      T[next].st = LOCKING;
      if (T[next].m->owner >= 0)
        continue;
    }
    if (T[next].st == LOCKING) {
      T[next].m->owner = next;
      T[next].n_held++;
    }
    T[next].st = RUNNING;
    if (next != me) {
      cur = next;
      if (T[me].st == DONE)
        setcontext(&T[next].ctx);
      swapcontext(&T[me].ctx, &T[next].ctx);
    }
    return;
  }
}

static void
thread_entry(void)
{
  T[cur].fn(T[cur].arg);
  if (T[cur].n_held)
    sch_fail("a thread exits with a lock held");
  note("exit", "", 0);
  T[cur].st = DONE;
  schedule(0);
}

static void
start_thread(void (*fn)(void *), void *arg)
{
  if (n_sim == MAX_COROUTINES)
    sch_fail("too many threads");
  struct thread_sim *t = &T[n_sim++];
  char *stack = t->stack ? t->stack : malloc(STACK_SIZE);
  memset(t, 0, sizeof(*t));
  t->stack = stack; t->fn = fn; t->arg = arg;
  getcontext(&t->ctx);
  t->ctx.uc_stack.ss_sp = stack;
  t->ctx.uc_stack.ss_size = STACK_SIZE;
  t->ctx.uc_link = NULL;
  makecontext(&t->ctx, thread_entry, 0);
}

/* The functions that workqueue.c gets instead of tor's. */

static void
check_mutex(sch_mutex_t *m, const char *what, int line)
{
  if (m->live != LIVE)
    sch_fail("line %d uses the lock %s after it was freed", line, what);
}
static void
sch_acquire(sch_mutex_t *m, const char *what, int line)
{
  check_mutex(m, what, line);
  if (m->owner == cur)
    sch_fail("line %d: thread %d takes %s twice", line, cur, what);
  T[cur].st = LOCKING; T[cur].m = m;
  schedule(0);
  check_mutex(m, what, line);
  note("lock", what, line);
}
static void
sch_release(sch_mutex_t *m, const char *what, int line)
{
  check_mutex(m, what, line);
  if (m->owner != cur)
    sch_fail("line %d: thread %d releases %s, which it does not hold",
             line, cur, what);
  m->owner = -1;
  T[cur].n_held--;
  note("unlock", what, line);
}
static void sch_mutex_init(sch_mutex_t *m) { m->live = LIVE; m->owner = -1; }
static void
sch_mutex_uninit(sch_mutex_t *m, const char *what, int line)
{
  check_mutex(m, what, line);
  if (m->owner >= 0)
    sch_fail("line %d destroys the lock %s while it is held", line, what);
  m->live = 0;
}
static int sch_cond_init(sch_cond_t *c) { c->live = LIVE; return 0; }
static void
sch_cond_uninit(sch_cond_t *c, const char *what, int line)
{
  for (int i = 0; i < n_sim; i++)
    if ((T[i].st == WAITING || T[i].st == WAITING_TIMED) && T[i].c == c)
      sch_fail("line %d destroys %s while thread %d waits on it",
               line, what, i);
  c->live = 0;
}
static int
sch_cond_wait(sch_cond_t *c, sch_mutex_t *m, const struct timeval *tv,
              const char *what, int line)
{
  if (c->live != LIVE)
    sch_fail("line %d waits on %s after it was freed", line, what);
  sch_release(m, what, line);
  note("wait", what, line);
  T[cur].st = tv ? WAITING_TIMED : WAITING;
  T[cur].c = c; T[cur].m = m; T[cur].timed_out = 0;
  schedule(0);
  note("woke", what, line);
  return T[cur].timed_out;
}
static void
sch_signal(sch_cond_t *c, int all, const char *what, int line)
{
  int w[MAX_COROUTINES], n = 0;
  if (!T[cur].n_held)
    schedule(0);
  if (c->live != LIVE)
    sch_fail("line %d signals %s after it was freed", line, what);
  note(all ? "wakeall" : "wake", what, line);
  for (int i = 0; i < n_sim; i++)
    if ((T[i].st == WAITING || T[i].st == WAITING_TIMED) && T[i].c == c)
      w[n++] = i;
  if (all) {
    for (int i = 0; i < n; i++)
      T[w[i]].st = LOCKING;
  } else if (n) {
    T[w[choose(n)]].st = LOCKING;
  }
}
static int
sch_spawn(void (*fn)(void *), void *arg)
{
  if (allow_spawn_failure && choose(2))
    return -1;
  start_thread(fn, arg);
  n_started++;
  return 0;
}
static int
sch_alert(tor_socket_t fd)
{
  (void)fd;
  schedule(0);
  note("alert", "", 0);
  alerted = 1;
  return 0;
}
static int
sch_drain(tor_socket_t fd)
{
  (void)fd;
  schedule(0);
  alerted = 0;
  return 0;
}
static int
sch_alert_create(alert_sockets_t *a)
{
  a->read_fd = a->write_fd = 0;
  a->alert_fn = sch_alert;
  a->drain_fn = sch_drain;
  return 0;
}

/* Freed memory is overwritten, and kept until the run ends so that nothing
 * else is placed there. */
#define MAX_BLOCKS 512
static struct { void *p; size_t len; int freed; } blocks[MAX_BLOCKS];
static int n_blocks;
static void *
sch_alloc(size_t len)
{
  if (n_blocks == MAX_BLOCKS)
    sch_fail("too many allocations");
  void *p = calloc(1, len ? len : 1);
  blocks[n_blocks].p = p; blocks[n_blocks].len = len;
  blocks[n_blocks++].freed = 0;
  return p;
}
static void
sch_free(void *p, int line)
{
  for (int i = 0; p && i <= n_blocks; i++) {
    if (i == n_blocks)
      sch_fail("line %d frees memory it did not allocate", line);
    if (blocks[i].p == p) {
      if (blocks[i].freed)
        sch_fail("line %d frees the same memory twice", line);
      blocks[i].freed = 1;
      memset(p, 0xdd, blocks[i].len);
      return;
    }
  }
}
static void *
sch_realloc(void *old, size_t len)
{
  void *p = sch_alloc(len);
  for (int i = 0; old && i < n_blocks; i++)
    if (blocks[i].p == old)
      memcpy(p, old, blocks[i].len < len ? blocks[i].len : len);
  sch_free(old, 0);
  return p;
}

#undef tor_mutex_init
#undef tor_cond_wait
#undef spawn_func
#undef crypto_thread_cleanup
#undef tor_free
#undef BUG
#undef crypto_fast_rng_one_in_n
#undef tor_malloc_zero
#undef tor_calloc
#undef tor_reallocarray
#undef log_debug
#undef log_warn
#undef log_err
#undef tor_assert_nonfatal_unreached
#define tor_mutex_t sch_mutex_t
#define tor_cond_t sch_cond_t
#define tor_mutex_init(m) sch_mutex_init(m)
#define tor_mutex_init_nonrecursive(m) sch_mutex_init(m)
#define tor_mutex_uninit(m) sch_mutex_uninit((m), #m, __LINE__)
#define tor_mutex_acquire(m) sch_acquire((m), #m, __LINE__)
#define tor_mutex_release(m) sch_release((m), #m, __LINE__)
#define tor_cond_init(c) sch_cond_init(c)
#define tor_cond_uninit(c) sch_cond_uninit((c), #c, __LINE__)
#define tor_cond_wait(c, m, tv) sch_cond_wait((c), (m), (tv), #c, __LINE__)
#define tor_cond_signal_one(c) sch_signal((c), 0, #c, __LINE__)
#define tor_cond_signal_all(c) sch_signal((c), 1, #c, __LINE__)
#define spawn_func(f, a) sch_spawn((f), (a))
#define tor_get_thread_id() ((unsigned long)cur + 1)
#define tor_sleep_msec(ms) schedule(1)
#define crypto_thread_cleanup() (++n_cleanups)
#define get_thread_fast_rng() NULL
#define crypto_fast_rng_one_in_n(rng, n) \
  ((void)(n), allow_coin ? choose(2) : 0)
#define alert_sockets_create(a, flags) ((void)(flags), sch_alert_create(a))
#define alert_sockets_close(a) ((void)(a))
#define tor_malloc_zero(n) sch_alloc(n)
#define tor_calloc(n, s) sch_alloc((n) * (s))
#define tor_reallocarray(p, n, s) sch_realloc((p), (n) * (s))
#define tor_free(p) STMT_BEGIN sch_free((p), __LINE__); (p) = NULL; STMT_END
#define BUG(c) ((c) ? (sch_fail("line %d: BUG(%s)", __LINE__, #c), 1) : 0)
#define log_debug(domain, ...) ((void)0)
#define log_warn(domain, ...) ((void)0)
#define log_err(domain, ...) ((void)0)
#define tor_assert_nonfatal_unreached() ((void)0)

#include "lib/evloop/workqueue.c"

/* Scenarios. */

#define MAX_ITEMS 8
#define N_WORKERS 2
typedef struct item_t {
  workqueue_reply_t ret;
  int queued, ran, replied, freed, cancelled;
} item_t;
static item_t items[MAX_ITEMS];
static int n_replied;
typedef struct wstate_t { int live; } wstate_t;
static wstate_t states[16];
static int n_states;
static int update_args_made;
static workqueue_reply_t update_ret;
static int n_workers;

static void *
state_new(void *arg)
{
  (void)arg;
  states[n_states].live = 1;
  return &states[n_states++];
}
static void
state_free(void *s_)
{
  wstate_t *s = s_;
  if (!s->live)
    sch_fail("a worker state is freed twice");
  s->live = 0;
}
static void
use_state(void *s_)
{
  if (!((wstate_t *)s_)->live)
    sch_fail("a function gets a worker state that was freed");
}
static workqueue_reply_t
work(void *state, void *arg)
{
  item_t *it = arg;
  use_state(state);
  it->ran++;
  note("work", "", 0);
  schedule(0);
  if (it->ret != WQ_RPL_REPLY)
    state_free(state);
  return it->ret;
}
static void reply(void *arg) { ((item_t *)arg)->replied++; n_replied++; }
static void discard(void *arg) { ((item_t *)arg)->freed++; }
static void *update_dup(void *arg) { ++update_args_made; return arg; }
static workqueue_reply_t
update(void *state, void *arg)
{
  (void)arg;
  use_state(state);
  update_args_done++;
  schedule(0);
  if (update_ret != WQ_RPL_REPLY)
    state_free(state);
  return update_ret;
}
static void
update_free(void *arg)
{
  (void)arg;
  update_args_done++;
}

static threadpool_t *
pool_new(void)
{
  threadpool_t *p = threadpool_new(n_workers, replyqueue_new(0), state_new,
                                   state_free, NULL);
  if (!p && !allow_spawn_failure && !allow_timeout)
    sch_fail("the pool did not start: it waited until the time limit");
  return p;
}
static workqueue_entry_t *
queue(threadpool_t *p, int i, workqueue_priority_t prio)
{
  items[i].queued = 1;
  return threadpool_queue_work_priority(p, prio, work, reply, discard,
                                        &items[i]);
}
static void
cancel(workqueue_entry_t *ent, int i)
{
  if (workqueue_entry_cancel(ent))
    items[i].cancelled++;
}
/* Handle replies as the event loop does: only after an alert. */
static void
wait_for_replies(threadpool_t *p, int n)
{
  while (n_replied < n) {
    T[cur].st = ALERT;
    schedule(0);
    replyqueue_process(threadpool_get_replyqueue(p));
  }
}
static void
queue_update(threadpool_t *p)
{
  threadpool_queue_update(p, update_dup, update, update_free, items);
}

static void sc_idle(void) { threadpool_t *p = pool_new(); threadpool_free(p); }
static void
sc_busy(void)
{
  threadpool_t *p = pool_new();
  queue(p, 0, WQ_PRI_HIGH); queue(p, 1, WQ_PRI_HIGH);
  threadpool_free(p);
}
static void
sc_replies(void)
{
  threadpool_t *p = pool_new();
  queue(p, 0, WQ_PRI_HIGH); queue(p, 1, WQ_PRI_HIGH);
  wait_for_replies(p, 2);
  threadpool_free(p);
}
static void
sc_partial(void)
{
  threadpool_t *p = pool_new();
  queue(p, 0, WQ_PRI_HIGH); queue(p, 1, WQ_PRI_HIGH);
  wait_for_replies(p, 1);
  threadpool_free(p);
}
static void
sc_update(void)
{
  threadpool_t *p = pool_new();
  queue_update(p); queue_update(p);
  threadpool_free(p);
}
/* Idle workers have to run an update without waiting for more work. */
static void
sc_update_all(void)
{
  threadpool_t *p = pool_new();
  queue_update(p);
  updates_wanted = n_workers;
  T[cur].st = UPDATED;
  schedule(0);
  threadpool_free(p);
}
static void
sc_update_work(void)
{
  threadpool_t *p = pool_new();
  queue(p, 0, WQ_PRI_HIGH); queue_update(p);
  threadpool_free(p);
}
static void
sc_cancel(void)
{
  threadpool_t *p = pool_new();
  queue(p, 0, WQ_PRI_HIGH);
  cancel(queue(p, 1, WQ_PRI_HIGH), 1);
  threadpool_free(p);
}
static void
sc_cancel_replies(void)
{
  threadpool_t *p = pool_new();
  workqueue_entry_t *e = queue(p, 0, WQ_PRI_HIGH);
  queue(p, 1, WQ_PRI_HIGH);
  cancel(e, 0);
  wait_for_replies(p, 2 - items[0].cancelled);
  threadpool_free(p);
}
/* One worker quits; the other one has to do the remaining work. */
static void
sc_quit(void)
{
  threadpool_t *p = pool_new();
  items[0].ret = WQ_RPL_SHUTDOWN;
  queue(p, 0, WQ_PRI_HIGH); queue(p, 1, WQ_PRI_HIGH);
  wait_for_replies(p, 2);
  threadpool_free(p);
}
static void
sc_quit_all(void)
{
  threadpool_t *p = pool_new();
  items[0].ret = WQ_RPL_SHUTDOWN; items[1].ret = WQ_RPL_ERROR;
  queue(p, 0, WQ_PRI_HIGH); queue(p, 1, WQ_PRI_HIGH);
  queue(p, 2, WQ_PRI_HIGH);
  threadpool_free(p);
}
static void
sc_update_quit(void)
{
  threadpool_t *p = pool_new();
  update_ret = WQ_RPL_SHUTDOWN;
  queue_update(p);
  threadpool_free(p);
}
static void
sc_spawn_failure(void)
{
  allow_spawn_failure = 1;
  threadpool_t *p = pool_new();
  if (p)
    queue(p, 0, WQ_PRI_HIGH);
  threadpool_free(p);
}
static void
sc_timeout(void)
{
  allow_timeout = 1;
  threadpool_t *p = pool_new();
  if (p)
    queue(p, 0, WQ_PRI_HIGH);
  threadpool_free(p);
}
static void
sc_priority(void)
{
  allow_coin = 1;
  threadpool_t *p = pool_new();
  queue(p, 0, WQ_PRI_LOW); queue(p, 1, WQ_PRI_HIGH);
  wait_for_replies(p, 2);
  threadpool_free(p);
}
static void
sc_spurious(void)
{
  n_spurious = 1;
  threadpool_t *p = pool_new();
  queue(p, 0, WQ_PRI_HIGH);
  wait_for_replies(p, 1);
  threadpool_free(p);
}
static void
sc_restart(void)
{
  n_workers = 1;
  threadpool_t *p = pool_new();
  queue(p, 0, WQ_PRI_HIGH);
  threadpool_free(p);
  p = pool_new();
  queue(p, 1, WQ_PRI_HIGH);
  threadpool_free(p);
}
static void
sc_two_pools(void)
{
  n_workers = 1;
  threadpool_t *p = pool_new(), *q = pool_new();
  queue(p, 0, WQ_PRI_HIGH); queue(q, 1, WQ_PRI_HIGH);
  threadpool_free(p);
  threadpool_free(q);
}
static void
sc_three(void)
{
  n_workers = 3;
  sc_busy();
}

static const struct { const char *name; void (*fn)(void); } scenarios[] = {
  { "idle", sc_idle },
  { "busy", sc_busy },
  { "replies", sc_replies },
  { "partial", sc_partial },
  { "update", sc_update },
  { "update_all", sc_update_all },
  { "update_work", sc_update_work },
  { "cancel", sc_cancel },
  { "cancel_replies", sc_cancel_replies },
  { "quit", sc_quit },
  { "quit_all", sc_quit_all },
  { "update_quit", sc_update_quit },
  { "spawn_failure", sc_spawn_failure },
  { "timeout", sc_timeout },
  { "priority", sc_priority },
  { "spurious", sc_spurious },
  { "restart", sc_restart },
  { "two_pools", sc_two_pools },
  { "three", sc_three },
  { NULL, NULL }
};
static void (*scenario)(void);

static void
check_end(void)
{
  for (int i = 0; i < MAX_ITEMS; i++) {
    item_t *it = &items[i];
    if (it->queued != it->replied + it->freed + it->cancelled)
      sch_fail("work item %d: queued %d, replied %d, freed %d, cancelled %d",
               i, it->queued, it->replied, it->freed, it->cancelled);
    if (it->ran > 1 || (it->replied && !it->ran) || (it->cancelled && it->ran))
      sch_fail("work item %d ran %d times", i, it->ran);
  }
  for (int i = 0; i < n_states; i++)
    if (states[i].live)
      sch_fail("the state of worker %d was not freed", i + 1);
  if (update_args_made != update_args_done)
    sch_fail("%d of %d update arguments freed", update_args_done,
             update_args_made);
  if (n_cleanups != n_started)
    sch_fail("%d of %d workers freed their crypto state", n_cleanups,
             n_started);
  for (int i = 0; i < n_blocks; i++)
    if (!blocks[i].freed)
      sch_fail("leak of %d bytes", (int)blocks[i].len);
}

static void
main_thread(void *arg)
{
  (void)arg;
  scenario();
  T[0].st = JOIN;
  schedule(0);
  check_end();
  setcontext(&explorer_ctx);
}

int
main(int argc, char **argv)
{
  for (int i = 0; argc > 1 && scenarios[i].name; i++)
    if (!strcmp(argv[1], scenarios[i].name))
      scenario = scenarios[i].fn;
  if (!scenario) {
    for (int i = 0; scenarios[i].name; i++)
      printf("%s\n", scenarios[i].name);
    return argc > 1 ? 2 : 0;
  }
  scenario_name = argv[1];
  if (argc > 2)
    max_switches = atoi(argv[2]);
  signal(SIGSEGV, crash_handler);
  signal(SIGBUS, crash_handler);

  do {
    depth = n_sim = cur = n_switches = steps = n_trace = 0;
    allow_spawn_failure = allow_timeout = allow_coin = n_spurious = 0;
    alerted = n_cleanups = n_started = 0;
    n_replied = n_states = update_args_made = update_args_done = 0;
    update_ret = WQ_RPL_REPLY;
    n_workers = N_WORKERS;
    memset(items, 0, sizeof(items));

    /* main_thread() comes back here when the run is over. */
    volatile int started = 0;
    getcontext(&explorer_ctx);
    if (!started) {
      started = 1;
      start_thread(main_thread, NULL);
      setcontext(&T[0].ctx);
    }
    for (int i = 0; i < n_blocks; i++)
      free(blocks[i].p);
    n_blocks = 0;
    n_runs++;
  } while (next_path());

  printf("ok %s: %lu orders\n", scenario_name, n_runs);
  return 0;
}

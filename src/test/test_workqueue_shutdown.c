/* Copyright (c) 2026, The Tor Project, Inc. */
/* See LICENSE for licensing information */

/**
 * \file test_workqueue_shutdown.c
 * \brief Free a thread pool from each state it can be in.
 *
 * argv[1] selects the state:
 *   (none)   workers are still running work
 *   unused   workers have only just started, and never had any work
 *   idle     workers have finished all work and wait for more
 *   update   an update is queued that not every worker has run
 *   backlog  far more work is queued than the workers can finish
 *   nospawn  one of the threads could not be created
 *   late     the threads did not start in time
 *
 * TOR_TEST_WORKQUEUE_ROUNDS sets how many times to repeat, and
 * TOR_TEST_WORKQUEUE_DEADLINE the seconds to allow, 0 for no limit.
 **/

#include "orconfig.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#ifdef HAVE_UNISTD_H
#include <unistd.h>
#endif
#include "lib/evloop/workqueue.h"
#include "lib/crypt_ops/crypto_cipher.h"
#include "lib/crypt_ops/crypto_init.h"
#include "lib/log/log.h"
#include "lib/log/util_bug.h"
#include "lib/malloc/malloc.h"
#include "lib/net/socket.h"
#include "lib/thread/threads.h"
#include "lib/time/compat_time.h"

/* A race needs repetition to show, but the idle case sleeps in each round, so
 * the default is low enough for "make check". */
#define N_ROUNDS_DEFAULT 10
#define N_THREADS 8
/* Work items to queue in each round. */
#define N_ITEMS 200
/* Pools to create in each round of unused mode, which has nothing to do. */
#define UNUSED_POOLS 5
/* How long each item takes in backlog mode. */
#define BACKLOG_ITEM_MSEC 20
/* In nospawn mode, the thread that cannot be created. */
#define FAILING_THREAD 5
/* How long the threads take to start in late mode. */
#define LATE_START_MSEC 50

static int
n_rounds(void)
{
  const char *s = getenv("TOR_TEST_WORKQUEUE_ROUNDS");
  if (s) {
    int v = atoi(s);
    if (v > 0)
      return v;
  }
  return N_ROUNDS_DEFAULT;
}

/* A lost wakeup makes threadpool_free() wait forever, so bound the run. The
 * default is too short for valgrind: set TOR_TEST_WORKQUEUE_DEADLINE there. */
static void
set_deadline(int rounds)
{
#ifndef _WIN32
  const char *s = getenv("TOR_TEST_WORKQUEUE_DEADLINE");
  unsigned seconds = s ? (unsigned)atoi(s) : (unsigned)(10 + rounds * 2);
  if (seconds)
    alarm(seconds);
#else
  (void)rounds;
#endif
}

/* Thread states that exist now. */
static atomic_counter_t n_states;
static void *
new_state(void *arg)
{
  (void)arg;
  atomic_counter_add(&n_states, 1);
  return tor_malloc_zero(16);
}
static void
free_state(void *st)
{
  tor_free(st);
  atomic_counter_sub(&n_states, 1);
}
static workqueue_reply_t
work_fn(void *state, void *arg)
{
  (void)state; (void)arg;
  return WQ_RPL_REPLY;
}
static atomic_counter_t n_crypto_cleanups;
static void
count_crypto_thread_cleanup(void)
{
  crypto_thread_cleanup__real();
  atomic_counter_add(&n_crypto_cleanups, 1);
}
static atomic_counter_t n_slow_items_run;
static workqueue_reply_t
slow_work_fn(void *state, void *arg)
{
  (void)state; (void)arg;
  tor_sleep_msec(BACKLOG_ITEM_MSEC);
  atomic_counter_add(&n_slow_items_run, 1);
  return WQ_RPL_REPLY;
}
static int n_args_freed = 0;
static void
free_work_arg(void *arg)
{
  tor_free(arg);
  ++n_args_freed;
}
static void
reply_fn(void *arg)
{
  free_work_arg(arg);
}

/* update_fn() frees the argument of an update that ran; threadpool_free()
 * frees the others through free_update_arg(). */
static void *
dup_update_arg(void *arg)
{
  (void)arg;
  return tor_malloc_zero(32);
}
static workqueue_reply_t
update_fn(void *state, void *arg)
{
  (void)state;
  tor_free(arg);
  return WQ_RPL_REPLY;
}
static void
free_update_arg(void *arg)
{
  tor_free(arg);
}

/* The first worker to take an item creates its fast RNG, which uses AES. Let
 * that happen, then use AES here. No lock orders the two, so ThreadSanitizer
 * reports a race if the worker was the one to initialize the ciphers. */
static void
use_aes_after_worker(void)
{
  const char key[CIPHER256_KEY_LEN] = {0};
  tor_sleep_msec(20);
  crypto_cipher_t *cipher = crypto_cipher_new_with_bits(key, 256);
  crypto_cipher_free(cipher);
}

static void
unused_log_cb(int severity, log_domain_mask_t domain, const char *msg)
{
  (void)severity; (void)domain; (void)msg;
}

static int n_spawn_calls;
static int
failing_spawn_func(void (*func)(void *), void *data)
{
  if (++n_spawn_calls == FAILING_THREAD)
    return -1;
  return spawn_func__real(func, data);
}

typedef struct late_thread_t {
  void (*func)(void *);
  void *data;
} late_thread_t;
static void
late_thread_main(void *arg)
{
  late_thread_t late = *(late_thread_t *)arg;
  tor_free(arg);
  tor_sleep_msec(LATE_START_MSEC);
  late.func(late.data);
}
static int
late_spawn_func(void (*func)(void *), void *data)
{
  late_thread_t *late = tor_malloc_zero(sizeof(*late));
  late->func = func;
  late->data = data;
  return spawn_func__real(late_thread_main, late);
}
/* Only the wait for the threads to start has a time limit. */
static int
expired_cond_wait(tor_cond_t *cond, tor_mutex_t *mutex,
                  const struct timeval *tv)
{
  return tv ? 1 : tor_cond_wait__real(cond, mutex, NULL);
}

/* Create a pool that fails to start. threadpool_new() has to wait for the
 * threads that it did create: each of them uses the pool until it has freed
 * its state. */
static int
test_failed_start(int rounds, int late)
{
  if (late) {
    MOCK(spawn_func, late_spawn_func);
    MOCK(tor_cond_wait, expired_cond_wait);
  } else {
    MOCK(spawn_func, failing_spawn_func);
  }
  for (int iter = 1; iter <= rounds; iter++) {
    n_spawn_calls = 0;
    tor_capture_bugs_(3);
    threadpool_t *tp = threadpool_new(N_THREADS, replyqueue_new(0),
                                      new_state, free_state, NULL);
    tor_end_capture_bugs_();
    if (tp) {
      printf("iter %d: threadpool_new did not fail\n", iter);
      return 1;
    }
    if (atomic_counter_get(&n_states) != 0) {
      printf("iter %d: threadpool_new returned before every thread exited\n",
             iter);
      return 1;
    }
    printf("iter %d ok\n", iter);
    fflush(stdout);
  }
  printf("ALL DONE\n");
  return 0;
}

int
main(int argc, char **argv)
{
  int unused = (argc > 1 && !strcmp(argv[1], "unused"));
  int idle = (argc > 1 && !strcmp(argv[1], "idle"));
  int update = (argc > 1 && !strcmp(argv[1], "update"));
  int backlog = (argc > 1 && !strcmp(argv[1], "backlog"));
  int nospawn = (argc > 1 && !strcmp(argv[1], "nospawn"));
  int late = (argc > 1 && !strcmp(argv[1], "late"));
  init_logging(1);
  network_init();
  if (crypto_global_init(0, NULL, NULL) < 0)
    return 2;
  int rounds = n_rounds();
  set_deadline(rounds);
  if (unused)
    rounds *= UNUSED_POOLS;
  const int n_items = unused ? 0 : N_ITEMS;
  atomic_counter_init(&n_slow_items_run);
  atomic_counter_init(&n_crypto_cleanups);
  atomic_counter_init(&n_states);
  if (nospawn || late)
    return test_failed_start(rounds, late);
  MOCK(crypto_thread_cleanup, count_crypto_thread_cleanup);
  for (int iter = 1; iter <= rounds; iter++) {
    replyqueue_t *rq = replyqueue_new(0);
    if (!rq) { printf("iter %d: replyqueue_new failed\n", iter); return 2; }
    threadpool_t *tp =
      threadpool_new(N_THREADS, rq, new_state, free_state, NULL);
    if (!tp) { printf("iter %d: threadpool_new failed\n", iter); return 2; }
    /* The workers read the minimum log severity as they start. Write it at the
     * same time, for ThreadSanitizer. */
    change_callback_log_severity(LOG_NOTICE, LOG_ERR, unused_log_cb);
    n_args_freed = 0;
    atomic_counter_exchange(&n_slow_items_run, 0);
    atomic_counter_exchange(&n_crypto_cleanups, 0);
    for (int i = 0; i < n_items; i++) {
      threadpool_queue_work(tp, backlog ? slow_work_fn : work_fn, reply_fn,
                            free_work_arg, tor_malloc_zero(8));
      if (iter == 1 && i == 0)
        use_aes_after_worker();
    }
    /* The second update frees the arguments of the first that no worker has
     * taken yet. */
    for (int i = 0; update && i < 2; i++) {
      if (threadpool_queue_update(tp, dup_update_arg, update_fn,
                                  free_update_arg, NULL) < 0) {
        printf("iter %d: queue_update failed\n", iter);
        return 2;
      }
    }
    if (idle)
      tor_sleep_msec(200);
    threadpool_free(tp);
    if (atomic_counter_get(&n_crypto_cleanups) != N_THREADS) {
      printf("iter %d: a worker exited without freeing its crypto state\n",
             iter);
      return 1;
    }
    if (n_args_freed != n_items) {
      printf("iter %d: freed %d of %d work arguments\n",
             iter, n_args_freed, n_items);
      return 1;
    }
    if (atomic_counter_get(&n_slow_items_run) == N_ITEMS) {
      printf("iter %d: ran the whole backlog before exiting\n", iter);
      return 1;
    }
    printf("iter %d ok\n", iter);
    fflush(stdout);
  }
  printf("ALL DONE\n");
  return 0;
}

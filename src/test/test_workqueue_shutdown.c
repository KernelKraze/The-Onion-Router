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
#include "lib/crypt_ops/crypto_init.h"
#include "lib/log/log.h"
#include "lib/log/util_bug.h"
#include "lib/malloc/malloc.h"
#include "lib/net/socket.h"
#include "lib/time/compat_time.h"

/* A race needs repetition to show, but the idle case sleeps in each round, so
 * the default is low enough for "make check". */
#define N_ROUNDS_DEFAULT 10
/* Pools to create in each round of unused mode, which has nothing to do. */
#define UNUSED_POOLS 5
/* Marks an update argument. */
#define UPDATE_ARG_MAGIC 0x41209u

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

static void *
new_state(void *arg)
{
  (void)arg;
  return tor_malloc_zero(16);
}
static void
free_state(void *st)
{
  tor_free(st);
}
static workqueue_reply_t
work_fn(void *state, void *arg)
{
  (void)state; (void)arg;
  return WQ_RPL_REPLY;
}
static void
reply_fn(void *arg)
{
  (void)arg;
}

/* update_fn() frees the argument of an update that ran; threadpool_free()
 * frees the others through free_update_arg(). */
static void *
dup_update_arg(void *arg)
{
  (void)arg;
  uint32_t *update_arg = tor_malloc(sizeof(*update_arg));
  *update_arg = UPDATE_ARG_MAGIC;
  return update_arg;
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
  /* Bug 41209: this got the array of arguments. */
  tor_assert(*(uint32_t *)arg == UPDATE_ARG_MAGIC);
  tor_free(arg);
}

int
main(int argc, char **argv)
{
  int unused = (argc > 1 && !strcmp(argv[1], "unused"));
  int idle = (argc > 1 && !strcmp(argv[1], "idle"));
  int update = (argc > 1 && !strcmp(argv[1], "update"));
  init_logging(1);
  network_init();
  if (crypto_global_init(0, NULL, NULL) < 0)
    return 2;
  int rounds = n_rounds();
  set_deadline(rounds);
  if (unused)
    rounds *= UNUSED_POOLS;
  for (int iter = 1; iter <= rounds; iter++) {
    replyqueue_t *rq = replyqueue_new(0);
    if (!rq) { printf("iter %d: replyqueue_new failed\n", iter); return 2; }
    threadpool_t *tp = threadpool_new(8, rq, new_state, free_state, NULL);
    if (!tp) { printf("iter %d: threadpool_new failed\n", iter); return 2; }
    for (int i = 0; !unused && i < 200; i++)
      threadpool_queue_work(tp, work_fn, reply_fn, NULL);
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
    printf("iter %d ok\n", iter);
    fflush(stdout);
  }
  printf("ALL DONE\n");
  return 0;
}

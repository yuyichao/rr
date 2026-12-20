/* -*- Mode: C; tab-width: 8; c-basic-offset: 2; indent-tabs-mode: nil; -*- */

#include "util.h"

static void before(void) {
  int break_here = 1;
  (void)break_here;
}

static void after(void) {
  int break_here = 1;
  (void)break_here;
}

int main(void) {
  int ret;

  /* Make sure the prctl call site is patched to go through the syscallbuf,
     where PR_SET_NAME uses the replay-assist stub. */
  test_assert(0 == prctl(PR_SET_NAME, "replay_assist1"));
  before();
  ret = prctl(PR_SET_NAME, "replay_assist2");
  after();
  test_assert(ret == 0);

  atomic_puts("EXIT-SUCCESS");
  return 0;
}

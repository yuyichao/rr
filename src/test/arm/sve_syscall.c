/* -*- Mode: C; tab-width: 8; c-basic-offset: 2; indent-tabs-mode: nil; -*- */

#include "util.h"

#include <sys/auxv.h>

/* The kernel discards the SVE state that is not shared with the FPSIMD
   registers when it's entered for a syscall. Whether the tracee enters
   the kernel for a given syscall is not the same during recording and replay.
   Test that this is not visible to the tracee by making what we print
   and the control flow depend on that state after different kinds of
   syscalls. */

#define RR_HWCAP_SVE (1UL << 22)

/* Set P0-P15 to all true and FFR to all true */
void sve_set(void);
/* Returns the first 8 bits of each of P4-P7 and FFR. */
uint64_t sve_get(void);

__asm__(".arch_extension sve\n"
        ".text\n"
        ".global sve_set\n"
        "sve_set:\n"
        "ptrue p0.b\n"
        "ptrue p1.b\n"
        "ptrue p2.b\n"
        "ptrue p3.b\n"
        "ptrue p4.b\n"
        "ptrue p5.b\n"
        "ptrue p6.b\n"
        "ptrue p7.b\n"
        "ptrue p8.b\n"
        "ptrue p9.b\n"
        "ptrue p10.b\n"
        "ptrue p11.b\n"
        "ptrue p12.b\n"
        "ptrue p13.b\n"
        "ptrue p14.b\n"
        "ptrue p15.b\n"
        "setffr\n"
        "ret\n"
        ".global sve_get\n"
        "sve_get:\n"
        "sub sp, sp, #256\n"
        "str p4, [sp]\n"
        "ldrb w0, [sp]\n"
        "str p5, [sp]\n"
        "ldrb w1, [sp]\n"
        "orr x0, x0, x1, lsl #8\n"
        "str p6, [sp]\n"
        "ldrb w1, [sp]\n"
        "orr x0, x0, x1, lsl #16\n"
        "str p7, [sp]\n"
        "ldrb w1, [sp]\n"
        "orr x0, x0, x1, lsl #24\n"
        "rdffr p0.b\n"
        "str p0, [sp]\n"
        "ldrb w1, [sp]\n"
        "orr x0, x0, x1, lsl #32\n"
        "add sp, sp, #256\n"
        "ret\n");

static volatile int spin;

static void check(const char* name) {
  uint64_t v = sve_get();
  int i;
  /* Make the number of branches depend on the value */
  for (i = 0; i < 64; ++i) {
    if (v & (1ULL << i)) {
      ++spin;
    }
  }
  atomic_printf("%s: %llx\n", name, (unsigned long long)v);
}

int main(void) {
  struct timespec ts;
  char buf[16];
  int fd;
  int pipe_fds[2];
  int i;

  if (!(getauxval(AT_HWCAP) & RR_HWCAP_SVE)) {
    atomic_puts("SVE not supported, skipping");
    atomic_puts("EXIT-SUCCESS");
    return 0;
  }

  fd = open("/dev/zero", O_RDONLY);
  test_assert(fd >= 0);
  test_assert(0 == pipe(pipe_fds));

  for (i = 0; i < 3; ++i) {
    sve_set();
    check("no syscall");
    sve_set();
    getpid();
    check("getpid");
    sve_set();
    clock_gettime(CLOCK_MONOTONIC, &ts);
    check("clock_gettime");
    sve_set();
    test_assert(sizeof(buf) == read(fd, buf, sizeof(buf)));
    check("read");
    sve_set();
    test_assert(1 == write(pipe_fds[1], "x", 1));
    check("write");
    sve_set();
    test_assert(1 == read(pipe_fds[0], buf, 1));
    check("pipe read");
    sve_set();
    sched_yield();
    check("sched_yield");
    sve_set();
    syscall(SYS_gettid);
    check("gettid");
    sve_set();
    close(dup(fd));
    check("dup/close");
    sve_set();
    /* Not a valid syscall */
    syscall(-1);
    check("invalid");
    sve_set();
    test_assert(0 == munmap(mmap(NULL, 4096, PROT_READ,
                                 MAP_PRIVATE | MAP_ANONYMOUS, -1, 0),
                            4096));
    check("mmap/munmap");
  }

  atomic_puts("EXIT-SUCCESS");
  return 0;
}

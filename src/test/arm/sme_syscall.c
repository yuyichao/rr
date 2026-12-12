/* -*- Mode: C; tab-width: 8; c-basic-offset: 2; indent-tabs-mode: nil; -*- */

#include "util.h"

#include <sys/auxv.h>

/* The kernel leaves streaming mode (which clears the Z and P registers and
   resets FPSR) but keeps ZA when it's entered for a syscall. Whether
   the tracee enters the kernel for a given syscall is not the same during
   recording and replay. Test that this is not visible to the tracee. */

#define RR_HWCAP2_SME (1UL << 23)

#define SMSTART ".inst 0xd503477f\n"
#define SMSTOP ".inst 0xd503467f\n"
/* ldr za[w12, 0], [x0] */
#define LDR_ZA_W12_X0 ".inst 0xe1000000\n"
/* str za[w12, 0], [x0] */
#define STR_ZA_W12_X0 ".inst 0xe1200000\n"
/* mrs x0, svcr */
#define MRS_X0_SVCR ".inst 0xd53b4240\n"

struct result {
  uint64_t svcr;
  uint64_t fpsr;
  uint64_t v0[2];
  uint8_t za[256];
};

/* Enter streaming mode with ZA enabled, set Z0 and the first row of ZA
   from `data`, do the syscall `no` and store what we have afterwards
   in `result`. */
void sme_do_syscall(const uint8_t* data, struct result* result, long no);

__asm__(".arch_extension sve\n"
        ".text\n"
        ".global sme_do_syscall\n"
        "sme_do_syscall:\n"
        "stp d8, d9, [sp, #-64]!\n"
        "stp d10, d11, [sp, #16]\n"
        "stp d12, d13, [sp, #32]\n"
        "stp d14, d15, [sp, #48]\n"
        "mov x9, x0\n"
        "mov x10, x1\n"
        "mov x8, x2\n"
        SMSTART
        "mov w12, #0\n"
        LDR_ZA_W12_X0
        "ldr z0, [x9]\n"
        "ptrue p1.b\n"
        "msr fpsr, xzr\n"
        /* rr doesn't patch syscalls following this instruction. Syscall
           buffering can't work in streaming mode. */
        "b 1f\n"
        "mov x8, 0xdc\n"
        "1:\n"
        "svc #0\n"
        MRS_X0_SVCR
        "str x0, [x10]\n"
        "mrs x0, fpsr\n"
        "str x0, [x10, #8]\n"
        "str q0, [x10, #16]\n"
        "add x0, x10, #32\n"
        "mov w12, #0\n"
        STR_ZA_W12_X0
        SMSTOP
        "ldp d10, d11, [sp, #16]\n"
        "ldp d12, d13, [sp, #32]\n"
        "ldp d14, d15, [sp, #48]\n"
        "ldp d8, d9, [sp], #64\n"
        "ret\n");

static volatile int spin;

static void mix(uint64_t v) {
  int i;
  /* Make the number of branches depend on the value */
  for (i = 0; i < 64; ++i) {
    if (v & (1ULL << i)) {
      ++spin;
    }
  }
}

int main(void) {
  static uint8_t data[256];
  static struct result result;
  static const long syscalls[] = { SYS_getpid, SYS_sched_yield, SYS_gettid,
                                   -1 };
  size_t i, j;

  if (!(getauxval(AT_HWCAP2) & RR_HWCAP2_SME)) {
    atomic_puts("SME not supported, skipping");
    atomic_puts("EXIT-SUCCESS");
    return 0;
  }

  for (i = 0; i < sizeof(data); ++i) {
    data[i] = 0x11 + i * 7;
  }
  for (i = 0; i < sizeof(syscalls) / sizeof(syscalls[0]); ++i) {
    uint64_t za_sum = 0;
    memset(&result, 0, sizeof(result));
    sme_do_syscall(data, &result, syscalls[i]);
    for (j = 0; j < sizeof(result.za); ++j) {
      za_sum = za_sum * 31 + result.za[j];
    }
    mix(result.svcr);
    mix(result.fpsr);
    mix(result.v0[0]);
    mix(result.v0[1]);
    mix(za_sum);
    atomic_printf("syscall %ld: svcr %llx fpsr %llx v0 %llx %llx za %llx\n",
                  syscalls[i], (unsigned long long)result.svcr,
                  (unsigned long long)result.fpsr,
                  (unsigned long long)result.v0[0],
                  (unsigned long long)result.v0[1],
                  (unsigned long long)za_sum);
  }

  atomic_puts("EXIT-SUCCESS");
  return 0;
}

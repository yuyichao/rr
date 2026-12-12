/* -*- Mode: C; tab-width: 8; c-basic-offset: 2; indent-tabs-mode: nil; -*- */

#include "util.h"

#include <sys/auxv.h>

/* Test that the SME state (streaming mode Z and P registers, ZA, TPIDR2 and
   PSTATE.{SM,ZA}) is recorded and restored across an asynchronous signal
   whose handler changes it. */

#define RR_HWCAP2_SME (1UL << 23)

#define MAX_VL 256
#define Z_SIZE (32 * MAX_VL)
#define P_SIZE (16 * MAX_VL / 8)
#define ZA_SIZE (MAX_VL * MAX_VL)

#define SVCR_SM 1
#define SVCR_ZA 2

/* The SME instructions are encoded by hand since not all the assemblers
   that we want to support know about them. */
#define SMSTART_SM ".inst 0xd503437f\n"
#define SMSTOP_SM ".inst 0xd503427f\n"
#define SMSTART_ZA ".inst 0xd503457f\n"
#define SMSTART ".inst 0xd503477f\n"
#define SMSTOP ".inst 0xd503467f\n"
/* ldr za[w12, 0], [x0] */
#define LDR_ZA_W12_X0 ".inst 0xe1000000\n"
/* str za[w12, 0], [x0] */
#define STR_ZA_W12_X0 ".inst 0xe1200000\n"
/* rdsvl x0, #1 */
#define RDSVL_X0 ".inst 0x04bf5820\n"
/* mrs x0, svcr */
#define MRS_X0_SVCR ".inst 0xd53b4240\n"
/* msr tpidr2_el0, x0 */
#define MSR_TPIDR2_X0 ".inst 0xd51bd0a0\n"
/* mrs x0, tpidr2_el0 */
#define MRS_X0_TPIDR2 ".inst 0xd53bd0a0\n"

size_t sme_vl(void);
uint64_t get_svcr(void);
uint64_t get_tpidr2(void);
void set_tpidr2(uint64_t value);
/* Enable ZA and streaming mode, load from `za` and `p`
   and leave streaming mode again (but leave ZA on). */
void sme_scribble(const uint8_t* za, const uint8_t* p, size_t vl);
/* Enter streaming mode and enable ZA, load all the registers from `z_in`,
   `p_in` and `za_in`, wait until `*flag` is non-zero and then store them all
   to `z_out`, `p_out` and `za_out`. Returns SVCR before the state is turned
   off again. */
uint64_t sme_load_wait_store(const uint8_t* z_in, const uint8_t* p_in,
                             uint8_t* z_out, uint8_t* p_out,
                             volatile int* flag, const uint8_t* za_in,
                             uint8_t* za_out, size_t vl);

#define FOR_ALL_Z(X)                                                           \
  X(0) X(1) X(2) X(3) X(4) X(5) X(6) X(7) X(8) X(9) X(10) X(11) X(12) X(13)   \
  X(14) X(15) X(16) X(17) X(18) X(19) X(20) X(21) X(22) X(23) X(24) X(25)     \
  X(26) X(27) X(28) X(29) X(30) X(31)
#define FOR_ALL_P(X)                                                           \
  X(0) X(1) X(2) X(3) X(4) X(5) X(6) X(7) X(8) X(9) X(10) X(11) X(12) X(13)   \
  X(14) X(15)
#define LOAD_Z(n) "ldr z" #n ", [x10, #" #n ", mul vl]\n"
#define LOAD_P(n) "ldr p" #n ", [x1, #" #n ", mul vl]\n"
#define STORE_Z(n) "str z" #n ", [x2, #" #n ", mul vl]\n"
#define STORE_P(n) "str p" #n ", [x3, #" #n ", mul vl]\n"

/* Only instructions that are legal in streaming mode can be used
   between SMSTART and SMSTOP. In particular FFR is not accessible. */
__asm__(".arch_extension sve\n"
        ".text\n"
        ".global sme_vl\n"
        "sme_vl:\n"
        RDSVL_X0
        "ret\n"
        ".global get_svcr\n"
        "get_svcr:\n"
        MRS_X0_SVCR
        "ret\n"
        ".global get_tpidr2\n"
        "get_tpidr2:\n"
        MRS_X0_TPIDR2
        "ret\n"
        ".global set_tpidr2\n"
        "set_tpidr2:\n"
        MSR_TPIDR2_X0
        "ret\n"
        ".global sme_scribble\n"
        "sme_scribble:\n"
        "stp d8, d9, [sp, #-64]!\n"
        "stp d10, d11, [sp, #16]\n"
        "stp d12, d13, [sp, #32]\n"
        "stp d14, d15, [sp, #48]\n"
        SMSTART
        "mov w12, #0\n"
        "1:\n"
        LDR_ZA_W12_X0
        "add x0, x0, x2\n"
        "add w12, w12, #1\n"
        "cmp w12, w2\n"
        "b.lo 1b\n"
        FOR_ALL_P(LOAD_P)
        SMSTOP_SM
        "ldp d10, d11, [sp, #16]\n"
        "ldp d12, d13, [sp, #32]\n"
        "ldp d14, d15, [sp, #48]\n"
        "ldp d8, d9, [sp], #64\n"
        "ret\n"
        ".global sme_load_wait_store\n"
        "sme_load_wait_store:\n"
        "stp d8, d9, [sp, #-64]!\n"
        "stp d10, d11, [sp, #16]\n"
        "stp d12, d13, [sp, #32]\n"
        "stp d14, d15, [sp, #48]\n"
        "mov x10, x0\n"
        SMSTART
        "mov x0, x5\n"
        "mov w12, #0\n"
        "1:\n"
        LDR_ZA_W12_X0
        "add x0, x0, x7\n"
        "add w12, w12, #1\n"
        "cmp w12, w7\n"
        "b.lo 1b\n"
        FOR_ALL_Z(LOAD_Z)
        FOR_ALL_P(LOAD_P)
        "2:\n"
        "ldr w9, [x4]\n"
        "cbz w9, 2b\n"
        FOR_ALL_Z(STORE_Z)
        FOR_ALL_P(STORE_P)
        "mov x0, x6\n"
        "mov w12, #0\n"
        "3:\n"
        STR_ZA_W12_X0
        "add x0, x0, x7\n"
        "add w12, w12, #1\n"
        "cmp w12, w7\n"
        "b.lo 3b\n"
        MRS_X0_SVCR
        SMSTOP
        "ldp d10, d11, [sp, #16]\n"
        "ldp d12, d13, [sp, #32]\n"
        "ldp d14, d15, [sp, #48]\n"
        "ldp d8, d9, [sp], #64\n"
        "ret\n");

static uint8_t z_in[Z_SIZE], z_out[Z_SIZE];
static uint8_t p_in[P_SIZE], p_out[P_SIZE], p_other[P_SIZE];
static uint8_t za_in[ZA_SIZE], za_out[ZA_SIZE], za_other[ZA_SIZE];
static size_t vl;
static volatile int caught;
static volatile uint64_t handler_svcr = -1;
static volatile uint64_t handler_tpidr2 = -1;

static void handler(__attribute__((unused)) int sig) {
  /* Signal handlers start with streaming mode and ZA off and TPIDR2 zeroed. */
  handler_svcr = get_svcr();
  handler_tpidr2 = get_tpidr2();
  set_tpidr2(0x1234);
  sme_scribble(za_other, p_other, vl);
  caught = 1;
}

static void fill(uint8_t* buf, size_t size, uint32_t seed) {
  for (size_t i = 0; i < size; ++i) {
    seed = seed * 1103515245 + 12345;
    buf[i] = seed >> 16;
  }
}

int main(void) {
  int i;

  if (!(getauxval(AT_HWCAP2) & RR_HWCAP2_SME)) {
    atomic_puts("SME not supported, skipping");
    atomic_puts("EXIT-SUCCESS");
    return 0;
  }
  vl = sme_vl();
  test_assert(vl >= 16 && vl <= MAX_VL && vl % 16 == 0);
  test_assert(get_svcr() == 0);

  signal(SIGALRM, handler);
  fill(p_other, sizeof(p_other), 1);
  fill(za_other, sizeof(za_other), 2);

  for (i = 0; i < 10; ++i) {
    struct itimerval timer = { { 0, 0 }, { 0, 2000 } };
    uint64_t tpidr2 = 0xabcdef0000 + i;
    uint64_t svcr;
    fill(z_in, sizeof(z_in), 3 + 3 * i);
    fill(p_in, sizeof(p_in), 4 + 3 * i);
    fill(za_in, sizeof(za_in), 5 + 3 * i);
    memset(z_out, 0, sizeof(z_out));
    memset(p_out, 0, sizeof(p_out));
    memset(za_out, 0, sizeof(za_out));
    caught = 0;
    set_tpidr2(tpidr2);
    test_assert(0 == setitimer(ITIMER_REAL, &timer, NULL));
    svcr = sme_load_wait_store(z_in, p_in, z_out, p_out, &caught, za_in,
                               za_out, vl);
    test_assert(caught);
    test_assert(handler_svcr == 0);
    test_assert(handler_tpidr2 == 0);
    test_assert(svcr == (SVCR_SM | SVCR_ZA));
    test_assert(get_svcr() == 0);
    test_assert(get_tpidr2() == tpidr2);
    test_assert(!memcmp(z_in, z_out, 32 * vl));
    test_assert(!memcmp(p_in, p_out, 16 * vl / 8));
    test_assert(!memcmp(za_in, za_out, vl * vl));
  }

  atomic_puts("EXIT-SUCCESS");
  return 0;
}

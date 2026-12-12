/* -*- Mode: C; tab-width: 8; c-basic-offset: 2; indent-tabs-mode: nil; -*- */

#include "util.h"

#include <sys/auxv.h>

/* Test that the SVE registers (Z, P and FFR) are recorded and restored
   across an asynchronous signal whose handler changes all of them. */

#define RR_HWCAP_SVE (1UL << 22)

#define MAX_VL 256
#define Z_SIZE (32 * MAX_VL)
/* P0-P15 followed by FFR */
#define P_SIZE (17 * MAX_VL / 8)

size_t sve_vl(void);
/* Load all the registers from `z` and `p`. */
void sve_load(const uint8_t* z, const uint8_t* p);
/* Load all the registers from `z_in` and `p_in`, wait until `*flag`
   is non-zero and then store them all to `z_out` and `p_out`. */
void sve_load_wait_store(const uint8_t* z_in, const uint8_t* p_in,
                         uint8_t* z_out, uint8_t* p_out,
                         volatile int* flag);

#define FOR_ALL_Z(X)                                                           \
  X(0) X(1) X(2) X(3) X(4) X(5) X(6) X(7) X(8) X(9) X(10) X(11) X(12) X(13)   \
  X(14) X(15) X(16) X(17) X(18) X(19) X(20) X(21) X(22) X(23) X(24) X(25)     \
  X(26) X(27) X(28) X(29) X(30) X(31)
#define FOR_ALL_P(X)                                                           \
  X(0) X(1) X(2) X(3) X(4) X(5) X(6) X(7) X(8) X(9) X(10) X(11) X(12) X(13)   \
  X(14) X(15)
#define LOAD_Z(n) "ldr z" #n ", [x0, #" #n ", mul vl]\n"
#define LOAD_P(n) "ldr p" #n ", [x1, #" #n ", mul vl]\n"
#define STORE_Z(n) "str z" #n ", [x2, #" #n ", mul vl]\n"
#define STORE_P(n) "str p" #n ", [x3, #" #n ", mul vl]\n"
#define LOAD_ALL                                                               \
  "ldr p0, [x1, #16, mul vl]\n"                                                \
  "wrffr p0.b\n"                                                               \
  FOR_ALL_Z(LOAD_Z)                                                            \
  FOR_ALL_P(LOAD_P)

__asm__(".arch_extension sve\n"
        ".text\n"
        ".global sve_vl\n"
        "sve_vl:\n"
        "rdvl x0, #1\n"
        "ret\n"
        ".global sve_load\n"
        "sve_load:\n"
        /* The low 64 bits of z8-z15 are callee saved. */
        "stp d8, d9, [sp, #-64]!\n"
        "stp d10, d11, [sp, #16]\n"
        "stp d12, d13, [sp, #32]\n"
        "stp d14, d15, [sp, #48]\n"
        LOAD_ALL
        "ldp d10, d11, [sp, #16]\n"
        "ldp d12, d13, [sp, #32]\n"
        "ldp d14, d15, [sp, #48]\n"
        "ldp d8, d9, [sp], #64\n"
        "ret\n"
        ".global sve_load_wait_store\n"
        "sve_load_wait_store:\n"
        "stp d8, d9, [sp, #-64]!\n"
        "stp d10, d11, [sp, #16]\n"
        "stp d12, d13, [sp, #32]\n"
        "stp d14, d15, [sp, #48]\n"
        LOAD_ALL
        "1:\n"
        "ldr w9, [x4]\n"
        "cbz w9, 1b\n"
        FOR_ALL_Z(STORE_Z)
        FOR_ALL_P(STORE_P)
        "rdffr p0.b\n"
        "str p0, [x3, #16, mul vl]\n"
        "ldp d10, d11, [sp, #16]\n"
        "ldp d12, d13, [sp, #32]\n"
        "ldp d14, d15, [sp, #48]\n"
        "ldp d8, d9, [sp], #64\n"
        "ret\n");

static uint8_t z_in[Z_SIZE], z_out[Z_SIZE], z_other[Z_SIZE];
static uint8_t p_in[P_SIZE], p_out[P_SIZE], p_other[P_SIZE];
static volatile int caught;

static void handler(__attribute__((unused)) int sig) {
  sve_load(z_other, p_other);
  caught = 1;
}

static void fill(uint8_t* buf, size_t size, uint32_t seed) {
  for (size_t i = 0; i < size; ++i) {
    seed = seed * 1103515245 + 12345;
    buf[i] = seed >> 16;
  }
}

/* Not all values of FFR are preserved on all hardware (some only keep
   track of the first clear bit, which is all that the instructions
   that use FFR can produce) so use a value of this form. */
static void fill_ffr(uint8_t* p, size_t vl, uint32_t seed) {
  size_t nbits = 1 + seed % vl;
  uint8_t* ffr = p + 16 * vl / 8;
  for (size_t i = 0; i < vl / 8; ++i) {
    ffr[i] = nbits >= (i + 1) * 8 ? 0xff
             : nbits > i * 8 ? (1 << (nbits - i * 8)) - 1 : 0;
  }
}

int main(void) {
  size_t vl;
  int i;

  if (!(getauxval(AT_HWCAP) & RR_HWCAP_SVE)) {
    atomic_puts("SVE not supported, skipping");
    atomic_puts("EXIT-SUCCESS");
    return 0;
  }
  vl = sve_vl();
  test_assert(vl >= 16 && vl <= MAX_VL && vl % 16 == 0);

  signal(SIGALRM, handler);
  fill(z_other, sizeof(z_other), 1);
  fill(p_other, sizeof(p_other), 2);
  fill_ffr(p_other, vl, 5);

  for (i = 0; i < 10; ++i) {
    struct itimerval timer = { { 0, 0 }, { 0, 2000 } };
    fill(z_in, sizeof(z_in), 3 + 2 * i);
    fill(p_in, sizeof(p_in), 4 + 2 * i);
    fill_ffr(p_in, vl, 7 + 13 * i);
    memset(z_out, 0, sizeof(z_out));
    memset(p_out, 0, sizeof(p_out));
    caught = 0;
    test_assert(0 == setitimer(ITIMER_REAL, &timer, NULL));
    sve_load_wait_store(z_in, p_in, z_out, p_out, &caught);
    test_assert(caught);
    test_assert(!memcmp(z_in, z_out, 32 * vl));
    test_assert(!memcmp(p_in, p_out, 17 * vl / 8));
  }

  atomic_puts("EXIT-SUCCESS");
  return 0;
}

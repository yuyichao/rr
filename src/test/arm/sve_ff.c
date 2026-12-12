/* -*- Mode: C; tab-width: 8; c-basic-offset: 2; indent-tabs-mode: nil; -*- */

#include "util.h"
#include "../util_internal.h"

#include <sys/auxv.h>

/* Test SVE first-fault and non-fault loads. Whether one of those faults
   on mapped memory depends on things like whether the page is present, which
   is not the same during recording and replay, so rr replaces them with
   normal loads and emulates the fault suppression when the normal load
   faults. Check the results of all the addressing modes when running
   into unmapped memory. */

#define RR_HWCAP_SVE (1UL << 22)

#define MAX_VL 256

struct result {
  uint8_t z[MAX_VL];
  uint8_t ffr[MAX_VL / 8];
};

typedef void (*load_fn)(const void* base, uint64_t arg, struct result* out);

/* x0: base, x1: index (or pointer to the vector of offsets), x2: result */
#define LOAD_FN(name, setup, insn)                                             \
  void name(const void* base, uint64_t arg, struct result* out);               \
  __asm__(".arch_extension sve\n"                                              \
          ".text\n"                                                            \
          ".global " #name "\n" #name ":\n"                                    \
          "ptrue p0.b\n"                                                       \
          "ptrue p3.b\n"                                                       \
          "setffr\n"                                                           \
          "mov z0.d, #-1\n" setup "\n" insn "\n"                               \
          "rdffr p1.b\n"                                                       \
          "str z0, [x2]\n"                                                     \
          "add x3, x2, #256\n"                                                 \
          "str p1, [x3]\n"                                                     \
          "ret\n")

LOAD_FN(ff_b, "", "ldff1b z0.b, p0/z, [x0, x1]");
LOAD_FN(ff_b_base, "", "ldff1b z0.b, p0/z, [x0]");
LOAD_FN(nf_b, "", "ldnf1b z0.b, p0/z, [x0]");
LOAD_FN(nf_sw, "", "ldnf1sw z0.d, p0/z, [x0, #1, mul vl]");
LOAD_FN(ff_sh, "", "ldff1sh z0.s, p0/z, [x0, x1, lsl #1]");
LOAD_FN(ff_d, "", "ldff1d z0.d, p0/z, [x0, x1, lsl #3]");
/* The first x1 elements are inactive */
LOAD_FN(ff_b_skip, "whilelo p2.b, xzr, x1\n eor p0.b, p3/z, p3.b, p2.b",
        "ldff1b z0.b, p0/z, [x0]");
LOAD_FN(ff_gather_d, "ld1d z1.d, p3/z, [x1]", "ldff1d z0.d, p0/z, [x0, z1.d]");
LOAD_FN(ff_gather_d_scaled, "ld1d z1.d, p3/z, [x1]",
        "ldff1d z0.d, p0/z, [x0, z1.d, lsl #3]");
LOAD_FN(ff_gather_w_uxtw, "ld1w z1.s, p3/z, [x1]",
        "ldff1w z0.s, p0/z, [x0, z1.s, uxtw #2]");
LOAD_FN(ff_gather_sb_sxtw, "ld1d z1.d, p3/z, [x1]",
        "ldff1sb z0.d, p0/z, [x0, z1.d, sxtw]");
LOAD_FN(ff_gather_h_s_sxtw, "ld1w z1.s, p3/z, [x1]",
        "ldff1h z0.s, p0/z, [x0, z1.s, sxtw]");
LOAD_FN(ff_gather_imm_d, "ld1d z1.d, p3/z, [x1]",
        "ldff1d z0.d, p0/z, [z1.d, #8]");
LOAD_FN(ff_gather_imm_sh_s, "ld1w z1.s, p3/z, [x1]",
        "ldff1sh z0.s, p0/z, [z1.s, #2]");

uint64_t get_vl(void);
__asm__(".text\n.global get_vl\nget_vl:\nrdvl x0, #1\nret\n");

static size_t vl;
static char* hole;
static volatile int sink;

static uint64_t mem_value(const char* addr, int msize, int is_signed) {
  uint64_t v = 0;
  memcpy(&v, addr, msize);
  if (is_signed && msize < 8 && (v >> (msize * 8 - 1))) {
    v |= ~(uint64_t)0 << (msize * 8);
  }
  return v;
}

/* Check the result of loading elements of `esize` bytes from the given
   addresses, of which the first `skip` are inactive. */
static void check(const char* name, const struct result* r, int esize,
                  int msize, int is_signed, const char* const* addrs,
                  size_t skip) {
  size_t elements = vl / esize;
  size_t e;
  int faulted = 0;
  uint64_t ffr_bits = 0;
  uint64_t sum = 0;
  for (e = 0; e < elements; ++e) {
    size_t bit = e * esize;
    int ffr_bit = (r->ffr[bit / 8] >> (bit % 8)) & 1;
    uint64_t v = 0;
    uint64_t expected = 0;
    memcpy(&v, r->z + e * esize, esize);
    if (e >= skip && addrs[e] + msize > hole) {
      faulted = 1;
    }
    if (ffr_bit != !faulted) {
      atomic_printf("%s: element %d has FFR bit %d\n", name, (int)e, ffr_bit);
      test_assert(0);
    }
    if (faulted) {
      continue;
    }
    if (e >= skip) {
      expected = mem_value(addrs[e], msize, is_signed);
      if (esize < 8) {
        expected &= ((uint64_t)1 << (esize * 8)) - 1;
      }
    }
    if (v != expected) {
      atomic_printf("%s: element %d is %llx, expected %llx\n", name, (int)e,
                    (long long)v, (long long)expected);
      test_assert(0);
    }
    ffr_bits += ffr_bit;
    sum += v;
  }
  atomic_printf("%s: %d elements loaded, sum %llx\n", name, (int)ffr_bits,
                (long long)sum);
  /* Make the control flow depend on the result. */
  for (e = 0; e < ffr_bits + (sum & 7); ++e) {
    sink = sink + 1;
  }
}

static void contiguous(const char* name, load_fn fn, const char* base,
                       uint64_t index, const char* first, int esize, int msize,
                       int is_signed, size_t skip) {
  struct result r;
  const char* addrs[MAX_VL];
  size_t e;
  for (e = 0; e < vl / esize; ++e) {
    addrs[e] = first + e * msize;
  }
  memset(&r, 0x5a, sizeof(r));
  fn(base, index, &r);
  check(name, &r, esize, msize, is_signed, addrs, skip);
}

static sigjmp_buf jmp;
static volatile int got_segv;

static void segv_handler(__attribute__((unused)) int sig, siginfo_t* si,
                         __attribute__((unused)) void* ctx) {
  test_assert(si->si_addr == hole);
  got_segv = 1;
  siglongjmp(jmp, 1);
}

int main(void) {
  size_t ps = sysconf(_SC_PAGESIZE);
  char* mem;
  char* lazy;
  size_t i;
  size_t valid;
  struct result r;
  const char* addrs[MAX_VL];
  uint64_t offsets64[MAX_VL / 8];
  uint32_t offsets32[MAX_VL / 4];
  struct sigaction sa;

  if (!(getauxval(AT_HWCAP) & RR_HWCAP_SVE)) {
    atomic_puts("SVE not supported, skipping test");
    atomic_puts("EXIT-SUCCESS");
    return 0;
  }
  vl = get_vl();
  test_assert(vl <= MAX_VL);

  mem = mmap(NULL, 4 * ps, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS,
             -1, 0);
  test_assert(mem != MAP_FAILED);
  hole = mem + 2 * ps;
  /* Not unmapped, so that nothing else gets mapped there later. */
  test_assert(0 == mprotect(hole, 2 * ps, PROT_NONE));
  for (i = 0; i < 2 * ps; ++i) {
    mem[i] = (char)(i * 37 + (i >> 8) * 11 + 1);
  }

  /* Nothing faults */
  contiguous("ff_b all", ff_b, mem, 3, mem + 3, 1, 1, 0, 0);
  contiguous("nf_b all", nf_b, mem, 0, mem, 1, 1, 0, 0);

  /* Run into the hole with different numbers of valid elements. */
  for (valid = 1; valid < vl; valid += 3) {
    contiguous("ff_b", ff_b, hole - valid - 16, 16, hole - valid, 1, 1, 0, 0);
    contiguous("ff_b_base", ff_b_base, hole - valid, 0, hole - valid, 1, 1, 0,
               0);
    contiguous("nf_b", nf_b, hole - valid, 0, hole - valid, 1, 1, 0, 0);
    if (valid + 2 < vl) {
      /* The first active element is not the first element. */
      contiguous("ff_b_skip", ff_b_skip, hole - valid - 2, 2, hole - valid - 2,
                 1, 1, 0, 2);
    }
  }
  /* The first element of a non-fault load faults. */
  contiguous("nf_b none", nf_b, hole, 0, hole, 1, 1, 0, 0);
  /* The first active element is the only valid one */
  contiguous("ff_b_skip one", ff_b_skip, hole - 3, 2, hole - 3, 1, 1, 0, 2);

  /* [x0, #1, mul vl] is half a vector of 32-bit elements after x0. */
  contiguous("nf_sw", nf_sw, hole - vl / 2 - 4, 0, hole - 4, 8, 4, 1, 0);
  contiguous("nf_sw none", nf_sw, hole - vl / 2 + 1, 0, hole + 1, 8, 4, 1, 0);
  contiguous("ff_sh", ff_sh, hole - 5 - 2 * 7, 7, hole - 5, 4, 2, 1, 0);
  contiguous("ff_d", ff_d, hole - 12 - 8 * 100, 100, hole - 12, 8, 8, 0, 0);

  /* Gather loads where only the first element is valid. */
  for (i = 0; i < vl / 8; ++i) {
    offsets64[i] = i ? 16 + i * 4096 : (uint64_t)-8;
    addrs[i] = hole + offsets64[i];
  }
  memset(&r, 0x5a, sizeof(r));
  ff_gather_d(hole, (uintptr_t)offsets64, &r);
  check("ff_gather_d", &r, 8, 8, 0, addrs, 0);

  for (i = 0; i < vl / 8; ++i) {
    offsets64[i] = i ? i : (uint64_t)-2;
    addrs[i] = hole + offsets64[i] * 8;
  }
  memset(&r, 0x5a, sizeof(r));
  ff_gather_d_scaled(hole, (uintptr_t)offsets64, &r);
  check("ff_gather_d_scaled", &r, 8, 8, 0, addrs, 0);

  /* Only the low 32 bits of the offsets are used (as a signed number) */
  for (i = 0; i < vl / 8; ++i) {
    offsets64[i] = i ? 0x100000000ULL + i : 0x7fffffffffULL;
    addrs[i] = hole + (i ? (int64_t)i : -1);
  }
  memset(&r, 0x5a, sizeof(r));
  ff_gather_sb_sxtw(hole, (uintptr_t)offsets64, &r);
  check("ff_gather_sb_sxtw", &r, 8, 1, 1, addrs, 0);

  /* Unsigned 32-bit offsets, the first two elements are valid. */
  for (i = 0; i < vl / 4; ++i) {
    offsets32[i] = 0x80000000U + i;
    addrs[i] = hole - 8 + i * 4;
  }
  memset(&r, 0x5a, sizeof(r));
  ff_gather_w_uxtw(hole - 8 - 0x200000000LL, (uintptr_t)offsets32, &r);
  check("ff_gather_w_uxtw", &r, 4, 4, 0, addrs, 0);

  for (i = 0; i < vl / 4; ++i) {
    offsets32[i] = (uint32_t)(-6 + 2 * (int)i);
    addrs[i] = hole - 6 + 2 * (int)i;
  }
  memset(&r, 0x5a, sizeof(r));
  ff_gather_h_s_sxtw(hole, (uintptr_t)offsets32, &r);
  check("ff_gather_h_s_sxtw", &r, 4, 2, 0, addrs, 0);

  for (i = 0; i < vl / 8; ++i) {
    offsets64[i] = (uintptr_t)hole - 16 + i * 8;
    addrs[i] = hole - 8 + i * 8;
  }
  memset(&r, 0x5a, sizeof(r));
  ff_gather_imm_d(NULL, (uintptr_t)offsets64, &r);
  check("ff_gather_imm_d", &r, 8, 8, 0, addrs, 0);

  /* 32-bit addresses. Map something there. */
  {
    char* low = mmap((void*)0x10000, ps, PROT_READ | PROT_WRITE,
                     MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE, -1, 0);
    if (low == (void*)0x10000) {
      char* saved_hole = hole;
      memcpy(low, mem, ps);
      hole = low + ps;
      for (i = 0; i < vl / 4; ++i) {
        offsets32[i] = (uintptr_t)hole - 8 + i * 2;
        addrs[i] = hole - 6 + i * 2;
      }
      memset(&r, 0x5a, sizeof(r));
      ff_gather_imm_sh_s(NULL, (uintptr_t)offsets32, &r);
      check("ff_gather_imm_sh_s", &r, 4, 2, 1, addrs, 0);
      hole = saved_hole;
    }
  }

  /* Memory that is mapped but that was never touched. The load is allowed
     to stop there, but that is not something that can be
     reproduced so rr makes it never happen. */
  lazy = mmap(NULL, 2 * ps, PROT_READ | PROT_WRITE,
              MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
  test_assert(lazy != MAP_FAILED);
  memset(lazy, 1, ps);
  memset(&r, 0x5a, sizeof(r));
  ff_b_base(lazy + ps - 5, 0, &r);
  valid = 0;
  for (i = 0; i < vl; ++i) {
    valid += (r.ffr[i / 8] >> (i % 8)) & 1;
  }
  atomic_printf("untouched page: %d elements loaded\n", (int)valid);
  test_assert(valid >= 5);
  if (running_under_rr()) {
    test_assert(valid == vl);
  }
  for (i = 0; i < valid; ++i) {
    sink = sink + 1;
  }

  /* A fault on the first active element is a real fault. */
  sa.sa_sigaction = segv_handler;
  sa.sa_flags = SA_SIGINFO;
  sigemptyset(&sa.sa_mask);
  test_assert(0 == sigaction(SIGSEGV, &sa, NULL));
  if (!sigsetjmp(jmp, 1)) {
    ff_b_base(hole, 0, &r);
    test_assert(0 && "Should have faulted");
  }
  test_assert(got_segv == 1);
  got_segv = 0;
  if (!sigsetjmp(jmp, 1)) {
    ff_b_skip(hole - 2, 2, &r);
    test_assert(0 && "Should have faulted");
  }
  test_assert(got_segv == 1);

  atomic_puts("EXIT-SUCCESS");
  return 0;
}

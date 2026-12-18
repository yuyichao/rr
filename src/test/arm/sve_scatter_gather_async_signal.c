/* -*- Mode: C; tab-width: 8; c-basic-offset: 2; indent-tabs-mode: nil; -*- */

#include "util.h"

#include <sys/auxv.h>

/* An SVE load or store that faults partway is restarted from the first
   element once the fault is handled, so nothing in the register state
   records its progress. The architecture leaves the memory at the active
   elements of a faulting store, and the destination register of a faulting
   load, UNKNOWN until the restarted instruction completes. A signal that
   becomes pending while the kernel handles the fault is delivered at the
   start of the instruction, and its handler could observe that partial
   state. rr replays the signal at the start of the instruction without
   running any of it, so a core that exposes partial state would make
   replay diverge (silently, for a store).

   Every element of every gather/scatter here, and the second half of every
   contiguous load/store, is on a page that isn't mapped in yet, so the
   timer signal often arrives in the middle of the instruction. The handler
   counts how many elements it finds done, and does work that depends on
   it, so if record and replay disagree, replay fails. On the cores tested
   so far the handler always finds no elements done. */

#define RR_HWCAP_SVE (1UL << 22)

#define NPAGES 2048
#define MIN_LANDED 100
#define MAX_ROUNDS 2000
#define MAX_LANES (2048 / 32)

#define SVE_MAGIC 0x53564501
#define EXTRA_MAGIC 0x45585401

enum { SCATTER, GATHER, CSTORE, CLOAD, NKINDS };
static const char* const kind_names[NKINDS] = { "scatter", "gather",
                                                "contiguous store",
                                                "contiguous load" };

size_t sve_vl(void);
void sve_scatter(uint32_t* base, const uint32_t* idx, const uint32_t* vals);
void sve_gather(const uint32_t* base, const uint32_t* idx, uint32_t* out);
void sve_cstore(uint32_t* addr, const uint32_t* vals);
void sve_cload(const uint32_t* addr, uint32_t* out);
extern char scatter_insn[], gather_insn[], cstore_insn[], cload_insn[];

/* Each function writes z0, z1 and p0, which are all caller saved. The
   instruction under test uses p0 = all true, z0 = offsets in elements and
   z1 = the values stored or the destination, which starts as all ones. */
__asm__(".arch_extension sve\n"
        ".text\n"
        ".global sve_vl\n"
        "sve_vl:\n"
        "rdvl x0, #1\n"
        "ret\n"
        ".global sve_scatter\n"
        "sve_scatter:\n"
        "ptrue p0.s\n"
        "ld1w {z0.s}, p0/z, [x1]\n"
        "ld1w {z1.s}, p0/z, [x2]\n"
        ".global scatter_insn\n"
        "scatter_insn:\n"
        "st1w {z1.s}, p0, [x0, z0.s, uxtw #2]\n"
        "ret\n"
        ".global sve_gather\n"
        "sve_gather:\n"
        "ptrue p0.s\n"
        "ld1w {z0.s}, p0/z, [x1]\n"
        "mov z1.s, #-1\n"
        ".global gather_insn\n"
        "gather_insn:\n"
        "ld1w {z1.s}, p0/z, [x0, z0.s, uxtw #2]\n"
        "st1w {z1.s}, p0, [x2]\n"
        "ret\n"
        ".global sve_cstore\n"
        "sve_cstore:\n"
        "ptrue p0.s\n"
        "ld1w {z1.s}, p0/z, [x1]\n"
        ".global cstore_insn\n"
        "cstore_insn:\n"
        "st1w {z1.s}, p0, [x0]\n"
        "ret\n"
        ".global sve_cload\n"
        "sve_cload:\n"
        "ptrue p0.s\n"
        "mov z1.s, #-1\n"
        ".global cload_insn\n"
        "cload_insn:\n"
        "ld1w {z1.s}, p0/z, [x0]\n"
        "st1w {z1.s}, p0, [x1]\n"
        "ret\n");

static size_t vl;
static size_t nlanes;
/* The instruction in progress, for the handler */
static uint32_t* volatile cur_base;
static const uint32_t* volatile cur_idx;
static const uint32_t* volatile cur_vals;

static int landed[NKINDS];
static int partial[NKINDS];
static int done_elements[NKINDS];
static volatile uint64_t work;

/* The saved value of z1 in the signal frame, or NULL if the frame doesn't
   have the SVE registers. */
static const uint32_t* saved_z1(ucontext_t* uc) {
  uint8_t* p = (uint8_t*)uc->uc_mcontext.__reserved;
  uint8_t* end = p + sizeof(uc->uc_mcontext.__reserved);
  while (p + 8 <= end) {
    uint32_t magic = *(uint32_t*)p;
    uint32_t size = *(uint32_t*)(p + 4);
    if (magic == 0) {
      return NULL;
    }
    if (magic == SVE_MAGIC) {
      uint16_t frame_vl = *(uint16_t*)(p + 8);
      /* A record with only the header has no registers */
      if (frame_vl != vl || size <= 16) {
        return NULL;
      }
      /* The registers start after the 16 byte header, Z0 to Z31 first. */
      return (const uint32_t*)(p + 16 + vl);
    }
    if (magic == EXTRA_MAGIC) {
      uint8_t* datap = (uint8_t*)(uintptr_t)*(uint64_t*)(p + 8);
      end = datap + *(uint32_t*)(p + 16);
      p = datap;
      continue;
    }
    test_assert(size >= 8);
    p += size;
  }
  return NULL;
}

static void handler(__attribute__((unused)) int sig,
                    __attribute__((unused)) siginfo_t* si, void* ctx) {
  ucontext_t* uc = ctx;
  char* pc = (char*)uc->uc_mcontext.pc;
  int kind;
  if (pc == scatter_insn) {
    kind = SCATTER;
  } else if (pc == gather_insn) {
    kind = GATHER;
  } else if (pc == cstore_insn) {
    kind = CSTORE;
  } else if (pc == cload_insn) {
    kind = CLOAD;
  } else {
    return;
  }
  ++landed[kind];

  int done = 0;
  if (kind == SCATTER || kind == CSTORE) {
    for (size_t i = 0; i < nlanes; ++i) {
      uint32_t* addr = kind == SCATTER ? cur_base + cur_idx[i] : cur_base + i;
      if (*addr == cur_vals[i]) {
        ++done;
      }
    }
  } else {
    const uint32_t* z1 = saved_z1(uc);
    test_assert(z1 != NULL);
    for (size_t i = 0; i < nlanes; ++i) {
      if (z1[i] != 0xffffffff) {
        ++done;
      }
    }
  }
  if (done) {
    ++partial[kind];
    done_elements[kind] += done;
  }
  /* Make the number of branches depend on what was observed, so that a
     difference between record and replay is a divergence. */
  for (int i = 0; i < done * 100; ++i) {
    work = work + i;
  }
}

int main(void) {
  if (!(getauxval(AT_HWCAP) & RR_HWCAP_SVE)) {
    atomic_puts("SVE not supported, skipping");
    atomic_puts("EXIT-SUCCESS");
    return 0;
  }
  vl = sve_vl();
  nlanes = vl / 4;
  test_assert(nlanes >= 4 && nlanes <= MAX_LANES);

  size_t page_size = sysconf(_SC_PAGESIZE);
  size_t len = NPAGES * page_size;
  char* region = mmap(NULL, len, PROT_READ | PROT_WRITE,
                      MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
  test_assert(region != MAP_FAILED);
  madvise(region, len, MADV_NOHUGEPAGE);

  struct sigaction sa;
  memset(&sa, 0, sizeof(sa));
  sa.sa_sigaction = handler;
  sa.sa_flags = SA_SIGINFO | SA_RESTART;
  test_assert(0 == sigaction(SIGALRM, &sa, NULL));
  struct itimerval timer = { { 0, 200 }, { 0, 200 } };
  test_assert(0 == setitimer(ITIMER_REAL, &timer, NULL));

  uint32_t idx[MAX_LANES];
  for (size_t i = 0; i < nlanes; ++i) {
    idx[i] = i * (page_size / sizeof(uint32_t));
  }
  int round;
  for (round = 0; round < MAX_ROUNDS; ++round) {
    int kind = round % NKINDS;
    if (kind == 0) {
      int enough = 1;
      for (int k = 0; k < NKINDS; ++k) {
        enough = enough && landed[k] >= MIN_LANDED;
      }
      if (enough) {
        break;
      }
    }
    /* Drop all the pages so that every element faults again */
    test_assert(0 == madvise(region, len, MADV_DONTNEED));
    /* Gathers and scatters use nlanes pages each, contiguous accesses
       straddle the boundary between two pages. */
    size_t step = kind == SCATTER || kind == GATHER ? nlanes : 2;
    for (size_t pos = 0; pos + step <= NPAGES; pos += step) {
      uint32_t vals[MAX_LANES];
      uint32_t out[MAX_LANES];
      uint32_t* base = (uint32_t*)(region + pos * page_size);
      if (kind == CSTORE || kind == CLOAD) {
        base = (uint32_t*)(region + (pos + 1) * page_size - vl / 2);
      }
      for (size_t i = 0; i < nlanes; ++i) {
        vals[i] = round * NPAGES + pos + i + 1;
      }
      cur_base = base;
      cur_idx = idx;
      cur_vals = vals;
      switch (kind) {
        case SCATTER:
          sve_scatter(base, idx, vals);
          for (size_t i = 0; i < nlanes; ++i) {
            test_assert(base[idx[i]] == vals[i]);
          }
          break;
        case GATHER:
          sve_gather(base, idx, out);
          for (size_t i = 0; i < nlanes; ++i) {
            test_assert(out[i] == 0);
          }
          break;
        case CSTORE:
          sve_cstore(base, vals);
          for (size_t i = 0; i < nlanes; ++i) {
            test_assert(base[i] == vals[i]);
          }
          break;
        case CLOAD:
          sve_cload(base, out);
          for (size_t i = 0; i < nlanes; ++i) {
            test_assert(out[i] == 0);
          }
          break;
      }
      cur_base = NULL;
    }
  }

  struct itimerval stop = { { 0, 0 }, { 0, 0 } };
  test_assert(0 == setitimer(ITIMER_REAL, &stop, NULL));
  atomic_printf("%d rounds\n", round);
  for (int kind = 0; kind < NKINDS; ++kind) {
    atomic_printf("%s: %d signals on the instruction, %d with %d elements "
                  "done\n", kind_names[kind], landed[kind], partial[kind],
                  done_elements[kind]);
  }
  atomic_puts("EXIT-SUCCESS");
  return 0;
}

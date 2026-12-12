/* -*- Mode: C; tab-width: 8; c-basic-offset: 2; indent-tabs-mode: nil; -*- */

#include "util.h"

#include <sys/auxv.h>

/* Test that the debugger can see the SVE and SME registers. */

#define RR_HWCAP_SVE (1UL << 22)
#define RR_HWCAP2_SME (1UL << 23)

/* The SME instructions are encoded by hand since not all the assemblers
   that we want to support know about them. */
#define SMSTART ".inst 0xd503477f\n"
#define SMSTOP ".inst 0xd503467f\n"
/* ldr za[w12, 0], [x0] */
#define LDR_ZA_W12_X0 ".inst 0xe1000000\n"

int has_sme;

void breakpoint_sve(void);
void breakpoint_sme(void);
void breakpoint_done(void);
/* Load recognizable values into the registers and call the functions above
   with them, the second one in streaming mode with ZA enabled. */
void load_and_break(const uint8_t* pattern, int sme);

__asm__(".pushsection .text\n"
        ".arch armv8-a+sve\n"
        ".type breakpoint_sve, %function\n"
        "breakpoint_sve:\n"
        "ret\n"
        ".type breakpoint_sme, %function\n"
        "breakpoint_sme:\n"
        "ret\n"
        ".type breakpoint_done, %function\n"
        "breakpoint_done:\n"
        "ret\n"
        ".global load_and_break\n"
        ".type load_and_break, %function\n"
        "load_and_break:\n"
        "stp x29, x30, [sp, #-32]!\n"
        "mov x29, sp\n"
        "stp x19, x20, [sp, #16]\n"
        "mov x19, x0\n"
        "mov x20, x1\n"
        "ptrue p0.b\n"
        "ld1b z0.b, p0/z, [x19]\n"
        "pfalse p1.b\n"
        "ptrue p2.h\n"
        "setffr\n"
        "bl breakpoint_sve\n"
        "cbz x20, 1f\n"
        SMSTART
        "ptrue p0.b\n"
        "ld1b z1.b, p0/z, [x19]\n"
        "ptrue p3.s\n"
        "mov w12, #1\n"
        "mov x0, x19\n"
        LDR_ZA_W12_X0
        "bl breakpoint_sme\n"
        SMSTOP
        "1:\n"
        "bl breakpoint_done\n"
        "ldp x19, x20, [sp, #16]\n"
        "ldp x29, x30, [sp], #32\n"
        "ret\n"
        ".popsection\n");

int main(void) {
  uint8_t pattern[256];
  int i;

  /* check_gdb_sve.run doesn't run this without SVE. */
  test_assert(getauxval(AT_HWCAP) & RR_HWCAP_SVE);
  has_sme = !!(getauxval(AT_HWCAP2) & RR_HWCAP2_SME);

  for (i = 0; i < 256; ++i) {
    pattern[i] = i + 1;
  }
  load_and_break(pattern, has_sme);

  atomic_puts("EXIT-SUCCESS");
  return 0;
}

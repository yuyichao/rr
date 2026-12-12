/* -*- Mode: C++; tab-width: 8; c-basic-offset: 2; indent-tabs-mode: nil; -*- */

#ifndef RR_AARCH64_FIRST_FAULT_H_
#define RR_AARCH64_FIRST_FAULT_H_

#include <stdint.h>

namespace rr {

class ExtraRegisters;
class Registers;
class Task;

/**
 * SVE first-fault (LDFF1*) and non-fault (LDNF1*) loads suppress faults and
 * report them in the FFR register instead. Whether an access faults depends on
 * things that we can't control or observe (e.g. whether a mapped page is
 * present in the page table), so these instructions are not deterministic.
 *
 * We replace them with the equivalent LD1* instruction, which has the same
 * encoding size and operands and behaves identically when nothing faults.
 * A mapped but non-present page is then simply faulted in by the kernel.
 * When the LD1 does fault (for a reason the tracee can observe, i.e. the
 * memory really isn't accessible) we get a signal and emulate what the
 * original instruction would have done.
 */

/**
 * Returns true if `insn` is a first-fault or non-fault load, and sets
 * `*ld1` to the instruction to replace it with.
 */
bool aarch64_is_ff_load(uint32_t insn, uint32_t* ld1);

/**
 * Returns true if `insn` reads FFR (RDFFR or RDFFRS) or sets it
 * (SETFFR or WRFFR). Code that uses first-fault loads needs these nearby.
 */
bool aarch64_is_ffr_access(uint32_t insn);

/**
 * `t` got a SIGSEGV/SIGBUS executing the LD1 that replaced the first-fault
 * or non-fault load `insn`. Emulate `insn`, updating `regs` and `extra_regs`
 * (but not writing them to the task). Returns false if the signal should be
 * delivered to the tracee instead (as it would have been for `insn`).
 */
bool aarch64_emulate_ff_load(Task* t, uint32_t insn, Registers& regs,
                             ExtraRegisters& extra_regs);

} // namespace rr

#endif /* RR_AARCH64_FIRST_FAULT_H_ */

/* -*- Mode: C++; tab-width: 8; c-basic-offset: 2; indent-tabs-mode: nil; -*- */

#ifndef RR_FIRST_FAULT_PATCHER_H_
#define RR_FIRST_FAULT_PATCHER_H_

#include <stdint.h>

#include <map>
#include <utility>
#include <vector>

#include "remote_code_ptr.h"
#include "remote_ptr.h"

namespace rr {

class Task;

/**
 * A set of addresses stored as disjoint ranges.
 */
class AddressRangeSet {
public:
  typedef std::pair<uintptr_t, uintptr_t> Range;

  bool empty() const { return ranges.empty(); }
  void add(uintptr_t start, uintptr_t end);
  void erase(uintptr_t start, uintptr_t end);
  bool contains(uintptr_t addr) const;
  bool intersects(uintptr_t start, uintptr_t end) const;
  /** The parts of [start, end) that are in the set */
  std::vector<Range> intersection(uintptr_t start, uintptr_t end) const;
  /** The parts of [start, end) that are not in the set */
  std::vector<Range> difference(uintptr_t start, uintptr_t end) const;
  std::vector<Range> all() const {
    return std::vector<Range>(ranges.begin(), ranges.end());
  }

private:
  // start -> end
  std::map<uintptr_t, uintptr_t> ranges;
};

/**
 * Makes sure that the tracees of an address space never execute an SVE
 * first-fault or non-fault load (see AArch64FirstFault.h) by replacing those
 * in all executable memory.
 *
 * Code that can't change while it's executable (no writable mapping of the
 * same memory exists) is scanned and patched once, when it's mapped.
 *
 * To deal with code that can be written while it is executable (i.e. JITs
 * that use RWX memory, or map the same memory twice as RW and RX), we make
 * sure that such a page is never executable and writable at the same time
 * by removing permissions behind the tracee's back.
 * Each such executable page is either
 * - "dirty": it has unknown contents and we have made it non-executable.
 *   Executing it produces a SIGSEGV, which we handle by scanning and patching
 *   the page and making it "clean".
 * - "clean": it has been patched and we have removed the write permission
 *   from all writable mappings of it. Writing to it produces a
 *   SIGSEGV, which we handle by making the page "dirty" again.
 * Those signals are recorded as EV_INSTRUCTION_TRAP and we make the same
 * changes when we replay them. Everything here is a deterministic function of
 * the tracee state so it runs the same way during recording and replay,
 * and nothing other than those events needs to be recorded.
 */
class FirstFaultPatcher {
public:
  /**
   * The mappings in [start, end) changed in a way that makes the kernel
   * forget our changes to their protection. `interesting` is false
   * if the change can't affect anything unless the range was known to us.
   */
  void note_change(remote_ptr<void> start, remote_ptr<void> end,
                   bool interesting);
  /**
   * We wrote to [start, end) ourselves (e.g. the results of a syscall).
   * We can write to memory that the tracee can't.
   */
  void note_written(remote_ptr<void> start, remote_ptr<void> end);
  /**
   * The contents of [start, end) were replaced (or unmapped).
   */
  void note_replaced(remote_ptr<void> start, remote_ptr<void> end);
  /**
   * The mapping at [start, end) is about to be moved to `new_start`.
   */
  void note_moving(remote_ptr<void> start, remote_ptr<void> end,
                   remote_ptr<void> new_start);
  /**
   * The move announced with `note_moving` to [start, end) is done.
   * If `unknown_protection` is true, the new mapping may have a kernel
   * protection that differs from the one we have recorded.
   */
  void note_moved(remote_ptr<void> start, remote_ptr<void> end,
                  bool unknown_protection);
  /**
   * Returns true if we have changed the protection of anything in the range.
   */
  bool has_changed_protection(remote_ptr<void> start,
                              remote_ptr<void> end) const;
  /**
   * `prot` is the new protection of a `shared` mapping. Returns true if
   * that might be interesting.
   */
  bool is_interesting(int prot, bool shared) const;

  bool needs_update() const { return pending; }
  /**
   * Bring everything up to date after mapping changes. `t` must be able to
   * perform remote syscalls.
   */
  void update(Task* t);

  /**
   * Called when `t` got a SIGSEGV for accessing `addr`. Returns true if we
   * caused that and have fixed it, in which case the instruction should be
   * restarted.
   */
  bool handle_fault(Task* t, remote_ptr<void> addr);

  /**
   * If the instruction at `ip` is one that we replaced, returns true and sets
   * `*insn` to the original instruction.
   */
  bool original_instruction(Task* t, remote_code_ptr ip, uint32_t* insn);

  /**
   * Returns true if the tracee should not buffer any mprotect syscalls.
   */
  bool must_trace_mprotect() const { return !nx.empty() || !ro.empty(); }

  class Remote;

private:
  struct Map;
  struct Maps;

  int real_prot(const Map& m, uintptr_t addr) const;
  void set_real_prot(Remote& remote, const Maps& maps,
                     uintptr_t start, uintptr_t end);
  void scan(Remote& remote, const Maps& maps, uintptr_t start,
            uintptr_t end);
  bool write_code(Remote& remote, const Maps& maps,
                  uintptr_t addr, uint32_t insn);
  void update_trace_mprotect_flag(Task* t);

  // Pages that we made non-executable ("dirty")
  AddressRangeSet nx;
  // Pages that we made non-writable (the writable mappings of "clean" pages)
  AddressRangeSet ro;
  // Executable pages that have been scanned and are still executable.
  AddressRangeSet scanned;
  // Ranges that need to be reset to our recorded protection.
  AddressRangeSet unknown_prot;
  // Scanned pages that we wrote to and need to scan again.
  AddressRangeSet rescan;
  bool scanning = false;
  // The instructions that we have replaced: address -> original instruction
  std::map<remote_ptr<void>, uint32_t> patches;
  // Instructions that are being moved by mremap, with their new address.
  std::map<remote_ptr<void>, uint32_t> moving_patches;
  bool pending = false;
  // True if we've ever seen an executable shared mapping
  bool seen_shared_exec = false;
  bool trace_mprotect_flag = false;
};

} // namespace rr

#endif /* RR_FIRST_FAULT_PATCHER_H_ */

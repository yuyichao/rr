/* -*- Mode: C++; tab-width: 8; c-basic-offset: 2; indent-tabs-mode: nil; -*- */

#ifndef RR_BLOCK_STEP_H_
#define RR_BLOCK_STEP_H_

#include <memory>
#include <unordered_map>
#include <vector>

#include "Ticks.h"
#include "remote_code_ptr.h"

namespace rr {

class AddressSpace;
class ReplayTask;

/**
 * Helps run a task through code in big steps while tracking exactly where
 * its tick count changes, as single-stepping would.
 *
 * Branches (the instructions that change the tick count) are emulated, and
 * the code between them is run by resuming the task with a breakpoint at
 * the next branch. The breakpoints stay in place until remove_stops() and
 * decoded instructions are cached, so going round a loop again costs one
 * resume per block and no memory reads.
 *
 * Only for code that doesn't change while we're stepping it. Only
 * implemented for aarch64; elsewhere supported() is false.
 */
class BlockStepper {
public:
  explicit BlockStepper(ReplayTask* t);
  ~BlockStepper() { remove_stops(); }

  bool supported() const { return supported_; }

  /**
   * Whether execution stops at |addr| anyway, because of a breakpoint or an
   * exec watchpoint that isn't ours.
   */
  bool is_existing_stop(ReplayTask* t, remote_code_ptr addr);

  /**
   * If the instruction at |t|'s ip is a branch whose effect we know and
   * that doesn't take the tick count past |ticks_limit|, emulate it.
   */
  bool emulate_branch(ReplayTask* t, Ticks ticks_limit);

  /**
   * Where to stop to run |t| from its ip to just before the next branch,
   * or, if it's at a branch we can't emulate (e.g. an indirect branch), to
   * run that branch (which counts at most one tick) and the code after it.
   * The latter only if |ticks_left| is more than 1. Returns null if |t|
   * should be single-stepped instead.
   */
  remote_code_ptr next_stop(ReplayTask* t, Ticks ticks_left);

  /** Put a breakpoint at |addr| until remove_stops(). */
  void add_stop(ReplayTask* t, remote_code_ptr addr);
  bool is_our_stop(remote_code_ptr addr) const {
    return stops.count(addr.register_value()) != 0;
  }
  void remove_stops();

private:
  bool insn_at(ReplayTask* t, remote_code_ptr addr, uint32_t* insn);
  remote_code_ptr block_end(ReplayTask* t, remote_code_ptr addr);

  bool supported_;
  std::shared_ptr<AddressSpace> vm;
  std::vector<std::pair<uintptr_t, size_t>> exec_watches;
  // Our breakpoints, and whether there was already a stop there.
  std::unordered_map<uintptr_t, bool> stops;
  std::unordered_map<uintptr_t, uint32_t> insns;
  std::unordered_map<uintptr_t, remote_code_ptr> block_ends;
};

} // namespace rr

#endif /* RR_BLOCK_STEP_H_ */

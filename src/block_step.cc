/* -*- Mode: C++; tab-width: 8; c-basic-offset: 2; indent-tabs-mode: nil; -*- */

#include "block_step.h"

#include <sys/auxv.h>
#include <sys/mman.h>

#include <algorithm>

#include "AddressSpace.h"
#include "PerfCounters.h"
#include "ReplayTask.h"
#include "log.h"

using namespace std;

namespace rr {

/* How far to look for the end of a block. Stopping without reaching it
   is fine, it just costs an extra stop. */
static const size_t MAX_BLOCK_BYTES = 1024;

/* The code at and after |addr| that is in one executable mapping, up to
   |max_bytes|, without our breakpoints or anyone else's. */
static size_t read_code(ReplayTask* t, remote_code_ptr addr, uint8_t* buf,
                        size_t max_bytes) {
  remote_ptr<uint8_t> p = addr.to_data_ptr<uint8_t>();
  if (!t->vm()->has_mapping(p)) {
    return 0;
  }
  auto& km = t->vm()->mapping_of(p).map;
  if (!(km.prot() & PROT_EXEC)) {
    return 0;
  }
  size_t len = min<size_t>(max_bytes, km.end() - p);
  ssize_t nread = t->read_bytes_fallible(p, len, buf);
  if (nread <= 0) {
    return 0;
  }
  t->vm()->replace_breakpoints_with_original_values(buf, nread, p);
  return nread;
}

/* AArch64 */

static bool aarch64_is_block_end(uint32_t insn) {
  // Everything in the "branches, exception generating and system
  // instructions" group (op0 = x101), except the system instructions below
  // that are known not to change control flow.
  if ((insn & 0x1c000000) != 0x14000000) {
    return false;
  }
  // Hints (NOP, BTI, PACIASP, ...)
  if ((insn & 0xfffff01f) == 0xd503201f) {
    return false;
  }
  // CLREX, DSB, DMB, SB (but not ISB)
  uint32_t barrier = insn & 0xfffff0ff;
  if (barrier == 0xd503305f || barrier == 0xd503309f ||
      barrier == 0xd50330bf || barrier == 0xd50330ff) {
    return false;
  }
  // MRS, MSR (register), SYS
  if ((insn & 0xfff00000) == 0xd5300000 || (insn & 0xfff00000) == 0xd5100000 ||
      (insn & 0xfff80000) == 0xd5080000) {
    return false;
  }
  return true;
}

#ifndef HWCAP2_BTI
#define HWCAP2_BTI (1 << 17)
#endif

/* Without FEAT_BTI, PSTATE.BTYPE is RES0, so indirect branches leave it 0. */
static bool aarch64_has_bti() {
  static bool has_bti = getauxval(AT_HWCAP2) & HWCAP2_BTI;
  return has_bti;
}

static int64_t sign_extend(uint64_t v, int bits) {
  return (int64_t)(v << (64 - bits)) >> (64 - bits);
}

static bool aarch64_condition_holds(uint32_t cond, uintptr_t pstate) {
  bool n = pstate & (1u << 31);
  bool z = pstate & (1u << 30);
  bool c = pstate & (1u << 29);
  bool v = pstate & (1u << 28);
  bool result;
  switch (cond >> 1) {
    case 0: result = z; break;              // EQ/NE
    case 1: result = c; break;              // CS/CC
    case 2: result = n; break;              // MI/PL
    case 3: result = v; break;              // VS/VC
    case 4: result = c && !z; break;        // HI/LS
    case 5: result = n == v; break;         // GE/LT
    case 6: result = n == v && !z; break;   // GT/LE
    default: return true;                   // AL/NV
  }
  return (cond & 1) ? !result : result;
}

/* BR, BLR or RET (without pointer authentication), returning the target
   register. */
static bool aarch64_indirect_branch(uint32_t insn, uint32_t* rn) {
  uint32_t without_rn = insn & 0xfffffc1f;
  if (without_rn != 0xd61f0000 &&  // BR
      without_rn != 0xd63f0000 &&  // BLR
      without_rn != 0xd65f0000) {  // RET
    return false;
  }
  *rn = (insn >> 5) & 0x1f;
  return true;
}

/* What a branch does. */
struct BranchEffect {
  uintptr_t target;
  Ticks ticks;
  // PSTATE.BTYPE after the branch.
  uint32_t btype = 0;
  bool link = false;
};

static bool aarch64_branch_effect(ReplayTask* t, uint32_t i, uintptr_t pc,
                                  BranchEffect* e) {
  const Registers& regs = t->regs();
  // Right after an indirect branch, executing this instruction may raise a
  // branch target exception (BTI), so leave it to the CPU.
  if (regs.pstate() & 0xc00) {
    return false;
  }
  // The source register of CBZ/CBNZ/TBZ/TBNZ; 31 is the zero register.
  uint32_t rt = i & 0x1f;
  uintptr_t rt_value = rt == 31 ? 0 : regs.x(rt);
  bool conditional = true;
  bool taken;
  int64_t offset;
  uint32_t rn;
  if ((i & 0x7c000000) == 0x14000000) {
    // B, BL
    e->link = i & 0x80000000;
    e->target = pc + sign_extend(i & 0x3ffffff, 26) * 4;
    e->ticks = e->link ? PerfCounters::ticks_for_direct_call(t)
                       : PerfCounters::ticks_for_unconditional_direct_branch(t);
    conditional = false;
  } else if ((i & 0xff000000) == 0x54000000) {
    // B.cond, BC.cond
    offset = sign_extend((i >> 5) & 0x7ffff, 19);
    taken = aarch64_condition_holds(i & 0xf, regs.pstate());
  } else if ((i & 0x7e000000) == 0x34000000) {
    // CBZ, CBNZ
    offset = sign_extend((i >> 5) & 0x7ffff, 19);
    uintptr_t value = (i & 0x80000000) ? rt_value : (uint32_t)rt_value;
    taken = (i & 0x01000000) ? value != 0 : value == 0;
  } else if ((i & 0x7e000000) == 0x36000000) {
    // TBZ, TBNZ
    offset = sign_extend((i >> 5) & 0x3fff, 14);
    uint32_t bit = ((i >> 26) & 0x20) | ((i >> 19) & 0x1f);
    bool set = (rt_value >> bit) & 1;
    taken = (i & 0x01000000) ? set : !set;
  } else if (aarch64_indirect_branch(i, &rn) && rn != 31) {
    e->target = regs.x(rn);
    e->ticks = PerfCounters::ticks_for_unconditional_indirect_branch(t);
    conditional = false;
    switch (i & 0xfffffc1f) {
      case 0xd63f0000: // BLR
        e->link = true;
        e->btype = 2;
        break;
      case 0xd61f0000: // BR
        // Setting BTYPE for other registers depends on whether this page is
        // guarded, so leave those to the CPU.
        if (rn != 16 && rn != 17) {
          return false;
        }
        e->btype = 1;
        break;
    }
    // Leave misaligned and tagged targets to the CPU too.
    if ((e->target & 3) || (e->target >> 56)) {
      return false;
    }
  } else {
    return false;
  }
  if (conditional) {
    if (taken) {
      e->target = pc + offset * 4;
      e->ticks = PerfCounters::ticks_for_taken_conditional_branch(t);
    } else {
      e->target = pc + 4;
      if (!PerfCounters::ticks_for_not_taken_conditional_branch(t,
                                                                &e->ticks)) {
        return false;
      }
    }
  }
  return true;
}

BlockStepper::BlockStepper(ReplayTask* t)
    : supported_(t->arch() == aarch64), vm(t->vm()) {
  for (auto& w : vm->all_watchpoints()) {
    if (w.type == WATCH_EXEC) {
      exec_watches.push_back(make_pair(w.addr.as_int(),
                                       max<size_t>(w.num_bytes, 1)));
    }
  }
}

bool BlockStepper::is_existing_stop(ReplayTask*, remote_code_ptr addr) {
  auto it = stops.find(addr.register_value());
  if (it != stops.end()) {
    return it->second;
  }
  if (vm->get_breakpoint_type_at_addr(addr) != BKPT_NONE) {
    return true;
  }
  uintptr_t a = addr.register_value();
  for (auto& w : exec_watches) {
    if (a >= w.first && a - w.first < w.second) {
      return true;
    }
  }
  return false;
}

bool BlockStepper::insn_at(ReplayTask* t, remote_code_ptr addr,
                           uint32_t* insn) {
  uintptr_t a = addr.register_value();
  auto it = insns.find(a);
  if (it != insns.end()) {
    *insn = it->second;
    return true;
  }
  if ((a & 3) || read_code(t, addr, (uint8_t*)insn, 4) != 4) {
    return false;
  }
  insns[a] = *insn;
  return true;
}

bool BlockStepper::emulate_branch(ReplayTask* t, Ticks ticks_limit) {
  remote_code_ptr ip = t->ip();
  uint32_t insn;
  BranchEffect e;
  if (!insn_at(t, ip, &insn) ||
      !aarch64_branch_effect(t, insn, ip.register_value(), &e) ||
      t->tick_count() + e.ticks > ticks_limit) {
    return false;
  }
  LOG(debug) << "Emulating branch at " << ip << " to "
             << remote_code_ptr(e.target);
  Registers r = t->regs();
  r.set_ip(remote_code_ptr(e.target));
  if (e.link) {
    r.set_x(30, ip.register_value() + 4);
  }
  uintptr_t btype = aarch64_has_bti() ? e.btype : 0;
  r.set_pstate((r.pstate() & ~(uintptr_t)0xc00) | (btype << 10));
  t->set_regs(r);
  t->set_tick_count(t->tick_count() + e.ticks);
  return true;
}

/* The first instruction at or after |addr| that ends a block, or that has a
   breakpoint, or the instruction after the last one we looked at. Returns
   null if the code at |addr| can't be read. */
remote_code_ptr BlockStepper::block_end(ReplayTask* t, remote_code_ptr addr) {
  uintptr_t a = addr.register_value();
  auto it = block_ends.find(a);
  if (it != block_ends.end()) {
    return it->second;
  }
  remote_code_ptr end;
  uint32_t code[MAX_BLOCK_BYTES / 4];
  size_t n = (a & 3) ? 0 : read_code(t, addr, (uint8_t*)code, sizeof(code)) / 4;
  for (size_t i = 0; i < n; ++i) {
    remote_code_ptr p = addr + (intptr_t)(i * 4);
    if (is_existing_stop(t, p) || aarch64_is_block_end(code[i])) {
      end = p;
      insns[p.register_value()] = code[i];
      break;
    }
  }
  if (end.is_null() && n > 0) {
    end = addr + (intptr_t)(n * 4);
    if (n * 4 < sizeof(code)) {
      // We reached the end of the mapping. We can't put a breakpoint after
      // it, so stop at its last instruction instead.
      end = end - 4;
    }
  }
  block_ends[a] = end;
  return end;
}

remote_code_ptr BlockStepper::next_stop(ReplayTask* t, Ticks ticks_left) {
  remote_code_ptr ip = t->ip();
  // Resuming at our own breakpoint would stop again right away.
  if (is_our_stop(ip) || is_existing_stop(t, ip)) {
    return remote_code_ptr();
  }
  remote_code_ptr end = block_end(t, ip);
  if (end != ip) {
    return end;
  }
  // We're at a block end that we couldn't emulate. If it's an indirect
  // branch, run it and the block after it in one go, unless it could take
  // us to the target tick count.
  uint32_t insn, rn;
  if (ticks_left < 2 || !insn_at(t, ip, &insn) ||
      !aarch64_indirect_branch(insn, &rn) || rn == 31) {
    return remote_code_ptr();
  }
  end = block_end(t, remote_code_ptr(t->regs().x(rn)));
  return end == ip ? remote_code_ptr() : end;
}

void BlockStepper::add_stop(ReplayTask* t, remote_code_ptr addr) {
  uintptr_t a = addr.register_value();
  if (stops.count(a)) {
    return;
  }
  bool existing = is_existing_stop(t, addr);
  bool succeeded = vm->add_breakpoint(addr, BKPT_USER);
  ASSERT(t, succeeded) << "Can't add breakpoint at " << addr;
  stops[a] = existing;
}

void BlockStepper::remove_stops() {
  for (auto& s : stops) {
    vm->remove_breakpoint(remote_code_ptr(s.first), BKPT_USER);
  }
  stops.clear();
}

} // namespace rr

/* -*- Mode: C++; tab-width: 8; c-basic-offset: 2; indent-tabs-mode: nil; -*- */

#include "FirstFaultPatcher.h"

#include <string.h>
#include <sys/mman.h>
#include <sys/sysmacros.h>

#include <algorithm>

#include "AArch64FirstFault.h"
#include "AddressSpace.h"
#include "AutoRemoteSyscalls.h"
#include "Task.h"
#include "kernel_abi.h"
#include "log.h"
#include "preload/preload_interface.h"
#include "util.h"

using namespace std;

namespace rr {

void AddressRangeSet::add(uintptr_t start, uintptr_t end) {
  if (start >= end) {
    return;
  }
  auto it = ranges.upper_bound(start);
  if (it != ranges.begin()) {
    auto prev = it;
    --prev;
    if (prev->second >= start) {
      start = prev->first;
      end = max(end, prev->second);
      it = ranges.erase(prev);
    }
  }
  while (it != ranges.end() && it->first <= end) {
    end = max(end, it->second);
    it = ranges.erase(it);
  }
  ranges[start] = end;
}

void AddressRangeSet::erase(uintptr_t start, uintptr_t end) {
  if (start >= end) {
    return;
  }
  auto it = ranges.upper_bound(start);
  if (it != ranges.begin()) {
    --it;
  }
  while (it != ranges.end() && it->first < end) {
    uintptr_t s = it->first;
    uintptr_t e = it->second;
    if (e <= start) {
      ++it;
      continue;
    }
    it = ranges.erase(it);
    if (s < start) {
      ranges[s] = start;
    }
    if (e > end) {
      ranges[end] = e;
      break;
    }
  }
}

bool AddressRangeSet::contains(uintptr_t addr) const {
  auto it = ranges.upper_bound(addr);
  if (it == ranges.begin()) {
    return false;
  }
  --it;
  return addr < it->second;
}

vector<AddressRangeSet::Range> AddressRangeSet::intersection(
    uintptr_t start, uintptr_t end) const {
  vector<Range> ret;
  if (start >= end) {
    return ret;
  }
  auto it = ranges.upper_bound(start);
  if (it != ranges.begin()) {
    --it;
  }
  for (; it != ranges.end() && it->first < end; ++it) {
    uintptr_t s = max(start, it->first);
    uintptr_t e = min(end, it->second);
    if (s < e) {
      ret.push_back(make_pair(s, e));
    }
  }
  return ret;
}

bool AddressRangeSet::intersects(uintptr_t start, uintptr_t end) const {
  return !intersection(start, end).empty();
}

vector<AddressRangeSet::Range> AddressRangeSet::difference(
    uintptr_t start, uintptr_t end) const {
  vector<Range> ret;
  uintptr_t pos = start;
  for (auto& r : intersection(start, end)) {
    if (pos < r.first) {
      ret.push_back(make_pair(pos, r.first));
    }
    pos = r.second;
  }
  if (pos < end) {
    ret.push_back(make_pair(pos, end));
  }
  return ret;
}

// The distance (in bytes) within which we require an instruction that
// accesses FFR for something that looks like a first-fault load to be
// treated as one. Executable mappings contain data too (e.g. literal pools)
// and changing that would be bad. A first-fault load is useless without
// reading FFR and in practice that happens within the same function.
static const uintptr_t FFR_ACCESS_WINDOW = 16384;

struct FirstFaultPatcher::Map {
  uintptr_t start;
  uintptr_t end;
  int prot;
  bool shared;
  // Identifies the file (or shared anonymous memory) for shared mappings.
  dev_t device;
  ino_t inode;
  uint64_t offset;

  bool same_file(const Map& o) const {
    return shared && o.shared && inode && device == o.device &&
           inode == o.inode;
  }
};

struct FirstFaultPatcher::Maps {
  vector<Map> maps;

  explicit Maps(Task* t) {
    for (const auto& m : t->vm()->maps()) {
      if (m.flags != AddressSpace::Mapping::FLAG_NONE) {
        // One of our own mappings.
        continue;
      }
      const KernelMapping& rec = m.recorded_map;
      Map map = { m.map.start().as_int(),
                  m.map.end().as_int(),
                  m.map.prot(),
                  bool(rec.flags() & MAP_SHARED),
                  rec.device(),
                  rec.inode(),
                  rec.file_offset_bytes() };
      maps.push_back(map);
    }
  }

  const Map* find(uintptr_t addr) const {
    auto it = upper_bound(
        maps.begin(), maps.end(), addr,
        [](uintptr_t a, const Map& m) { return a < m.end; });
    if (it == maps.end() || it->start > addr) {
      return nullptr;
    }
    return &*it;
  }

  /**
   * Returns the parts of all mappings with all of the `prot` bits that are
   * mappings of the same memory as [start, end) of `m`, including that range
   * itself.
   */
  vector<pair<const Map*, AddressRangeSet::Range>> aliases(
      const Map& m, uintptr_t start, uintptr_t end, int prot) const {
    vector<pair<const Map*, AddressRangeSet::Range>> ret;
    if ((m.prot & prot) == prot) {
      ret.push_back(make_pair(&m, make_pair(start, end)));
    }
    if (!m.shared || !m.inode) {
      return ret;
    }
    uint64_t off_start = m.offset + (start - m.start);
    uint64_t off_end = m.offset + (end - m.start);
    for (auto& o : maps) {
      if (&o == &m || !o.same_file(m) || (o.prot & prot) != prot) {
        continue;
      }
      uint64_t s = max(off_start, o.offset);
      uint64_t e = min(off_end, o.offset + (o.end - o.start));
      if (s < e) {
        ret.push_back(make_pair(
            &o, make_pair(o.start + (s - o.offset), o.start + (e - o.offset))));
      }
    }
    return ret;
  }
};

void FirstFaultPatcher::note_change(remote_ptr<void> start,
                                    remote_ptr<void> end, bool interesting) {
  uintptr_t s = start.as_int();
  uintptr_t e = end.as_int();
  if (has_changed_protection(start, end) || scanned.intersects(s, e) ||
      unknown_prot.intersects(s, e)) {
    interesting = true;
    nx.erase(s, e);
    ro.erase(s, e);
    scanned.erase(s, e);
    unknown_prot.erase(s, e);
  }
  rescan.erase(s, e);
  if (interesting) {
    pending = true;
  }
}

void FirstFaultPatcher::note_written(remote_ptr<void> start,
                                     remote_ptr<void> end) {
  if (scanning || start >= end) {
    return;
  }
  uintptr_t s = floor_page_size(start).as_int();
  uintptr_t e = ceil_page_size(end).as_int();
  for (auto& r : scanned.intersection(s, e)) {
    rescan.add(r.first, r.second);
    pending = true;
  }
}

void FirstFaultPatcher::note_replaced(remote_ptr<void> start,
                                      remote_ptr<void> end) {
  patches.erase(patches.lower_bound(start), patches.lower_bound(end));
}

void FirstFaultPatcher::note_moving(remote_ptr<void> start,
                                    remote_ptr<void> end,
                                    remote_ptr<void> new_start) {
  moving_patches.clear();
  for (auto it = patches.lower_bound(start);
       it != patches.end() && it->first < end; ++it) {
    moving_patches[new_start + (it->first - start)] = it->second;
  }
}

void FirstFaultPatcher::note_moved(remote_ptr<void> start,
                                   remote_ptr<void> end,
                                   bool unknown_protection) {
  for (auto& p : moving_patches) {
    if (start <= p.first && p.first < end) {
      patches[p.first] = p.second;
    }
  }
  moving_patches.clear();
  if (unknown_protection) {
    unknown_prot.add(start.as_int(), end.as_int());
    pending = true;
  }
}

bool FirstFaultPatcher::has_changed_protection(remote_ptr<void> start,
                                               remote_ptr<void> end) const {
  return nx.intersects(start.as_int(), end.as_int()) ||
         ro.intersects(start.as_int(), end.as_int());
}

bool FirstFaultPatcher::is_interesting(int prot, bool shared) const {
  return (prot & PROT_EXEC) ||
         (shared && (prot & PROT_WRITE) && seen_shared_exec);
}

int FirstFaultPatcher::real_prot(const Map& m, uintptr_t addr) const {
  int prot = m.prot;
  if (nx.contains(addr)) {
    prot &= ~PROT_EXEC;
  }
  if (ro.contains(addr)) {
    prot &= ~PROT_WRITE;
  }
  return prot;
}

/**
 * Most of the time we don't need to make any syscalls so only
 * set that up when we do.
 */
class FirstFaultPatcher::Remote {
public:
  explicit Remote(Task* t) : t(t) {}
  Task* task() const { return t; }
  long mprotect(uintptr_t start, uintptr_t end, int prot) {
    if (!remote) {
      remote.reset(
          new AutoRemoteSyscalls(t, AutoRemoteSyscalls::DISABLE_MEMORY_PARAMS));
    }
    return remote->syscall(syscall_number_for_mprotect(t->arch()), start,
                           end - start, prot);
  }

private:
  Task* t;
  unique_ptr<AutoRemoteSyscalls> remote;
};

static void remote_mprotect(FirstFaultPatcher::Remote& remote, uintptr_t start,
                            uintptr_t end, int prot) {
  Task* t = remote.task();
  long ret = remote.mprotect(start, end, prot);
  if (ret < 0 && ret != -ESRCH) {
    ASSERT(t, false) << "Can't change protection of "
                     << remote_ptr<void>(start) << "-"
                     << remote_ptr<void>(end) << " to " << HEX(prot) << ": "
                     << errno_name(-ret)
                     << (ret == -ENOMEM ? " (vm.max_map_count too low?)" : "");
  }
}

/**
 * Make the kernel's protection for [start, end) match what our state says.
 */
void FirstFaultPatcher::set_real_prot(Remote& remote,
                                      const Maps& maps, uintptr_t start,
                                      uintptr_t end) {
  uintptr_t pos = start;
  while (pos < end) {
    const Map* m = maps.find(pos);
    if (!m) {
      // Skip to the next mapping.
      uintptr_t next = end;
      for (auto& o : maps.maps) {
        if (o.start > pos) {
          next = min(next, o.start);
          break;
        }
      }
      pos = next;
      continue;
    }
    uintptr_t map_end = min(end, m->end);
    // Split at the boundaries of our sets.
    while (pos < map_end) {
      int prot = real_prot(*m, pos);
      uintptr_t e = map_end;
      for (auto set : { &nx, &ro }) {
        auto in = set->intersection(pos, e);
        if (!in.empty()) {
          e = in[0].first > pos ? in[0].first : in[0].second;
        }
      }
      remote_mprotect(remote, pos, e, prot);
      pos = e;
    }
  }
}

bool FirstFaultPatcher::write_code(Remote& remote,
                                   const Maps& maps, uintptr_t addr,
                                   uint32_t insn) {
  Task* t = remote.task();
  bool ok = true;
  t->write_bytes_helper(remote_ptr<void>(addr), sizeof(insn), &insn, &ok);
  if (ok) {
    return true;
  }
  const Map* m = maps.find(addr);
  if (!m || !m->shared) {
    return false;
  }
  // We can't write to shared mappings that aren't writable.
  // See if there is another mapping that we can use instead.
  for (auto& alias :
       maps.aliases(*m, addr, addr + sizeof(insn), PROT_WRITE)) {
    uintptr_t alias_addr = alias.second.first;
    if (ro.contains(alias_addr)) {
      continue;
    }
    ok = true;
    t->write_bytes_helper(remote_ptr<void>(alias_addr), sizeof(insn), &insn,
                          &ok);
    if (ok) {
      return true;
    }
  }
  // Otherwise try to make it writable temporarily. Don't do this for files
  // on persistent storage that the tracee doesn't write to itself.
  if (major(m->device) != 0 && !(m->prot & PROT_WRITE)) {
    return false;
  }
  uintptr_t page = floor_page_size(remote_ptr<void>(addr)).as_int();
  long ret = remote.mprotect(page, page + page_size(), PROT_READ | PROT_WRITE);
  if (ret < 0) {
    return false;
  }
  ok = true;
  t->write_bytes_helper(remote_ptr<void>(addr), sizeof(insn), &insn, &ok);
  remote_mprotect(remote, page, page + page_size(), real_prot(*m, page));
  return ok;
}

/**
 * Read as much as possible of [start, start + size). Anything we can't read
 * is zero.
 */
static void read_code(Task* t, uintptr_t start, vector<uint8_t>& buf) {
  size_t pos = 0;
  size_t size = buf.size();
  while (pos < size) {
    ssize_t nread =
        t->read_bytes_fallible(remote_ptr<void>(start + pos), size - pos,
                               buf.data() + pos);
    if (nread < 0) {
      nread = 0;
    }
    pos += nread;
    if (pos < size) {
      // Skip to the next page.
      uintptr_t next =
          floor_page_size(remote_ptr<void>(start + pos)).as_int() +
          page_size();
      size_t new_pos = min<size_t>(size, next - start);
      memset(buf.data() + pos, 0, new_pos - pos);
      pos = new_pos;
    }
  }
}

void FirstFaultPatcher::scan(Remote& remote, const Maps& maps,
                             uintptr_t start, uintptr_t end) {
  Task* t = remote.task();
  // Ignore our own writes
  scanning = true;
  struct Reset {
    bool& flag;
    ~Reset() { flag = false; }
  } reset = { scanning };
  static const uintptr_t CHUNK = 4 * 1024 * 1024;
  vector<uint8_t> buf;
  vector<uintptr_t> ffr_accesses;

  for (uintptr_t chunk = start; chunk < end; chunk += CHUNK) {
    uintptr_t chunk_end = min(end, chunk + CHUNK);
    // Also read the code around the chunk to look for FFR accesses.
    uintptr_t read_start =
        chunk < FFR_ACCESS_WINDOW ? 0 : chunk - FFR_ACCESS_WINDOW;
    uintptr_t read_end = chunk_end + FFR_ACCESS_WINDOW;
    if (read_end < chunk_end) {
      read_end = chunk_end;
    }
    // Don't read anything that isn't mapped. (We can read memory
    // that the tracee can't.)
    while (read_start < chunk && !maps.find(read_start)) {
      read_start += page_size();
    }
    while (read_end > chunk_end && !maps.find(read_end - 1)) {
      read_end -= page_size();
    }
    buf.resize(read_end - read_start);
    read_code(t, read_start, buf);

    size_t ninsns = buf.size() / sizeof(uint32_t);
    const uint8_t* data = buf.data();
    auto insn_at = [data](size_t i) {
      uint32_t insn;
      memcpy(&insn, data + i * sizeof(uint32_t), sizeof(insn));
      return insn;
    };
    ffr_accesses.clear();
    bool have_candidate = false;
    for (size_t i = 0; i < ninsns; ++i) {
      uint32_t insn = insn_at(i);
      // All SVE instructions
      if ((insn & 0x1e000000) != 0x04000000) {
        continue;
      }
      if (aarch64_is_ffr_access(insn)) {
        ffr_accesses.push_back(read_start + i * sizeof(uint32_t));
      } else if (!have_candidate) {
        uint32_t ld1;
        have_candidate = aarch64_is_ff_load(insn, &ld1);
      }
    }

    // Forget about the instructions that were overwritten.
    for (auto it = patches.lower_bound(remote_ptr<void>(chunk));
         it != patches.end() && it->first.as_int() < chunk_end;) {
      uint32_t ld1 = 0;
      aarch64_is_ff_load(it->second, &ld1);
      size_t offset = it->first.as_int() - read_start;
      if ((offset % sizeof(uint32_t)) == 0 &&
          insn_at(offset / sizeof(uint32_t)) == ld1) {
        ++it;
      } else {
        it = patches.erase(it);
      }
    }

    LOG(debug) << "Scanned " << remote_ptr<void>(chunk) << "-"
               << remote_ptr<void>(chunk_end) << " (read "
               << remote_ptr<void>(read_start) << "-"
               << remote_ptr<void>(read_end) << "): " << ffr_accesses.size()
               << " FFR accesses" << (have_candidate ? ", has candidates" : "");
    if (!have_candidate || ffr_accesses.empty()) {
      continue;
    }
    for (uintptr_t addr = chunk; addr + sizeof(uint32_t) <= chunk_end;
         addr += sizeof(uint32_t)) {
      uint32_t insn = insn_at((addr - read_start) / sizeof(uint32_t));
      uint32_t ld1;
      if ((insn & 0x1e000000) != 0x04000000 ||
          !aarch64_is_ff_load(insn, &ld1)) {
        continue;
      }
      auto it = lower_bound(ffr_accesses.begin(), ffr_accesses.end(),
                            addr < FFR_ACCESS_WINDOW
                                ? 0
                                : addr - FFR_ACCESS_WINDOW);
      if (it == ffr_accesses.end() || *it > addr + FFR_ACCESS_WINDOW) {
        LOG(debug) << "Ignoring possible first-fault load at "
                   << remote_ptr<void>(addr);
        continue;
      }
      if (write_code(remote, maps, addr, ld1)) {
        LOG(debug) << "Patched first-fault load at " << remote_ptr<void>(addr);
        patches[remote_ptr<void>(addr)] = insn;
      } else {
        LOG(warn) << "Can't patch first-fault load at "
                  << remote_ptr<void>(addr);
      }
    }
  }
}

void FirstFaultPatcher::update_trace_mprotect_flag(Task* t) {
  if (trace_mprotect_flag || !must_trace_mprotect() ||
      t->preload_globals.is_null()) {
    return;
  }
  trace_mprotect_flag = true;
  t->write_mem(REMOTE_PTR_FIELD(t->preload_globals, aarch64_trace_mprotect),
               (unsigned char)1);
}

void FirstFaultPatcher::update(Task* t) {
  if (!pending) {
    update_trace_mprotect_flag(t);
    return;
  }
  pending = false;

  Maps maps(t);
  Remote remote(t);

  // First get rid of the changes to the protection that we don't know about.
  for (auto& r : unknown_prot.all()) {
    nx.erase(r.first, r.second);
    ro.erase(r.first, r.second);
    scanned.erase(r.first, r.second);
    set_real_prot(remote, maps, r.first, r.second);
  }
  unknown_prot = AddressRangeSet();

  for (auto& r : rescan.all()) {
    for (auto& part : scanned.intersection(r.first, r.second)) {
      scan(remote, maps, part.first, part.second);
    }
  }
  rescan = AddressRangeSet();

  // The writable ranges that need to be read-only because they are mappings
  // of "clean" pages.
  AddressRangeSet wanted_ro;

  for (auto& m : maps.maps) {
    if (!(m.prot & PROT_EXEC)) {
      continue;
    }
    if (m.shared) {
      seen_shared_exec = true;
    }
    // The part of the mapping that can be written to.
    AddressRangeSet writable;
    for (auto& alias : maps.aliases(m, m.start, m.end, PROT_WRITE)) {
      if (alias.first == &m) {
        writable.add(m.start, m.end);
      } else {
        uint64_t off = alias.first->offset +
                       (alias.second.first - alias.first->start);
        uintptr_t s = m.start + (off - m.offset);
        writable.add(s, s + (alias.second.second - alias.second.first));
      }
    }

    // The contents of this can't change. Make sure all of it
    // is executable and scanned.
    for (auto& r : writable.difference(m.start, m.end)) {
      for (auto& dirty : nx.intersection(r.first, r.second)) {
        nx.erase(dirty.first, dirty.second);
        set_real_prot(remote, maps, dirty.first, dirty.second);
      }
      for (auto& unscanned : scanned.difference(r.first, r.second)) {
        scan(remote, maps, unscanned.first, unscanned.second);
        scanned.add(unscanned.first, unscanned.second);
      }
    }

    for (auto& r : writable.all()) {
      // Anything that we haven't seen yet starts out dirty.
      for (auto& not_dirty : nx.difference(r.first, r.second)) {
        for (auto& fresh :
             scanned.difference(not_dirty.first, not_dirty.second)) {
          nx.add(fresh.first, fresh.second);
          set_real_prot(remote, maps, fresh.first, fresh.second);
        }
        // The rest is clean.
        for (auto& clean :
             scanned.intersection(not_dirty.first, not_dirty.second)) {
          for (auto& alias :
               maps.aliases(m, clean.first, clean.second, PROT_WRITE)) {
            wanted_ro.add(alias.second.first, alias.second.second);
          }
        }
      }
    }
  }

  // Nothing other than what we found above should be read-only.
  for (auto& r : ro.all()) {
    for (auto& stale : wanted_ro.difference(r.first, r.second)) {
      ro.erase(stale.first, stale.second);
      set_real_prot(remote, maps, stale.first, stale.second);
    }
  }
  for (auto& r : wanted_ro.all()) {
    for (auto& missing : ro.difference(r.first, r.second)) {
      ro.add(missing.first, missing.second);
      set_real_prot(remote, maps, missing.first, missing.second);
    }
  }

  update_trace_mprotect_flag(t);
}

bool FirstFaultPatcher::handle_fault(Task* t, remote_ptr<void> fault_addr) {
  uintptr_t page = floor_page_size(fault_addr).as_int();
  uintptr_t page_end = page + page_size();
  bool is_dirty = nx.contains(page);
  if (!is_dirty && !ro.contains(page)) {
    return false;
  }
  if (is_dirty &&
      floor_page_size(t->ip().to_data_ptr<void>()).as_int() != page) {
    // Not an attempt to execute the page.
    if (!ro.contains(page)) {
      return false;
    }
    is_dirty = false;
  }

  Maps maps(t);
  const Map* m = maps.find(page);
  if (!m) {
    return false;
  }
  Remote remote(t);
  if (is_dirty) {
    LOG(debug) << "Making " << remote_ptr<void>(page) << " executable";
    // Patch the page while we can still write to it.
    scan(remote, maps, page, page_end);
    scanned.add(page, page_end);
    nx.erase(page, page_end);
    for (auto& alias : maps.aliases(*m, page, page_end, PROT_WRITE)) {
      ro.add(alias.second.first, alias.second.second);
      if (alias.second.first != page) {
        set_real_prot(remote, maps, alias.second.first, alias.second.second);
      }
    }
    set_real_prot(remote, maps, page, page_end);
  } else {
    LOG(debug) << "Making " << remote_ptr<void>(page) << " writable";
    // All executable mappings of this page become dirty ...
    for (auto& exec : maps.aliases(*m, page, page_end, PROT_EXEC)) {
      uintptr_t s = exec.second.first;
      uintptr_t e = exec.second.second;
      scanned.erase(s, e);
      nx.add(s, e);
      // ... and all the writable mappings of those can be written again.
      for (auto& alias : maps.aliases(*exec.first, s, e, PROT_WRITE)) {
        ro.erase(alias.second.first, alias.second.second);
        if (alias.second.first != s) {
          set_real_prot(remote, maps, alias.second.first,
                        alias.second.second);
        }
      }
      set_real_prot(remote, maps, s, e);
    }
    if (ro.contains(page)) {
      // There is no executable mapping of this anymore.
      ro.erase(page, page_end);
      set_real_prot(remote, maps, page, page_end);
    }
  }
  update_trace_mprotect_flag(t);
  return true;
}

bool FirstFaultPatcher::original_instruction(Task* t, remote_code_ptr ip,
                                             uint32_t* insn) {
  remote_ptr<void> addr = ip.to_data_ptr<void>();
  auto it = patches.find(addr);
  if (it == patches.end()) {
    // We may have replaced it through another mapping of the same memory.
    Maps maps(t);
    const Map* m = maps.find(addr.as_int());
    if (!m) {
      return false;
    }
    for (auto& alias : maps.aliases(*m, addr.as_int(),
                                    addr.as_int() + sizeof(uint32_t), 0)) {
      it = patches.find(remote_ptr<void>(alias.second.first));
      if (it != patches.end()) {
        break;
      }
    }
    if (it == patches.end()) {
      return false;
    }
  }
  uint32_t ld1 = 0;
  aarch64_is_ff_load(it->second, &ld1);
  uint32_t current;
  if (t->read_bytes_fallible(addr, sizeof(current), &current) !=
          (ssize_t)sizeof(current) ||
      current != ld1) {
    // It was overwritten.
    patches.erase(it);
    return false;
  }
  *insn = it->second;
  return true;
}

} // namespace rr

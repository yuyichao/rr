/* -*- Mode: C++; tab-width: 8; c-basic-offset: 2; indent-tabs-mode: nil; -*- */

#include "ExtraRegisters.h"

#include <string.h>

#include "GdbServerRegister.h"
#include "ReplayTask.h"
#include "core.h"
#include "log.h"
#include "util.h"

using namespace std;

namespace rr {

static string bytes_to_string(const uint8_t* data, size_t size);

// This is the byte offset at which the ST0-7 register data begins
// with an xsave (or fxsave) block.
static const int st_regs_offset = 32;
// NB: each STx register holds 10 bytes of actual data, but each
// occupies 16 bytes of space within (f)xsave, presumably for
// alignment purposes.
static const int st_reg_space = 16;

// Byte offset at which the XMM0-15 register data begins with (f)xsave.
static const int xmm_regs_offset = 160;
static const int xmm_reg_space = 16;

static const uint8_t fxsave_387_ctrl_offsets[] = {
  // The Intel documentation says that the following layout is only valid in
  // 32-bit mode, or when fxsave is executed in 64-bit mode without an
  // appropriate REX prefix.  The kernel seems to only use fxsave with the
  // REX prefix, so one would think these offsets would be different.  But
  // GDB seems happy to use these offsets, so that's what we use too.
  0,  // DREG_64_FCTRL
  2,  // DREG_64_FSTAT
  4,  // DREG_64_FTAG
  12, // DREG_64_FISEG
  8,  // DREG_64_FIOFF
  20, // DREG_64_FOSEG
  16, // DREG_64_FOOFF
  6,  // DREG_64_FOP
};

static const int fip_offset = 8;
static const int fop_offset = 6;
static const int fdp_offset = 16;
static const int mxcsr_offset = 24;

struct RegData {
  int offset;
  int size;
  int xsave_feature_bit;

  RegData(int offset = -1, int size = 0)
      : offset(offset), size(size), xsave_feature_bit(-1) {}
  size_t end() const {
    return offset + size;
  }
};

static bool reg_in_range(GdbServerRegister regno, GdbServerRegister low, GdbServerRegister high,
                         int offset_base, int offset_stride, int size,
                         RegData* out) {
  if (regno < low || regno > high) {
    return false;
  }
  out->offset = offset_base + offset_stride * (regno - low);
  out->size = size;
  return true;
}

static const uint64_t PKRU_FEATURE_MASK = 1 << PKRU_FEATURE_BIT;

static const size_t xsave_header_offset = 512;
static const size_t xsave_header_size = 64;
static const size_t xsave_header_end = xsave_header_offset + xsave_header_size;
struct RegisterDescriptor {
  // Feature bits given by CPUID
  int8_t feature;
  // Width in bytes in the xsave area
  int8_t size;
  // If the registers described by this descriptor is laid out in Hi16 ranges,
  // value can be non-zero.
  int8_t hi16_offset;
  // Range of registers described by descriptor
  GdbServerRegister base;
  GdbServerRegister end_inclusive;
  // The stride of the register (how far between the start of this register to
  // the next register of the same type, in the xsave area)
  int stride;

  int register_offset(GdbServerRegister reg) const noexcept {
    DEBUG_ASSERT(reg >= base && reg < (base + 16));
    const auto& layout = xsave_native_layout();
    return layout.feature_layouts[feature].offset + hi16_offset +
           (reg - base) * stride;
  }

  bool describes_register(GdbServerRegister gdb_register) const {
    // compare end first because we search table linerarly.
    return gdb_register <= end_inclusive && gdb_register >= base;
  }
};

/**
 * These descriptors describe the layout of the XSAVE area for avx2 and
 * avx512 extensions. where the actual contents for the registers get read from.
 * `RegisterDescriptor::feature` is used to index into `XSaveFeatureLayout` to
 * get the base offset for a particular range.
 *
 * Register ranges in the xsave area that differ is the Hi16 ones.
 * In these ranges, the registers are laid out like [xmmN, ymmN, zmmN],
 * instead of [xmm0..N], [ymm0..N]. So to get e.g. zmm18 we need 3 offsets;
 * 1. offset to the sub-region of xsave for [xmmN, ymmN, zmmN] are found (N>15)
 * 2. offset to where register-range N=18 begins, e.g. [xmm18, ymm18, zmm18]
 * 3. offset to where zmm begins; which is 32 bytes.
 */
static constexpr std::array<RegisterDescriptor, 6> register_config_lookup_table{
  { { AVX_FEATURE_BIT, 16, 0, DREG_64_YMM0H,
      GdbServerRegister(DREG_64_YMM15H), 16 },
    { AVX_ZMM_HI16_FEATURE_BIT, 16, 0, DREG_64_XMM16,
      GdbServerRegister(DREG_64_XMM31), 64 },
    { AVX_ZMM_HI16_FEATURE_BIT, 16, 16, DREG_64_YMM16H,
      GdbServerRegister(DREG_64_YMM31H), 64 },
    { AVX_ZMM_HI256_FEATURE_BIT, 32, 0, DREG_64_ZMM0H,
      GdbServerRegister(DREG_64_ZMM15H), 32 },
    { AVX_ZMM_HI16_FEATURE_BIT, 32, 32, DREG_64_ZMM16H,
      GdbServerRegister(DREG_64_ZMM31H), 64 },
    { AVX_OPMASK_FEATURE_BIT, 8, 0, DREG_64_K0,
      GdbServerRegister(DREG_64_K7), 8 } }
};

// Every range of registers (except K0-7) are 16 registers long. We use this
// fact to build a lookup table, for the AVX2 and AVX512 registers.
static bool reg_is_avx2_or_512(GdbServerRegister reg, RegData& out) noexcept {
  if (reg < DREG_64_YMM0H || reg > DREG_64_K7) {
    return false;
  }

  for (const auto& descriptor : register_config_lookup_table) {
    if (descriptor.describes_register(reg)) {
      out.xsave_feature_bit = descriptor.feature;
      out.size = descriptor.size;
      out.offset = descriptor.register_offset(reg);
      return true;
    }
  }
  FATAL() << "Unknown AVX512F register: " << reg;
  return true;
}

// Return the size and data location of register |regno|.
// If we can't read the register, returns -1 in 'offset'.
static RegData xsave_register_data(SupportedArch arch, GdbServerRegister regno) {
  // Check regno is in range, and if it's 32-bit then convert it to the
  // equivalent 64-bit register.
  switch (arch) {
    case x86:
      // Convert regno to the equivalent 64-bit version since the XSAVE layout
      // is compatible
      if (regno >= DREG_XMM0 && regno <= DREG_XMM7) {
        regno = (GdbServerRegister)(regno - DREG_XMM0 + DREG_64_XMM0);
        break;
      }
      if (regno >= DREG_YMM0H && regno <= DREG_YMM7H) {
        regno = (GdbServerRegister)(regno - DREG_YMM0H + DREG_64_YMM0H);
        break;
      }
      if (regno >= DREG_ZMM0H && regno <= DREG_ZMM7H) {
        regno = (GdbServerRegister)(regno - DREG_ZMM0H + DREG_64_ZMM0H);
        break;
      }
      if (regno >= DREG_K0 && regno <= DREG_K7) {
        regno = (GdbServerRegister)(regno - DREG_K0 + DREG_64_K0);
        break;
      }
      if (regno == DREG_MXCSR) {
        regno = DREG_64_MXCSR;
      } else if (regno == DREG_PKRU) {
        regno = DREG_64_PKRU;
      } else if (regno < DREG_FIRST_FXSAVE_REG || regno > DREG_LAST_FXSAVE_REG) {
        return RegData();
      } else {
        regno = (GdbServerRegister)(regno - DREG_FIRST_FXSAVE_REG +
                              DREG_64_FIRST_FXSAVE_REG);
      }
      break;
    case x86_64:
      break;
    default:
      DEBUG_ASSERT(0 && "Unknown arch");
      return RegData();
  }

  RegData result;
  if (reg_in_range(regno, DREG_64_ST0, DREG_64_ST7, st_regs_offset,
                   st_reg_space, 10, &result)) {
    return result;
  }
  if (reg_in_range(regno, DREG_64_XMM0, DREG_64_XMM15, xmm_regs_offset,
                   xmm_reg_space, 16, &result)) {
    return result;
  }

  if (reg_is_avx2_or_512(regno, result)) {
    return result;
  }

  if (regno == DREG_64_PKRU) {
    const XSaveLayout& layout = xsave_native_layout();
    if (PKRU_FEATURE_BIT > layout.feature_layouts.size()) {
      return RegData();
    }

    const XSaveFeatureLayout& fl = layout.feature_layouts[PKRU_FEATURE_BIT];
    result.offset = fl.offset;
    // NB: the PKRU *region* may be 8 bytes to maintain alignment but the
    // PKRU *register* is only the first 4 bytes.
    result.size = 4;
    result.xsave_feature_bit = PKRU_FEATURE_BIT;
    return result;
  }

  if (regno < DREG_64_FIRST_FXSAVE_REG || regno > DREG_64_LAST_FXSAVE_REG) {
    return RegData();
  }
  if (regno == DREG_64_MXCSR) {
    return RegData(24, 4);
  }
  DEBUG_ASSERT(regno >= DREG_64_FCTRL && regno <= DREG_64_FOP);
  // NB: most of these registers only occupy 2 bytes of space in
  // the (f)xsave region, but gdb's default x86 target
  // config expects us to send back 4 bytes of data for
  // each.
  return RegData(fxsave_387_ctrl_offsets[regno - DREG_64_FCTRL], 4);
}

static const uint64_t* xsave_features(const vector<uint8_t>& data) {
  // If this is just FXSAVE(64) data then we we have no XSAVE header and no
  // XSAVE(64) features enabled.
  return data.size() < xsave_header_offset + xsave_header_size
             ? nullptr
             : reinterpret_cast<const uint64_t*>(data.data() +
                                                 xsave_header_offset);

}

static uint64_t* xsave_features(vector<uint8_t>& data) {
  // If this is just FXSAVE(64) data then we we have no XSAVE header and no
  // XSAVE(64) features enabled.
  return data.size() < xsave_header_offset + xsave_header_size
             ? nullptr
             : reinterpret_cast<uint64_t*>(data.data() + xsave_header_offset);
}

size_t ExtraRegisters::aarch64_vec_data_size(const AArch64VecHeader& header) {
  size_t size = 0;
  if (header.flags & AARCH64_VEC_SVE_REGS) {
    size += aarch64_sve_regs_size(
        (header.flags & AARCH64_VEC_SM) ? header.sme_vl : header.sve_vl);
  }
  if (header.flags & AARCH64_VEC_ZA) {
    size += size_t(header.sme_vl) * header.sme_vl;
  }
  if (header.flags & AARCH64_VEC_ZT) {
    size += AARCH64_ZT_SIZE;
  }
  return size;
}

ExtraRegisters::AArch64VecHeader ExtraRegisters::aarch64_vec_header() const {
  AArch64VecHeader header;
  memset(&header, 0, sizeof(header));
  if (aarch64_has_vec_header()) {
    memcpy(&header, data_.data() + AARCH64_VEC_HEADER_OFFSET, sizeof(header));
  }
  return header;
}

size_t ExtraRegisters::aarch64_sve_regs_vl() const {
  auto header = aarch64_vec_header();
  if (!(header.flags & AARCH64_VEC_SVE_REGS)) {
    return 0;
  }
  return (header.flags & AARCH64_VEC_SM) ? header.sme_vl : header.sve_vl;
}

const uint8_t* ExtraRegisters::aarch64_sve_regs() const {
  if (!aarch64_sve_regs_vl()) {
    return nullptr;
  }
  return data_.data() + AARCH64_VEC_DATA_OFFSET;
}

const uint8_t* ExtraRegisters::aarch64_za() const {
  auto header = aarch64_vec_header();
  if (!(header.flags & AARCH64_VEC_ZA)) {
    return nullptr;
  }
  return data_.data() + AARCH64_VEC_DATA_OFFSET +
         aarch64_sve_regs_size(aarch64_sve_regs_vl());
}

const uint8_t* ExtraRegisters::aarch64_zt() const {
  auto header = aarch64_vec_header();
  if (!(header.flags & AARCH64_VEC_ZT)) {
    return nullptr;
  }
  return aarch64_za() + size_t(header.sme_vl) * header.sme_vl;
}

static bool is_aarch64_vec_register(GdbServerRegister regno) {
  return (DREG_V0 <= regno && regno <= DREG_V31) ||
         (DREG_SVE_P0 <= regno && regno <= DREG_SME_ZT0);
}

bool ExtraRegisters::aarch64_read_vec_register(
    GdbServerRegister regno, size_t z_size, size_t sme_vl,
    std::vector<uint8_t>& value) const {
  if (format_ != AARCH64_FPR || !is_aarch64_vec_register(regno)) {
    return false;
  }
  auto header = aarch64_vec_header();
  // The length of the SVE registers we have, 0 if there are none.
  size_t vl = aarch64_sve_regs_vl();
  const uint8_t* sve = aarch64_sve_regs();
  value.clear();
  if (DREG_V0 <= regno && regno <= DREG_V31) {
    size_t i = regno - DREG_V0;
    value.resize(z_size);
    if (sve) {
      memcpy(value.data(), sve + i * vl, min(vl, z_size));
    }
    // Bits [127:0] are always kept here.
    memcpy(value.data(), data_.data() + i * 16, min<size_t>(16, z_size));
  } else if (DREG_SVE_P0 <= regno && regno <= DREG_SVE_FFR) {
    size_t i = regno - DREG_SVE_P0;
    value.resize(z_size / 8);
    if (sve) {
      memcpy(value.data(), sve + 32 * vl + i * (vl / 8),
             min(vl, z_size) / 8);
    }
  } else if (regno == DREG_SVE_VG) {
    // Without SVE the Z registers are just the V registers.
    uint64_t vg = (vl ? vl : 16) / 8;
    value.resize(sizeof(vg));
    memcpy(value.data(), &vg, sizeof(vg));
  } else if (regno == DREG_SME_SVG) {
    uint64_t svg = header.sme_vl / 8;
    value.resize(sizeof(svg));
    memcpy(value.data(), &svg, sizeof(svg));
  } else if (regno == DREG_SME_SVCR) {
    uint64_t svcr = ((header.flags & AARCH64_VEC_SM) ? 1 : 0) |
                    ((header.flags & AARCH64_VEC_ZA) ? 2 : 0);
    value.resize(sizeof(svcr));
    memcpy(value.data(), &svcr, sizeof(svcr));
  } else if (regno == DREG_SME_ZA) {
    value.resize(sme_vl * sme_vl);
    if (const uint8_t* za = aarch64_za()) {
      size_t n = min<size_t>(header.sme_vl, sme_vl);
      for (size_t row = 0; row < n; ++row) {
        memcpy(value.data() + row * sme_vl, za + row * header.sme_vl, n);
      }
    }
  } else {
    DEBUG_ASSERT(regno == DREG_SME_ZT0);
    value.resize(AARCH64_ZT_SIZE);
    if (const uint8_t* zt = aarch64_zt()) {
      memcpy(value.data(), zt, AARCH64_ZT_SIZE);
    }
  }
  return true;
}

bool ExtraRegisters::aarch64_write_vec_register(GdbServerRegister regno,
                                                const uint8_t* value,
                                                size_t value_size) {
  if (format_ != AARCH64_FPR || !is_aarch64_vec_register(regno)) {
    return false;
  }
  size_t vl = aarch64_sve_regs_vl();
  uint8_t* sve = aarch64_sve_regs_mutable();
  if (DREG_V0 <= regno && regno <= DREG_V31) {
    size_t i = regno - DREG_V0;
    if (sve) {
      memcpy(sve + i * vl, value, min(vl, value_size));
    }
    memcpy(data_.data() + i * 16, value, min<size_t>(16, value_size));
  } else if (DREG_SVE_P0 <= regno && regno <= DREG_SVE_FFR) {
    size_t i = regno - DREG_SVE_P0;
    if (sve) {
      memcpy(sve + 32 * vl + i * (vl / 8), value, min(vl / 8, value_size));
    }
  }
  // The vector lengths and modes can't be changed this way, and the
  // debugger has little reason to write ZA or ZT0 other than to restore
  // what it read.
  return true;
}

std::vector<uint8_t> ExtraRegisters::aarch64_tls_regset() const {
  // TPIDR followed by TPIDR2, if we have them.
  size_t end = min(data_.size(), AARCH64_VEC_HEADER_OFFSET);
  if (end <= AARCH64_TPIDR_OFFSET) {
    return std::vector<uint8_t>();
  }
  return std::vector<uint8_t>(data_.begin() + AARCH64_TPIDR_OFFSET,
                              data_.begin() + end);
}

void ExtraRegisters::aarch64_set_tls_regset(const uint8_t* data, size_t size) {
  size_t end = min(data_.size(), AARCH64_VEC_HEADER_OFFSET);
  if (end <= AARCH64_TPIDR_OFFSET) {
    return;
  }
  memcpy(data_.data() + AARCH64_TPIDR_OFFSET, data,
         min(size, end - AARCH64_TPIDR_OFFSET));
}

// The value of FPSR after PSTATE.SM changes
static const uint32_t AARCH64_FPSR_AFTER_SM_CHANGE = 0x0800009f;

bool ExtraRegisters::aarch64_syscall_changes_state() const {
  auto header = aarch64_vec_header();
  if (!(header.flags & AARCH64_VEC_SVE_REGS)) {
    return false;
  }
  if (header.flags & AARCH64_VEC_SM) {
    return true;
  }
  size_t vl = header.sve_vl;
  const uint8_t* regs = aarch64_sve_regs();
  auto is_zero = [](const uint8_t* data, size_t size) {
    for (size_t i = 0; i < size; ++i) {
      if (data[i]) {
        return false;
      }
    }
    return true;
  };
  for (int i = 0; i < 32; ++i) {
    if (!is_zero(regs + i * vl + 16, vl - 16)) {
      return true;
    }
  }
  // P0-P15 and FFR
  return !is_zero(regs + 32 * vl, 17 * (vl / 8));
}

bool ExtraRegisters::aarch64_apply_syscall_effects() {
  auto header = aarch64_vec_header();
  if (!(header.flags & AARCH64_VEC_SVE_REGS)) {
    return false;
  }
  // The kernel exits streaming mode and discards all the SVE state
  // that is not shared with FPSIMD. ZA and ZT0 are preserved.
  size_t regs_size = aarch64_sve_regs_size(aarch64_sve_regs_vl());
  data_.erase(data_.begin() + AARCH64_VEC_DATA_OFFSET,
              data_.begin() + AARCH64_VEC_DATA_OFFSET + regs_size);
  if (header.flags & AARCH64_VEC_SM) {
    // Leaving streaming mode clears all of the Z registers,
    // including the low bits.
    ARM64Arch::user_fpsimd_state fpsimd;
    memcpy(&fpsimd, data_.data(), sizeof(fpsimd));
    memset(fpsimd.vregs, 0, sizeof(fpsimd.vregs));
    fpsimd.fpsr = AARCH64_FPSR_AFTER_SM_CHANGE;
    memcpy(data_.data(), &fpsimd, sizeof(fpsimd));
  }
  header.flags &= ~(AARCH64_VEC_SVE_REGS | AARCH64_VEC_SM);
  memcpy(data_.data() + AARCH64_VEC_HEADER_OFFSET, &header, sizeof(header));
  return true;
}

size_t ExtraRegisters::read_register(uint8_t* buf, GdbServerRegister regno,
                                     bool* defined) const {
  if (format_ == AARCH64_FPR) {
    if (arch() != aarch64) {
      *defined = false;
      return 0;
    }

    RegData reg_data;
    if (DREG_V0 <= regno && regno <= DREG_V31) {
      reg_data = RegData(offsetof(ARM64Arch::user_fpsimd_state, vregs[0]) +
        ((regno - DREG_V0) * 16), 16);
    } else if (regno == DREG_FPSR) {
      reg_data = RegData(offsetof(ARM64Arch::user_fpsimd_state, fpsr),
                         sizeof(uint32_t));
    } else if (regno == DREG_FPCR) {
      reg_data = RegData(offsetof(ARM64Arch::user_fpsimd_state, fpcr),
                         sizeof(uint32_t));
#ifdef __aarch64__
    } else if (regno == DREG_PAUTH_DMASK || regno == DREG_PAUTH_CMASK) {
      uint64_t ptr = 1ULL << 55;
      // The XPAC instruction will copy bit 55 of the argument into the PAC mask
      // bits, so ptr will be set to the mask plus bit 55.
      if (regno == DREG_PAUTH_DMASK) {
        __asm__ __volatile__("xpacd %0" : "+r"(ptr));
      } else {
        __asm__ __volatile__("xpaci %0" : "+r"(ptr));
      }
      uint64_t mask = ptr & ~(1ULL << 55);
      *defined = true;
      memcpy(buf, &mask, sizeof(mask));
      return sizeof(mask);
#endif
    } else if (regno == DREG_TPIDR) {
      reg_data = RegData(sizeof(ARM64Arch::user_fpsimd_state),
                         sizeof(uint64_t));
      if (reg_data.end() > data_.size()) {
        *defined = false;
        return 0;
      }
    } else {
      *defined = false;
      return 0;
    }

    DEBUG_ASSERT(reg_data.end() <= data_.size());
    *defined = true;
    memcpy(buf, data_.data() + reg_data.offset, reg_data.size);
    return reg_data.size;
  }

  if (format_ != XSAVE) {
    *defined = false;
    return 0;
  }

  auto reg_data = xsave_register_data(arch(), regno);
  if (reg_data.offset < 0 || empty()) {
    *defined = false;
    return reg_data.size;
  }

  DEBUG_ASSERT(reg_data.size > 0);

  *defined = true;

  // Apparently before any AVX registers are used, the feature bit is not set
  // in the XSAVE data, so we'll just return 0 for them here.
  const uint64_t* xsave_features_ = xsave_features(data_);
  if (reg_data.xsave_feature_bit >= 0 &&
      (!xsave_features_ ||
       !(*xsave_features_ & (1 << reg_data.xsave_feature_bit)))) {
    memset(buf, 0, reg_data.size);
  } else {
    DEBUG_ASSERT(size_t(reg_data.offset + reg_data.size) <= data_.size());
    memcpy(buf, data_.data() + reg_data.offset, reg_data.size);
  }
  return reg_data.size;
}

bool ExtraRegisters::write_register(GdbServerRegister regno, const void* value,
                                    size_t value_size) {
  if (format_ == AARCH64_FPR) {
    if (arch() != aarch64) {
      return false;
    }

    RegData reg_data;
    if (DREG_V0 <= regno && regno <= DREG_V31) {
      reg_data = RegData(offsetof(ARM64Arch::user_fpsimd_state, vregs[0]) +
        ((regno - DREG_V0) * 16), 16);
    } else if (regno == DREG_FPSR) {
      reg_data = RegData(offsetof(ARM64Arch::user_fpsimd_state, fpsr),
                         sizeof(uint32_t));
    } else if (regno == DREG_FPCR) {
      reg_data = RegData(offsetof(ARM64Arch::user_fpsimd_state, fpcr),
                         sizeof(uint32_t));
    } else if (regno == DREG_TPIDR) {
      reg_data = RegData(sizeof(ARM64Arch::user_fpsimd_state),
                         sizeof(uint64_t));
      return false;
    }

    DEBUG_ASSERT(reg_data.size > 0);
    if ((size_t)reg_data.size != value_size) {
      LOG(warn) << "Register " << regno << "has mismatched sizes ("
                << reg_data.size << " vs " << value_size << ")";
      return false;
    }

    DEBUG_ASSERT(size_t(reg_data.offset + reg_data.size) <= data_.size());
    memcpy(data_.data() + reg_data.offset, value, value_size);
    return true;
  }

  if (format_ != XSAVE) {
    return false;
  }

  auto reg_data = xsave_register_data(arch(), regno);
  if (reg_data.offset < 0 || empty()) {
    return false;
  }

  DEBUG_ASSERT(reg_data.size > 0);
  if ((size_t)reg_data.size != value_size) {
    LOG(warn) << "Register " << regno << "has mismatched sizes ("
              << reg_data.size << " vs " << value_size << ")";
    return false;
  }

  if (reg_data.xsave_feature_bit >= 0) {
    uint64_t* xsave_features_ = xsave_features(data_);
    if (!xsave_features_) {
      return false;
    }

    *xsave_features_ |= (1 << reg_data.xsave_feature_bit);
  }

  memcpy(data_.data() + reg_data.offset, value, value_size);
  return true;
}

static const int xinuse_offset = 512;

uint64_t ExtraRegisters::read_xinuse(bool* defined) const {
  uint64_t ret;
  if (format_ != XSAVE || data_.size() < 512 + sizeof(ret)) {
    *defined = false;
    return 0;
  }

  memcpy(&ret, data_.data() + xinuse_offset, sizeof(ret));
  return ret;
}

uint64_t ExtraRegisters::read_fip(bool* defined) const {
  if (format_ != XSAVE) {
    *defined = false;
    return 0;
  }

  uint64_t ret;
  memcpy(&ret, data_.data() + fip_offset, sizeof(ret));
  return ret;
}

uint16_t ExtraRegisters::read_fop(bool* defined) const {
  if (format_ != XSAVE) {
    *defined = false;
    return 0;
  }

  uint16_t ret;
  memcpy(&ret, data_.data() + fop_offset, sizeof(ret));
  return ret;
}

uint32_t ExtraRegisters::read_mxcsr(bool* defined) const {
  if (format_ != XSAVE) {
    *defined = false;
    return 0;
  }

  uint32_t ret;
  memcpy(&ret, data_.data() + mxcsr_offset, sizeof(ret));
  return ret;
}

bool ExtraRegisters::clear_fip_fdp() {
  if (format_ != XSAVE) {
    return false;
  }

  bool ret = false;
  uint64_t v;
  memcpy(&v, data_.data() + fip_offset, sizeof(v));
  if (v != 0) {
    ret = true;
    memset(data_.data() + fip_offset, 0, 8);
  }
  memcpy(&v, data_.data() + fdp_offset, sizeof(v));
  if (v != 0) {
    ret = true;
    memset(data_.data() + fdp_offset, 0, 8);
  }
  return ret;
}

void ExtraRegisters::validate(Task* t) {
  if (format_ != XSAVE) {
    return;
  }

  ASSERT(t, data_.size() >= 512);
  uint32_t offset = 512;
  if (data_.size() > offset) {
    ASSERT(t, data_.size() >= offset + 64);
    offset += 64;
    const uint64_t* features = xsave_features(data_);
    if (features && (*features & (1 << AVX_FEATURE_BIT))) {
      ASSERT(t, data_.size() >= offset + 256);
    }
  }
}

static size_t get_full_value(const ExtraRegisters& r,
                             GdbServerRegister low,
                             GdbServerRegister higher,
                             GdbServerRegister highest,
                             uint8_t buf[128]) {
  bool defined = false;
  size_t len = r.read_register(buf, low, &defined);
  DEBUG_ASSERT(defined && len <= 64);
  if (higher != GdbServerRegister(0)) {
    size_t len2 = r.read_register(buf + len, higher, &defined);
    if (defined) {
      DEBUG_ASSERT(len == len2);
      len += len2;
    }
    if (highest != GdbServerRegister(0)) {
      size_t len3 = r.read_register(buf + len, highest, &defined);
      if (defined) {
        DEBUG_ASSERT(len == len3);
        len += len3;
      }
    }
  }
  return len;
}

static string reg_to_string(const ExtraRegisters& r,
                            GdbServerRegister low,
                            GdbServerRegister higher,
                            GdbServerRegister highest) {
  uint8_t buf[128];
  size_t len = get_full_value(r, low, higher, highest, buf);
  bool printed_digit = false;
  char out_buf[257];
  char* p = out_buf;
  for (int i = len - 1; i >= 0; --i) {
    if (!printed_digit && !buf[i] && i > 0) {
      continue;
    }
    p += sprintf(p, printed_digit ? "%02x" : "%x", buf[i]);
    printed_digit = true;
  }
  return out_buf;
}

static void print_reg(const ExtraRegisters& r, GdbServerRegister low,
                      GdbServerRegister higher, GdbServerRegister highest,
                      const char* name, FILE* f) {
  string out = reg_to_string(r, low, higher, highest);
  fprintf(f, "%s:0x%s", name, out.c_str());
}

static void print_regs(const ExtraRegisters& r, GdbServerRegister low,
                       GdbServerRegister higher, GdbServerRegister highest,
                       int num_regs, const char* name_base, FILE* f,
                       int first_index = 0) {
  for (int i = 0; i < num_regs; ++i) {
    char buf[80];
    sprintf(buf, "%s%d", name_base, first_index + i);
    print_reg(r, (GdbServerRegister)(low + i),
              higher == GdbServerRegister(0) ? higher : (GdbServerRegister)(higher + i),
              highest == GdbServerRegister(0) ? highest : (GdbServerRegister)(highest + i),
              buf, f);
    if (i < num_regs - 1) {
      fputc(' ', f);
    }
  }
}

void ExtraRegisters::print_register_file_compact(FILE* f) const {
  switch (arch_) {
    case x86:
      print_regs(*this, DREG_ST0, GdbServerRegister(0), GdbServerRegister(0), 8, "st", f);
      fputc(' ', f);
      print_regs(*this, DREG_XMM0, DREG_YMM0H, GdbServerRegister(0), 8, "ymm", f);
      break;
    case x86_64:
      print_regs(*this, DREG_64_ST0, GdbServerRegister(0), GdbServerRegister(0), 8, "st", f);
      fputc(' ', f);
      print_regs(*this, DREG_64_XMM0, DREG_64_YMM0H, DREG_64_ZMM0H, 16, "zmm", f);
      if (format_ == XSAVE &&
          (xsave_native_layout().supported_feature_bits &
           (1 << AVX_ZMM_HI16_FEATURE_BIT))) {
        fputc(' ', f);
        print_regs(*this, DREG_64_XMM16, DREG_64_YMM16H, DREG_64_ZMM16H, 16,
                   "zmm", f, 16);
      }
      break;
    case aarch64:
      DEBUG_ASSERT(format_ == AARCH64_FPR);
      print_regs(*this, DREG_V0, GdbServerRegister(0), GdbServerRegister(0), 32, "v", f);
      fputc(' ', f);
      print_reg(*this, DREG_FPSR, GdbServerRegister(0), GdbServerRegister(0), "fpsr", f);
      fputc(' ', f);
      print_reg(*this, DREG_FPCR, GdbServerRegister(0), GdbServerRegister(0), "fpcr", f);
      if (aarch64_has_vec_header()) {
        auto header = aarch64_vec_header();
        fprintf(f, " sve_vl:%d sme_vl:%d vec_flags:0x%x", header.sve_vl,
                header.sme_vl, header.flags);
        if (size_t vl = aarch64_sve_regs_vl()) {
          const uint8_t* regs = aarch64_sve_regs();
          for (int i = 0; i < 32; ++i) {
            fprintf(f, " z%d:%s", i,
                    bytes_to_string(regs + i * vl, vl).c_str());
          }
          for (int i = 0; i < 16; ++i) {
            fprintf(f, " p%d:%s", i,
                    bytes_to_string(regs + 32 * vl + i * (vl / 8), vl / 8).c_str());
          }
          fprintf(f, " ffr:%s",
                  bytes_to_string(regs + 32 * vl + 2 * vl, vl / 8).c_str());
        }
      }
      break;
    default:
      DEBUG_ASSERT(0 && "Unknown arch");
      break;
  }
}

static X86Arch::user_fpregs_struct convert_fxsave_to_x86_fpregs(
    const X86Arch::user_fpxregs_struct& buf) {
  X86Arch::user_fpregs_struct result;

  for (int i = 0; i < 8; ++i) {
    memcpy(reinterpret_cast<uint8_t*>(result.st_space) + i * 10,
           &buf.st_space[i * 4], 10);
  }

  result.cwd = buf.cwd | 0xffff0000;
  result.swd = buf.swd | 0xffff0000;
  // XXX Computing the correct twd is a pain. It probably doesn't matter to us
  // in practice.
  result.twd = 0;
  result.fip = buf.fip;
  result.fcs = buf.fcs;
  result.foo = buf.foo;
  result.fos = buf.fos;

  return result;
}

static void convert_x86_fpregs_to_fxsave(const X86Arch::user_fpregs_struct& buf,
                                         X86Arch::user_fpxregs_struct* result) {
  for (int i = 0; i < 8; ++i) {
    memcpy(&result->st_space[i * 4],
           reinterpret_cast<const uint8_t*>(buf.st_space) + i * 10, 10);
  }

  result->cwd = buf.cwd;
  result->swd = buf.swd;
  // XXX Computing the correct twd is a pain. It probably doesn't matter to us
  // in practice.
  result->fip = buf.fip;
  result->fcs = buf.fcs;
  result->foo = buf.foo;
  result->fos = buf.fos;
}

template <typename T> static vector<uint8_t> to_vector(const T& v) {
  vector<uint8_t> result;
  result.resize(sizeof(T));
  memcpy(result.data(), &v, sizeof(T));
  return result;
}

static uint32_t features_used(const uint8_t* data) {
  uint64_t features;
  memcpy(&features, data + xsave_header_offset, sizeof(features));
  return features;
}

bool ExtraRegisters::set_to_raw_data(SupportedArch a, Format format,
                                     const uint8_t* data, size_t data_size,
                                     const XSaveLayout& layout) {
  arch_ = a;
  format_ = NONE;

  if (format == NONE) {
    return true;
  }
  if (format == AARCH64_FPR) {
    if (data_size >= AARCH64_VEC_DATA_OFFSET) {
      AArch64VecHeader header;
      memcpy(&header, data + AARCH64_VEC_HEADER_OFFSET, sizeof(header));
      if (((header.flags & AARCH64_VEC_SM) &&
           !(header.flags & AARCH64_VEC_SVE_REGS)) ||
          ((header.flags & AARCH64_VEC_ZT) &&
           !(header.flags & AARCH64_VEC_ZA)) ||
          header.sve_vl % 16 || header.sme_vl % 16 ||
          data_size !=
              AARCH64_VEC_DATA_OFFSET + aarch64_vec_data_size(header)) {
        LOG(error) << "Invalid ARM64 ExtraRegisters vector state";
        return false;
      }
    } else if (data_size != sizeof(ARM64Arch::user_fpregs_struct) &&
               data_size != sizeof(ARM64Arch::user_fpregs_struct) + 8) {
      LOG(error) << "Invalid ARM64 ExtraRegisters data length: " << data_size;
      return false;
    }
    data_.resize(data_size);
    memcpy(data_.data(), data, data_size);
    format_ = AARCH64_FPR;
    return true;
  }

  if (format != XSAVE) {
    LOG(error) << "Unknown ExtraRegisters format: " << format;
    return false;
  }
  format_ = XSAVE;

  // Now we have to convert from the input XSAVE format to our
  // native XSAVE format. Be careful to handle possibly-corrupt input data.

  const XSaveLayout& native_layout = xsave_native_layout();
  if (data_size != layout.full_size) {
    LOG(error) << "Invalid XSAVE data length: " << data_size << ", expected "
               << layout.full_size;
    return false;
  }
  data_.resize(native_layout.full_size);
  DEBUG_ASSERT(data_.size() >= xsave_header_offset);
  if (layout.full_size < xsave_header_offset) {
    LOG(error) << "Invalid XSAVE layout size: " << layout.full_size;
    return false;
  }
  memcpy(data_.data(), data, xsave_header_offset);
  memset(data_.data() + xsave_header_offset, 0,
         data_.size() - xsave_header_offset);

  // Check for unsupported features being used
  if (layout.full_size >= xsave_header_end) {
    uint64_t features = features_used(data);
    /* Mask off the PKRU bit unconditionally here.
     * We want traces that are recorded on machines with PKRU but
     * that don't actually use PKRU to be replayable on machines
     * without PKRU. Linux, however, sets the PKRU register to
     * 0x55555554 (only the default key is allowed to access memory),
     * while the default hardware value is 0, so in some sense
     * PKRU is always in use.
     *
     * There are three classes of side effects of the pkey feature.
     * 1. The direct effects of syscalls such as pkey_alloc/pkey_mprotect
     *    on registers.
     * 2. Traps generated by the CPU when the protection keys are violated.
     * 3. The RDPKRU instruction writing to EAX.
     *
     * The first two are replayed exactly by rr. The latter will trigger
     * SIGILL on any machine without PKRU, which is no different from
     * any other new CPU instruction that doesn't have its own XSAVE
     * feature bit. So ignore the PKRU bit here and leave users on their
     * own with respect to RDPKRU.
     */
    features &= ~PKRU_FEATURE_MASK;
    if (features & ~native_layout.supported_feature_bits) {
      LOG(error) << "Unsupported CPU features found: got " << HEX(features)
                 << " (" << xsave_feature_string(features)
                 << "), supported: "
                 << HEX(native_layout.supported_feature_bits)
                 << " ("
                 << xsave_feature_string(native_layout.supported_feature_bits)
                 << "); Consider using `rr cpufeatures` and "
                 << "`rr record --disable-cpuid-features-(ext)`";
      return false;
    }
  }

  if (native_layout.full_size < xsave_header_end) {
    // No XSAVE supported here, we're done!
    return true;
  }
  if (layout.full_size < xsave_header_end) {
    // Degenerate XSAVE format without an actual XSAVE header. Assume x87+XMM
    // are in use.
    uint64_t assume_features_used = 0x3;
    memcpy(data_.data() + xsave_header_offset, &assume_features_used,
           sizeof(assume_features_used));
    return true;
  }

  uint64_t features = features_used(data);
  // OK, now both our native layout and the input layout are using the full
  // XSAVE header. Copy each optional and present area into the right place
  // in our struct.
  for (size_t i = 2; i < 64; ++i) {
    if (features & (uint64_t(1) << i)) {
      if (i >= layout.feature_layouts.size()) {
        LOG(error) << "Invalid feature " << i << " beyond max layout "
                   << layout.feature_layouts.size();
        return false;
      }
      const XSaveFeatureLayout& feature = layout.feature_layouts[i];
      if (uint64_t(feature.offset) + feature.size > layout.full_size) {
        LOG(error) << "Invalid feature region: " << feature.offset << "+"
                   << feature.size << " > " << layout.full_size;
        return false;
      }
      if (i >= native_layout.feature_layouts.size()) {
        if (i == PKRU_FEATURE_BIT) {
          // The native arch doesn't support PKRU.
          // This must be during replay, and as the comments above explain,
          // it's OK to not set PKRU during replay on a pre-PKRU CPU, so
          // we can just ignore this.
          features &= ~PKRU_FEATURE_MASK;
          continue;
        } else {
          LOG(error) << "Invalid feature " << i << " beyond max layout "
                     << layout.feature_layouts.size();
          return false;
        }
      }
      const XSaveFeatureLayout& native_feature =
          native_layout.feature_layouts[i];
      if (native_feature.size == 0 && i == PKRU_FEATURE_BIT) {
        // See the above comment about PKRU.
        features &= ~PKRU_FEATURE_MASK;
        continue;
      }
      if (feature.size != native_feature.size) {
        LOG(error) << "Feature " << i << " has wrong size " << feature.size
                   << ", expected " << native_feature.size;
        return false;
      }
      // The CPU should guarantee these
      DEBUG_ASSERT(native_feature.offset > 0);
      DEBUG_ASSERT(native_feature.offset + native_feature.size <=
                   native_layout.full_size);
      memcpy(data_.data() + native_feature.offset, data + feature.offset,
             feature.size);
    }
  }

  // Copy the header. Make sure to use our updated `features`.
  memcpy(data_.data() + xsave_header_offset, &features, sizeof(features));
  memcpy(data_.data() + xsave_header_offset + sizeof(features),
         data + xsave_header_offset + sizeof(features),
         xsave_header_size - sizeof(features));

  return true;
}

vector<uint8_t> ExtraRegisters::get_user_fpregs_struct(
    SupportedArch arch) const {
  switch (arch) {
    case x86:
      DEBUG_ASSERT(format_ == XSAVE);
      DEBUG_ASSERT(data_.size() >= sizeof(X86Arch::user_fpxregs_struct));
      return to_vector(convert_fxsave_to_x86_fpregs(
          *reinterpret_cast<const X86Arch::user_fpxregs_struct*>(
              data_.data())));
    case x86_64:
      DEBUG_ASSERT(format_ == XSAVE);
      DEBUG_ASSERT(data_.size() >= sizeof(X64Arch::user_fpregs_struct));
      return to_vector(
          *reinterpret_cast<const X64Arch::user_fpregs_struct*>(data_.data()));
    case aarch64:
      DEBUG_ASSERT(format_ == AARCH64_FPR);
      DEBUG_ASSERT(data_.size() >= sizeof(ARM64Arch::user_fpregs_struct));
      return to_vector(
          *reinterpret_cast<const ARM64Arch::user_fpregs_struct*>(data_.data()));
    default:
      DEBUG_ASSERT(0 && "Unknown arch");
      return vector<uint8_t>();
  }
}

void ExtraRegisters::set_user_fpregs_struct(Task* t, SupportedArch arch,
                                            void* data, size_t size) {
  switch (arch) {
    case x86:
      DEBUG_ASSERT(format_ == XSAVE);
      ASSERT(t, size >= sizeof(X86Arch::user_fpregs_struct));
      ASSERT(t, data_.size() >= sizeof(X86Arch::user_fpxregs_struct));
      convert_x86_fpregs_to_fxsave(
          *static_cast<X86Arch::user_fpregs_struct*>(data),
          reinterpret_cast<X86Arch::user_fpxregs_struct*>(data_.data()));
      return;
    case x86_64:
      DEBUG_ASSERT(format_ == XSAVE);
      ASSERT(t, data_.size() >= sizeof(X64Arch::user_fpregs_struct));
      ASSERT(t, size >= sizeof(X64Arch::user_fpregs_struct));
      memcpy(data_.data(), data, sizeof(X64Arch::user_fpregs_struct));
      return;
    case aarch64:
      DEBUG_ASSERT(format_ == AARCH64_FPR);
      ASSERT(t, size >= sizeof(ARM64Arch::user_fpregs_struct));
      ASSERT(t, data_.size() >= sizeof(ARM64Arch::user_fpregs_struct));
      memcpy(data_.data(), data, sizeof(ARM64Arch::user_fpregs_struct));
      if (size_t vl = aarch64_sve_regs_vl()) {
        // Like the kernel, zero the rest of the Z registers.
        uint8_t* z = data_.data() + AARCH64_VEC_DATA_OFFSET;
        for (int i = 0; i < 32; ++i) {
          memset(z + i * vl + 16, 0, vl - 16);
        }
      }
      return;
    default:
      DEBUG_ASSERT(0 && "Unknown arch");
  }
}

X86Arch::user_fpxregs_struct ExtraRegisters::get_user_fpxregs_struct() const {
  DEBUG_ASSERT(format_ == XSAVE);
  DEBUG_ASSERT(arch_ == x86);
  DEBUG_ASSERT(data_.size() >= sizeof(X86Arch::user_fpxregs_struct));
  return *reinterpret_cast<const X86Arch::user_fpxregs_struct*>(data_.data());
}

void ExtraRegisters::set_user_fpxregs_struct(
    Task* t, const X86Arch::user_fpxregs_struct& regs) {
  ASSERT(t, format_ == XSAVE);
  ASSERT(t, arch_ == x86);
  ASSERT(t, data_.size() >= sizeof(X86Arch::user_fpxregs_struct));
  memcpy(data_.data(), &regs, sizeof(regs));
}

static void set_word(SupportedArch arch, vector<uint8_t>& v, GdbServerRegister r,
                     int word) {
  RegData d = xsave_register_data(arch, r);
  DEBUG_ASSERT(d.size == 4);
  DEBUG_ASSERT(d.offset + d.size <= (int)v.size());
  DEBUG_ASSERT(-1 == d.xsave_feature_bit);
  *reinterpret_cast<int*>(v.data() + d.offset) = word;
}

void ExtraRegisters::reset() {
  if (aarch64_has_vec_header()) {
    // Keep the vector lengths. They are not registers and exec
    // has already set them to what they should be.
    auto header = aarch64_vec_header();
    header.flags &= AARCH64_VEC_SVE_VL_INHERIT | AARCH64_VEC_SME_VL_INHERIT;
    data_.resize(AARCH64_VEC_DATA_OFFSET);
    memset(data_.data(), 0, data_.size());
    memcpy(data_.data() + AARCH64_VEC_HEADER_OFFSET, &header, sizeof(header));
    return;
  }
  memset(data_.data(), 0, data_.size());
  if (is_x86ish(arch())) {
    DEBUG_ASSERT(format_ == XSAVE);
    if (arch() == x86_64) {
      set_word(arch(), data_, DREG_64_MXCSR, 0x1f80);
      set_word(arch(), data_, DREG_64_FCTRL, 0x37f);
    } else {
      set_word(arch(), data_, DREG_MXCSR, 0x1f80);
      set_word(arch(), data_, DREG_FCTRL, 0x37f);
    }
    uint64_t xinuse;
    if (data_.size() >= xinuse_offset + sizeof(xinuse)) {
      memcpy(&xinuse, data_.data() + xinuse_offset, sizeof(xinuse));

      /* We have observed (Skylake, Linux 4.10) the system setting XINUSE's 0 bit
      * to indicate x87-in-use, at times unrelated to x87 actually being used.
      * Work around this by setting the bit unconditionally after exec.
      */
      xinuse |= 1;

      /* If the system supports the PKRU feature, the PKRU feature bit must be
      * set in order to get the kernel to properly update the PKRU register
      * value. If this is not set, it has been observed that the PKRU register
      * may occasionally contain "stale" values, particularly after involuntary
      * context switches.
      * Avoid this issue by setting the bit if the feature is supported by the
      * CPU.
      */
      if (xcr0() & PKRU_FEATURE_MASK) {
        RegData d = xsave_register_data(arch(), arch() == x86_64 ? DREG_64_PKRU : DREG_PKRU);
        DEBUG_ASSERT(d.xsave_feature_bit == PKRU_FEATURE_BIT);
        DEBUG_ASSERT(d.offset + d.size <= (int)data_.size());
        *reinterpret_cast<int*>(data_.data() + d.offset) = 0x55555554;
        xinuse |= PKRU_FEATURE_MASK;
      }

      memcpy(data_.data() + xinuse_offset, &xinuse, sizeof(xinuse));
    }
  } else {
    DEBUG_ASSERT(format_ == AARCH64_FPR);
    DEBUG_ASSERT(arch() == aarch64 &&
      "Ensure that nothing is required here for your architecture.");
  }
}

static void compare_regs(const ExtraRegisters& reg1,
                         const ExtraRegisters& reg2,
                         GdbServerRegister low,
                         GdbServerRegister higher,
                         GdbServerRegister highest,
                         int num_regs, const char* name_base,
                         Registers::Comparison& result,
                         int first_index = 0) {
  for (int i = 0; i < num_regs; ++i) {
    GdbServerRegister this_low = (GdbServerRegister)(low + i);
    GdbServerRegister this_higher = higher == GdbServerRegister(0) ? higher : (GdbServerRegister)(higher + i);
    GdbServerRegister this_highest = highest == GdbServerRegister(0) ? highest : (GdbServerRegister)(highest + i);
    uint8_t buf1[128];
    size_t len1 = get_full_value(reg1, this_low, this_higher, this_highest, buf1);
    uint8_t buf2[128];
    size_t len2 = get_full_value(reg2, this_low, this_higher, this_highest, buf2);
    DEBUG_ASSERT(len1 == len2);

    if (!memcmp(buf1, buf2, len1)) {
      continue;
    }

    ++result.mismatch_count;
    if (result.store_mismatches) {
      char regname[80];
      sprintf(regname, "%s%d", name_base, first_index + i);
      result.mismatches.push_back({regname, reg_to_string(reg1, this_low, this_higher, this_highest),
          reg_to_string(reg2, this_low, this_higher, this_highest)});
    }
  }
}

static string bytes_to_string(const uint8_t* data, size_t size) {
  // Print as a little endian number, skipping high zeros.
  while (size > 1 && !data[size - 1]) {
    --size;
  }
  string s = "0x";
  char buf[3];
  for (size_t i = size; i > 0; --i) {
    sprintf(buf, "%02x", data[i - 1]);
    s += buf;
  }
  return s;
}

static void add_mismatch(Registers::Comparison& result, const string& name,
                         const string& v1, const string& v2) {
  ++result.mismatch_count;
  if (result.store_mismatches) {
    result.mismatches.push_back({name, v1, v2});
  }
}

static void compare_bytes(Registers::Comparison& result, const string& name,
                          const uint8_t* d1, const uint8_t* d2, size_t size) {
  if (size && memcmp(d1, d2, size)) {
    add_mismatch(result, name, bytes_to_string(d1, size),
                 bytes_to_string(d2, size));
  }
}

static void compare_aarch64_vec_state(const ExtraRegisters& reg1,
                                      const ExtraRegisters& reg2,
                                      Registers::Comparison& result) {
  if (!reg1.aarch64_has_vec_header() || !reg2.aarch64_has_vec_header()) {
    // e.g. traces recorded by versions of rr that didn't know about
    // SVE and SME.
    return;
  }
  auto h1 = reg1.aarch64_vec_header();
  auto h2 = reg2.aarch64_vec_header();
  if (h1.sve_vl != h2.sve_vl) {
    add_mismatch(result, "sve_vl", to_string(h1.sve_vl), to_string(h2.sve_vl));
  }
  if (h1.sme_vl != h2.sme_vl) {
    add_mismatch(result, "sme_vl", to_string(h1.sme_vl), to_string(h2.sme_vl));
  }
  const uint32_t svcr_flags =
      ExtraRegisters::AARCH64_VEC_SM | ExtraRegisters::AARCH64_VEC_ZA;
  if ((h1.flags & svcr_flags) != (h2.flags & svcr_flags)) {
    auto svcr = [&](uint32_t flags) {
      return string((flags & ExtraRegisters::AARCH64_VEC_SM) ? "SM" : "") +
             ((flags & ExtraRegisters::AARCH64_VEC_ZA) ? "ZA" : "");
    };
    add_mismatch(result, "svcr", svcr(h1.flags), svcr(h2.flags));
  }

  // If only one side has the SVE registers the other one has
  // FPSIMD only state which means that the registers are zero
  // other than the bits shared with the V registers.
  size_t vl1 = reg1.aarch64_sve_regs_vl();
  size_t vl2 = reg2.aarch64_sve_regs_vl();
  size_t vl = max(vl1, vl2);
  if (vl && (!vl1 || !vl2 || vl1 == vl2)) {
    vector<uint8_t> zero;
    const uint8_t* r1 = reg1.aarch64_sve_regs();
    const uint8_t* r2 = reg2.aarch64_sve_regs();
    if (!r1 || !r2) {
      zero.resize(ExtraRegisters::aarch64_sve_regs_size(vl));
      if (!r1) {
        r1 = zero.data();
      }
      if (!r2) {
        r2 = zero.data();
      }
    }
    for (int i = 0; i < 32; ++i) {
      // Bits [127:0] were compared as the V registers above.
      compare_bytes(result, "z" + to_string(i) + "[high]", r1 + i * vl + 16,
                    r2 + i * vl + 16, vl - 16);
    }
    size_t pl = vl / 8;
    for (int i = 0; i < 16; ++i) {
      compare_bytes(result, "p" + to_string(i), r1 + 32 * vl + i * pl,
                    r2 + 32 * vl + i * pl, pl);
    }
    compare_bytes(result, "ffr", r1 + 32 * vl + 16 * pl,
                  r2 + 32 * vl + 16 * pl, pl);
  }
  if (h1.sme_vl == h2.sme_vl) {
    const uint8_t* za1 = reg1.aarch64_za();
    const uint8_t* za2 = reg2.aarch64_za();
    if (za1 && za2) {
      compare_bytes(result, "za", za1, za2, size_t(h1.sme_vl) * h1.sme_vl);
    }
    // ZT0 is zero if the hardware has it and the trace doesn't.
    const uint8_t* zt1 = reg1.aarch64_zt();
    const uint8_t* zt2 = reg2.aarch64_zt();
    if (za1 && za2 && (zt1 || zt2)) {
      static const uint8_t zero_zt[ExtraRegisters::AARCH64_ZT_SIZE] = {0};
      compare_bytes(result, "zt0", zt1 ? zt1 : zero_zt, zt2 ? zt2 : zero_zt,
                    ExtraRegisters::AARCH64_ZT_SIZE);
    }
  }
}

void ExtraRegisters::compare_internal(const ExtraRegisters& reg2,
  Registers::Comparison& result) const {
  const GdbServerRegister NOT_PRESENT = GdbServerRegister(0);
  if (arch() != reg2.arch()) {
    FATAL() << "Can't compare register files with different archs";
  }

  if (format() == NONE || reg2.format() == NONE) {
    // Not enough data to check anything
    return;
  }
  if (format() != reg2.format()) {
    FATAL() << "Can't compare register files with different formats";
  }
  bool avx_present = false;
  bool avx512_present = false;
  bool avx512_hiregs_present = false;
  if (format() == XSAVE) {
    uint64_t feature_bits = xsave_native_layout().supported_feature_bits;
    avx_present = !!(feature_bits & (1 << AVX_FEATURE_BIT));
    avx512_present = !!(feature_bits & (1 << AVX_ZMM_HI256_FEATURE_BIT));
    avx512_hiregs_present = !!(feature_bits & (1 << AVX_ZMM_HI16_FEATURE_BIT));
  }

  switch (arch()) {
    case x86:
      compare_regs(*this, reg2, DREG_ST0, NOT_PRESENT, NOT_PRESENT, 8, "st", result);
      compare_regs(*this, reg2, DREG_XMM0, avx_present ? DREG_YMM0H : NOT_PRESENT,
          avx512_present ? DREG_ZMM0H : NOT_PRESENT, 8, "zmm", result);
      break;
    case x86_64:
      compare_regs(*this, reg2, DREG_64_ST0, NOT_PRESENT, NOT_PRESENT, 8, "st", result);
      compare_regs(*this, reg2, DREG_64_XMM0, avx_present ? DREG_64_YMM0H : NOT_PRESENT,
          avx512_present ? DREG_64_ZMM0H : NOT_PRESENT, 16, "zmm", result);
      if (avx512_hiregs_present) {
        compare_regs(*this, reg2, DREG_64_XMM16, DREG_64_YMM16H,
            avx512_present ? DREG_64_ZMM16H : NOT_PRESENT, 16, "zmm", result, 16);
      }
      break;
    case aarch64:
      DEBUG_ASSERT(format_ == AARCH64_FPR);
      compare_regs(*this, reg2, DREG_V0, NOT_PRESENT, NOT_PRESENT, 32, "v", result);
      compare_aarch64_vec_state(*this, reg2, result);
      break;
    default:
      DEBUG_ASSERT(0 && "Unknown arch");
      break;
  }
}

} // namespace rr

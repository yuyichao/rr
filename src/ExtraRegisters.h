/* -*- Mode: C++; tab-width: 8; c-basic-offset: 2; indent-tabs-mode: nil; -*- */

#ifndef RR_EXTRA_REGISTERS_H_
#define RR_EXTRA_REGISTERS_H_

#include <stddef.h>
#include <stdint.h>

#include <vector>

#include "GdbServerRegister.h"
#include "Registers.h"
#include "kernel_abi.h"

namespace rr {

class ReplayTask;
struct XSaveLayout;

/**
 * An ExtraRegisters object contains values for all user-space-visible
 * registers other than those in Registers.
 *
 * Task is responsible for creating meaningful values of this class.
 *
 * The only reason this class has an arch() is to enable us to
 * interpret GdbServerRegister.
 */
class ExtraRegisters {
public:
  // Create empty (uninitialized/unknown registers) value
  ExtraRegisters(SupportedArch arch = x86)
      : format_(NONE), arch_(arch) {}
  enum Format { NONE,
  /**
   * The XSAVE format is x86(_64) only.
   * On a x86 64-bit kernel, these structures are initialized by an XSAVE64 or
   * FXSAVE64.
   * On a x86 32-bit kernel, they are initialized by an XSAVE or FXSAVE.
   *
   * The layouts are basically the same in the first 512 bytes --- an
   * FXSAVE(64) area. The differences are:
   * -- On a 64-bit kernel, registers XMM8-XMM15 are saved, but on a 32-bit
   * kernel they are not (that space is reserved).
   * -- On a 64-bit kernel, bytes 8-15 store a 64-bit "FPU IP" address,
   * but on a 32-bit kernel they store "FPU IP/CS". Likewise,
   * bytes 16-23 store "FPU DP" or "FPU DP/DS".
   * We basically ignore these differences. If gdb requests 32-bit-specific
   * registers, we return them, assuming that the data there is valid.
   *
   * XSAVE/XSAVE64 have extra information after the first 512 bytes, which we
   * currently save and restore but do not otherwise use. If the data record
   * has more than 512 bytes then it's an XSAVE(64) area, otherwise it's just
   * the FXSAVE(64) area.
   *
   * The data always uses our CPU's native XSAVE layout. When reading a trace,
   * we need to convert from the trace's CPU's XSAVE layout to our layout.
   */
  XSAVE,
  /**
   * Stores the content of the NT_FPREGS regset for Aarch64.
   * The first sizeof(ARM64Arch::user_fpregs_struct) bytes (or less) are
   * a ARM64Arch::user_fpregs_struct.
   * The next 8 bytes after that (if present) are TPIDR.
   *
   * On hardware that supports SVE or SME this is followed by
   * (see the AARCH64_*_OFFSET constants below)
   * -- 8 bytes for TPIDR2 (zero if the hardware does not have it)
   * -- an AArch64VecHeader
   * -- if AARCH64_VEC_SVE_REGS is set, Z0-Z31, P0-P15 and FFR in this order
   *    without any padding. The size of each Z register is the SVE vector
   *    length or, if AARCH64_VEC_SM is set, the SME (streaming) vector length.
   *    The size of the others is 1/8 of that.
   *    Bits [127:0] of the Z registers here are ignored.
   *    The values in user_fpregs_struct are used instead.
   *    If AARCH64_VEC_SVE_REGS is not set the task only has FPSIMD state,
   *    i.e. the registers are zero other than bits [127:0] of the Z registers.
   * -- if AARCH64_VEC_ZA is set, the ZA register (sme_vl * sme_vl bytes).
   * -- if AARCH64_VEC_ZT is set, the ZT0 register (64 bytes).
   */
  AARCH64_FPR };

  struct AArch64VecHeader {
    // SVE vector length in bytes. 0 if SVE is not supported.
    uint16_t sve_vl;
    // SME vector length in bytes. 0 if SME is not supported.
    uint16_t sme_vl;
    // AARCH64_VEC_* flags
    uint32_t flags;
  };
  enum {
    // The Z, P and FFR registers are present.
    AARCH64_VEC_SVE_REGS = 1 << 0,
    // PSTATE.SM is set (streaming mode). Implies AARCH64_VEC_SVE_REGS.
    AARCH64_VEC_SM = 1 << 1,
    // PSTATE.ZA is set and the ZA register is present.
    AARCH64_VEC_ZA = 1 << 2,
    // The ZT0 register is present. Implies AARCH64_VEC_ZA.
    AARCH64_VEC_ZT = 1 << 3,
    // PR_SVE_VL_INHERIT is set
    AARCH64_VEC_SVE_VL_INHERIT = 1 << 4,
    // PR_SME_VL_INHERIT is set
    AARCH64_VEC_SME_VL_INHERIT = 1 << 5,
  };
  static const size_t AARCH64_TPIDR_OFFSET =
      sizeof(ARM64Arch::user_fpregs_struct);
  static const size_t AARCH64_TPIDR2_OFFSET = AARCH64_TPIDR_OFFSET + 8;
  static const size_t AARCH64_VEC_HEADER_OFFSET = AARCH64_TPIDR2_OFFSET + 8;
  static const size_t AARCH64_VEC_DATA_OFFSET =
      AARCH64_VEC_HEADER_OFFSET + sizeof(AArch64VecHeader);
  static const size_t AARCH64_ZT_SIZE = 64;

  /**
   * The size of the Z, P and FFR registers together for vector length `vl`.
   */
  static size_t aarch64_sve_regs_size(size_t vl) { return 32 * vl + 17 * (vl / 8); }
  /**
   * The size of the data following the AArch64VecHeader `header`.
   */
  static size_t aarch64_vec_data_size(const AArch64VecHeader& header);

  bool aarch64_has_vec_header() const {
    return format_ == AARCH64_FPR && data_.size() >= AARCH64_VEC_DATA_OFFSET;
  }
  /**
   * Returns an all zero header if we do not have one.
   */
  AArch64VecHeader aarch64_vec_header() const;
  /**
   * The length of the Z registers in the current mode.
   * Returns 0 if AARCH64_VEC_SVE_REGS is not set.
   */
  size_t aarch64_sve_regs_vl() const;
  /**
   * Pointers to the corresponding data, nullptr if not present.
   */
  const uint8_t* aarch64_sve_regs() const;
  uint8_t* aarch64_sve_regs_mutable() {
    return const_cast<uint8_t*>(aarch64_sve_regs());
  }
  /**
   * V0-V31, i.e. the authoritative bits [127:0] of the Z registers.
   */
  uint8_t* aarch64_vregs_mutable() { return data_.data(); }
  const uint8_t* aarch64_za() const;
  const uint8_t* aarch64_zt() const;
  /**
   * Read one of the registers of gdb's SVE, SME and SME2 features, where
   * the debugger was told that the Z registers are `z_size` bytes and that
   * the SME vector length is `sme_vl` bytes. Registers that are shorter
   * than that in the current mode are zero-extended, registers that do not
   * currently exist read as zero. Returns false if `regno` is not such a
   * register.
   */
  bool aarch64_read_vec_register(GdbServerRegister regno, size_t z_size,
                                 size_t sme_vl,
                                 std::vector<uint8_t>& value) const;
  /**
   * Write a register read by aarch64_read_vec_register(). Returns false if
   * `regno` is not such a register. Only Z, P and FFR are actually written,
   * and only the parts of them that currently exist.
   */
  bool aarch64_write_vec_register(GdbServerRegister regno,
                                  const uint8_t* value, size_t value_size);
  /**
   * The contents of the NT_ARM_TLS regset: TPIDR followed by, if
   * we have it, TPIDR2. Setting it ignores anything we don't have.
   */
  std::vector<uint8_t> aarch64_tls_regset() const;
  void aarch64_set_tls_regset(const uint8_t* data, size_t size);
  /**
   * Returns true if a syscall would change the state, i.e. if
   * `aarch64_apply_syscall_effects` would change any register values.
   */
  bool aarch64_syscall_changes_state() const;
  /**
   * Change the state to what the kernel leaves it in after a syscall.
   * Returns true if the state changed.
   */
  bool aarch64_apply_syscall_effects();

  // Set values from raw data, with the given XSAVE layout. Returns false
  // if this could not be done.
  bool set_to_raw_data(SupportedArch a, Format format, const uint8_t* data,
                       size_t data_size, const XSaveLayout& layout);
  Format format() const { return format_; }
  SupportedArch arch() const { return arch_; }
  const std::vector<uint8_t> data() const { return data_; }
  int data_size() const { return data_.size(); }
  const uint8_t* data_bytes() const { return data_.data(); }
  bool empty() const { return data_.empty(); }

  /**
   * Read XSAVE `xinuse` field
   */
  uint64_t read_xinuse(bool* defined) const;

  /**
   * Read FIP field
   */
  uint64_t read_fip(bool* defined) const;

  /**
   * Read FOP field
   */
  uint16_t read_fop(bool* defined) const;

  /**
   * Read MXCSR field
   */
  uint32_t read_mxcsr(bool* defined) const;

  /**
   * Clear FIP and FDP registers if they're present.
   * Returns true if the registers changed.
   */
  bool clear_fip_fdp();

  /**
   * Like |Registers::read_register()|, except attempts to read
   * the value of an "extra register" (floating point / vector).
   */
  size_t read_register(uint8_t* buf, GdbServerRegister regno, bool* defined) const;

  /**
   * Like |Registers::write_register()|, except attempts to write
   * the value of an "extra register" (floating point / vector).
   */
  bool write_register(GdbServerRegister regno, const void* value, size_t value_size);

  /**
   * Get a user_fpregs_struct for a particular Arch from these ExtraRegisters.
   */
  std::vector<uint8_t> get_user_fpregs_struct(SupportedArch arch) const;

  /**
   * Update registers from a user_fpregs_struct.
   */
  void set_user_fpregs_struct(Task* t, SupportedArch arch, void* data,
                              size_t size);

  /**
   * Get a user_fpxregs_struct for from these ExtraRegisters.
   */
  X86Arch::user_fpxregs_struct get_user_fpxregs_struct() const;

  /**
   * Update registers from a user_fpxregs_struct.
   */
  void set_user_fpxregs_struct(Task* t,
                               const X86Arch::user_fpxregs_struct& regs);

  void print_register_file_compact(FILE* f) const;

  /**
   * Reset to post-exec initial state
   */
  void reset();

  void validate(Task* t);

  /**
   * Return true if |reg1| matches |reg2|.  Passing EXPECT_MISMATCHES
   * indicates that the caller is using this as a general register
   * compare and nothing special should be done if the register files
   * mismatch.  Passing LOG_MISMATCHES will log the registers that don't
   * match.  Passing BAIL_ON_MISMATCH will additionally abort on
   * mismatch.
   * This is conservative; we only return false if we have enough
   * information to verify that the registers definitely don't match.
   * The register files must have the same arch.
   */
  Registers::Comparison compare_with(const ExtraRegisters& reg2) const {
    Registers::Comparison result;
    compare_internal(reg2, result);
    return result;
  }

  bool matches(const ExtraRegisters& reg2) const {
    Registers::Comparison result;
    result.store_mismatches = false;
    compare_internal(reg2, result);
    return !result.mismatch_count;
  }

private:
  friend class Task;

  void compare_internal(const ExtraRegisters& reg2, Registers::Comparison& result) const;

  Format format_;
  SupportedArch arch_;
  std::vector<uint8_t> data_;
};

} // namespace rr

#endif /* RR_EXTRA_REGISTERS_H_ */

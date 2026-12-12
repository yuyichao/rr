/* -*- Mode: C++; tab-width: 8; c-basic-offset: 2; indent-tabs-mode: nil; -*- */

#ifndef RR_TARGET_DESCRIPTION_H_
#define RR_TARGET_DESCRIPTION_H_

#include <cstdint>

#include "ExtraRegisters.h"
#include "kernel_abi.h"
#include "TraceStream.h"

namespace rr {

enum class TargetFeature : uint8_t {
  Core = 0,
  SSE,
  Linux,
  Segment,
  AVX,
  AVX512,
  PKeys,
  FPU,
  PAuth,
  Tls,
  SVE,
  SME,
  SME2,
};

class TargetDescription {
public:
  /**
   * `extra_regs`, if not null, are the registers of a task being debugged.
   * They determine the sizes of the AArch64 SVE and SME registers.
   */
  explicit TargetDescription(rr::SupportedArch arch, const TraceReader* trace,
                             const ExtraRegisters* extra_regs = nullptr);
  uint32_t cpu_features() const {
    uint32_t result = 0;
    for (TargetFeature f : target_features) {
      result |= 1 << static_cast<uint32_t>(f);
    }
    return result;
  }
  std::string to_xml(const char* annex) const;
  /**
   * The size in bytes the debugger was given for the AArch64 Z registers, or
   * 0 if it was only told about the V registers. gdb cannot change the size
   * of a register while connected, so this is the longest vector length the
   * task can have, whether in streaming mode or not. The Z, P and FFR
   * registers are zero-extended to it in the other mode.
   */
  size_t aarch64_z_size() const { return aarch64_z_size_; }
  /**
   * The SME vector length in bytes the debugger was given for ZA, or 0.
   */
  size_t aarch64_sme_vl() const { return aarch64_sme_vl_; }

private:
  SupportedArch arch;
  std::vector<TargetFeature> target_features;
  size_t aarch64_z_size_ = 0;
  size_t aarch64_sme_vl_ = 0;
};
} // namespace rr

#endif /* RR_TARGET_DESCRIPTION_H_ */
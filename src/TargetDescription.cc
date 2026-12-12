/* -*- Mode: C++; tab-width: 8; c-basic-offset: 2; indent-tabs-mode: nil; -*- */

#include "TargetDescription.h"

#include <sstream>

#include "GdbServerConnection.h"
#include "kernel_abi.h"
#include "util.h"

using namespace std;

namespace rr {

class FeatureStream {
public:
  string result() { return stream.str(); }

  template <typename Any>
  friend FeatureStream& operator<<(FeatureStream& stream, Any any);

private:
  stringstream stream;
  const char* arch_prefix;
};

template <typename Any>
FeatureStream& operator<<(FeatureStream& stream, Any any) {
  stream.stream << any;
  return stream;
}

template <>
FeatureStream& operator<<(FeatureStream& stream, rr::SupportedArch arch) {
  stream << "<architecture>";
  switch (arch) {
    case rr::x86:
      stream << "i386";
      stream.arch_prefix = "32bit-";
      break;
    case rr::x86_64:
      stream << "i386:x86-64";
      stream.arch_prefix = "64bit-";
      break;
    case rr::aarch64:
      stream << "aarch64";
      stream.arch_prefix = "aarch64-";
      break;
  }
  stream << "</architecture>\n";
  return stream;
}

template <>
FeatureStream& operator<<(FeatureStream& stream, TargetFeature feature) {
  DEBUG_ASSERT(stream.arch_prefix != nullptr &&
               "No architecture has been provided to description");
  // We can only emit `include` here. It may be tempting to emit
  // some `<feature>`s here directly, and that works in GDB, but doesn't
  // work in LLDB because LLDB processes all `<feature>`s before all
  // includes.
  stream << R"(<xi:include href=")" << stream.arch_prefix;
  switch (feature) {
    case TargetFeature::Core:
      stream << "core.xml";
      break;
    case TargetFeature::Linux:
      stream << "linux.xml";
      break;
    case TargetFeature::SSE:
      stream << "sse.xml";
      break;
    case TargetFeature::AVX:
      stream << "avx.xml";
      break;
    case TargetFeature::AVX512:
      stream << "avx512.xml";
      break;
    case TargetFeature::PKeys:
      stream << "pkeys.xml";
      break;
    case TargetFeature::Segment:
      stream << "seg.xml";
      break;
    case TargetFeature::FPU:
      stream << "fpu.xml";
      break;
    case TargetFeature::PAuth:
      stream << "pauth.xml";
      break;
    case TargetFeature::Tls:
      stream << "tls.xml";
      break;
    case TargetFeature::SVE:
      stream << "sve.xml";
      break;
    case TargetFeature::SME:
      stream << "sme.xml";
      break;
    case TargetFeature::SME2:
      stream << "sme2.xml";
      break;
    default:
      CLEAN_FATAL() << "Unsupported feature";
  }
  stream << R"("/>)" << '\n';
  return stream;
}

static void get_x86_cpu_features_from_cpuid(const vector<CPUIDRecord>& cpuid_records,
    vector<TargetFeature>& target_features) {
  auto cpuid_data =
      find_cpuid_record(cpuid_records, CPUID_GETEXTENDEDFEATURES, 0);
  bool pku = cpuid_data != nullptr && (cpuid_data->out.ecx & PKU_FEATURE_FLAG);
  bool avx512 = cpuid_data != nullptr && (cpuid_data->out.ebx & AVX_512_FOUNDATION_FLAG);
  cpuid_data = find_cpuid_record(cpuid_records, CPUID_GETFEATURES, 0);
  unsigned int AVX_cpuid_flags = AVX_FEATURE_FLAG | OSXSAVE_FEATURE_FLAG;
  bool avx = cpuid_data != nullptr && (cpuid_data->out.ecx & AVX_cpuid_flags) == AVX_cpuid_flags;

  if (avx) {
    target_features.push_back(TargetFeature::AVX);
  }
  if (avx512) {
    target_features.push_back(TargetFeature::AVX512);
  }
  if (pku) {
    target_features.push_back(TargetFeature::PKeys);
  }
}

static void get_x86_cpu_features(const TraceReader* trace,
    vector<TargetFeature>& target_features) {
  if (trace == nullptr) {
    return get_x86_cpu_features_from_cpuid(all_cpuid_records(),
        target_features);
  }
  return get_x86_cpu_features_from_cpuid(trace->cpuid_records(),
        target_features);
}

static void get_arm_cpu_features(const TraceReader* trace,
    vector<TargetFeature>& target_features) {
  bool pauth;
  bool tpidr;
  if (trace != nullptr) {
    pauth = trace->aarch64_pauth();
    tpidr = trace->aarch64_tpidr();
  } else {
    pauth = aarch64_pauth_enabled();
    tpidr = true;
  }

  if (tpidr) {
    target_features.push_back(TargetFeature::Tls);
  }
  if (pauth) {
    target_features.push_back(TargetFeature::PAuth);
  }
}

TargetDescription::TargetDescription(rr::SupportedArch arch,
                                     const TraceReader* trace,
                                     const ExtraRegisters* extra_regs)
    : arch(arch) {
  switch (arch) {
    case rr::x86:
      target_features.push_back(TargetFeature::Core);
      target_features.push_back(TargetFeature::SSE);
      target_features.push_back(TargetFeature::Linux);
      get_x86_cpu_features(trace, target_features);
      break;
    case rr::x86_64:
      target_features.push_back(TargetFeature::Core);
      target_features.push_back(TargetFeature::SSE);
      target_features.push_back(TargetFeature::Linux);
      target_features.push_back(TargetFeature::Segment);
      get_x86_cpu_features(trace, target_features);
      break;
    case rr::aarch64: {
      target_features.push_back(TargetFeature::Core);
      // The vector lengths are zero if the tracee can't see the feature.
      ExtraRegisters::AArch64VecHeader vec_header = { 0, 0, 0 };
      if (extra_regs) {
        vec_header = extra_regs->aarch64_vec_header();
      }
      aarch64_z_size_ = max(vec_header.sve_vl, vec_header.sme_vl);
      aarch64_sme_vl_ = vec_header.sme_vl;
      target_features.push_back(aarch64_z_size_ ? TargetFeature::SVE
                                                : TargetFeature::FPU);
      get_arm_cpu_features(trace, target_features);
      // These come last so that the registers before them keep the numbers
      // they have without SVE.
      if (aarch64_sme_vl_) {
        target_features.push_back(TargetFeature::SME);
        if (aarch64_vec_caps().sme2) {
          target_features.push_back(TargetFeature::SME2);
        }
      }
      break;
    }
  }
}

static const char header[] = R"(<?xml version="1.0"?>
<!DOCTYPE target SYSTEM "gdb-target.dtd">
<target>
)";

static string read_target_desc(const char* file_name) {
#ifdef __BIONIC__
  const char* share_path = "usr/share/rr/";
#else
  const char* share_path = "share/rr/";
#endif
  string path = resource_path() + share_path + string(file_name);
  stringstream ss;
  FILE* f = fopen(path.c_str(), "r");
  if (f == NULL) {
      FATAL() << "Failed to load target description file: " << file_name;
  }
  while (true) {
    int ch = getc(f);
    if (ch == EOF) {
      break;
    }
    ss << (char)ch;
  }
  fclose(f);
  return ss.str();
}

static string aarch64_tls_xml() {
  stringstream ss;
  ss << R"(<feature name="org.gnu.gdb.aarch64.tls">
  <reg name="tpidr" bitsize="64" type="data_ptr" regnum=")" << DREG_TPIDR
     << R"("/>
</feature>
)";
  return ss.str();
}

// These follow gdb's features/aarch64-sve.c, aarch64-sme.c and
// aarch64-sme2.c. gdb derives the vector lengths from the sizes of z0 and za.
static string aarch64_sve_xml(size_t vl) {
  stringstream ss;
  ss << "<feature name=\"org.gnu.gdb.aarch64.sve\">\n";
  struct {
    const char* id;
    const char* type;
    size_t elem_size;
  } vectors[] = {
    { "svevqu", "uint128", 16 },    { "svevqs", "int128", 16 },
    { "svevdf", "ieee_double", 8 }, { "svevdu", "uint64", 8 },
    { "svevds", "int64", 8 },       { "svevsf", "ieee_single", 4 },
    { "svevsu", "uint32", 4 },      { "svevss", "int32", 4 },
    { "svevhf", "ieee_half", 2 },   { "svevhu", "uint16", 2 },
    { "svevhs", "int16", 2 },       { "svevbu", "uint8", 1 },
    { "svevbs", "int8", 1 },
  };
  for (auto& v : vectors) {
    ss << "  <vector id=\"" << v.id << "\" type=\"" << v.type
       << "\" count=\"" << vl / v.elem_size << "\"/>\n";
  }
  ss << "  <vector id=\"svep\" type=\"uint8\" count=\"" << vl / 8 << "\"/>\n";
  ss << R"(  <union id="svevnq">
    <field name="u" type="svevqu"/>
    <field name="s" type="svevqs"/>
  </union>
  <union id="svevnd">
    <field name="f" type="svevdf"/>
    <field name="u" type="svevdu"/>
    <field name="s" type="svevds"/>
  </union>
  <union id="svevns">
    <field name="f" type="svevsf"/>
    <field name="u" type="svevsu"/>
    <field name="s" type="svevss"/>
  </union>
  <union id="svevnh">
    <field name="f" type="svevhf"/>
    <field name="u" type="svevhu"/>
    <field name="s" type="svevhs"/>
  </union>
  <union id="svevnb">
    <field name="u" type="svevbu"/>
    <field name="s" type="svevbs"/>
  </union>
  <union id="svev">
    <field name="q" type="svevnq"/>
    <field name="d" type="svevnd"/>
    <field name="s" type="svevns"/>
    <field name="h" type="svevnh"/>
    <field name="b" type="svevnb"/>
  </union>
)";
  for (int i = 0; i < 32; ++i) {
    ss << "  <reg name=\"z" << i << "\" bitsize=\"" << vl * 8
       << "\" type=\"svev\" regnum=\"" << DREG_V0 + i << "\"/>\n";
  }
  ss << "  <reg name=\"fpsr\" bitsize=\"32\" type=\"int\" regnum=\""
     << DREG_FPSR << "\"/>\n";
  ss << "  <reg name=\"fpcr\" bitsize=\"32\" type=\"int\" regnum=\""
     << DREG_FPCR << "\"/>\n";
  for (int i = 0; i < 16; ++i) {
    ss << "  <reg name=\"p" << i << "\" bitsize=\"" << vl
       << "\" type=\"svep\" regnum=\"" << DREG_SVE_P0 + i << "\"/>\n";
  }
  ss << "  <reg name=\"ffr\" bitsize=\"" << vl
     << "\" type=\"svep\" regnum=\"" << DREG_SVE_FFR << "\"/>\n";
  ss << "  <reg name=\"vg\" bitsize=\"64\" type=\"int\" regnum=\""
     << DREG_SVE_VG << "\"/>\n";
  ss << "</feature>\n";
  return ss.str();
}

static string aarch64_sme_xml(size_t svl) {
  stringstream ss;
  ss << "<feature name=\"org.gnu.gdb.aarch64.sme\">\n";
  ss << "  <reg name=\"svg\" bitsize=\"64\" type=\"int\" regnum=\""
     << DREG_SME_SVG << "\"/>\n";
  ss << R"(  <flags id="svcr_flags" size="8">
    <field name="SM" start="0" end="0"/>
    <field name="ZA" start="1" end="1"/>
  </flags>
)";
  ss << "  <reg name=\"svcr\" bitsize=\"64\" type=\"svcr_flags\" regnum=\""
     << DREG_SME_SVCR << "\"/>\n";
  ss << "  <vector id=\"sme_bv\" type=\"uint8\" count=\"" << svl << "\"/>\n";
  ss << "  <vector id=\"sme_bvv\" type=\"sme_bv\" count=\"" << svl << "\"/>\n";
  ss << "  <reg name=\"za\" bitsize=\"" << svl * svl * 8
     << "\" type=\"sme_bvv\" regnum=\"" << DREG_SME_ZA << "\"/>\n";
  ss << "</feature>\n";
  return ss.str();
}

static string aarch64_sme2_xml() {
  stringstream ss;
  ss << "<feature name=\"org.gnu.gdb.aarch64.sme2\">\n";
  ss << "  <vector id=\"sme2_bv\" type=\"uint8\" count=\""
     << ExtraRegisters::AARCH64_ZT_SIZE << "\"/>\n";
  ss << "  <reg name=\"zt0\" bitsize=\"" << ExtraRegisters::AARCH64_ZT_SIZE * 8
     << "\" type=\"sme2_bv\" regnum=\"" << DREG_SME_ZT0 << "\"/>\n";
  ss << "</feature>\n";
  return ss.str();
}

string TargetDescription::to_xml(const char* annex) const {
  if (!strcmp(annex, "aarch64-tls.xml")) {
    return aarch64_tls_xml();
  }
  if (!strcmp(annex, "aarch64-sve.xml")) {
    return aarch64_sve_xml(aarch64_z_size_);
  }
  if (!strcmp(annex, "aarch64-sme.xml")) {
    return aarch64_sme_xml(aarch64_sme_vl_);
  }
  if (!strcmp(annex, "aarch64-sme2.xml")) {
    return aarch64_sme2_xml();
  }
  if (strcmp(annex, "") && strcmp(annex, "target.xml")) {
    return read_target_desc(annex);
  }

  FeatureStream fs;
  fs << header << arch << "<osabi>GNU/Linux</osabi>\n";
  for (const auto feature : target_features) {
    fs << feature;
  }
  fs << "</target>";

  return fs.result();
}

} // namespace rr
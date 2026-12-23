/* Detection of processor features. A program may also pass a value of its own to the library. */
#include "edge.h"
#include "fastpq.h"

#if defined(FASTPQ_ARM) && defined(__linux__)
#include <sys/auxv.h>
unsigned fastpq_cpu(void) {
  unsigned long hw = getauxval(AT_HWCAP), midr = 0;
  if (hw >> 11 & 1) __asm__ volatile("mrs %0, midr_el1" : "=r"(midr)); /* emulated by the kernel */
  unsigned target = !(hw >> 17 & 1) ? FASTPQ_NEON : (midr >> 24 & 255) == 0x61 ? FASTPQ_APPLE
                    : (midr & 0xff00fff0) == 0x4100d4f0 ? FASTPQ_V2 : FASTPQ_SHA3;
  return target | (hw >> 24 & 1) * FASTPQ_DIT | (hw >> 29 & 1) * FASTPQ_SB;
}
#elif defined(FASTPQ_ARM) && defined(__APPLE__)
#include <sys/sysctl.h>
static unsigned has(const char *name) {
  int v = 0;
  size_t n = sizeof v;
  return sysctlbyname(name, &v, &n, 0, 0) == 0 && v == 1;
}
unsigned fastpq_cpu(void) {
  return (has("hw.optional.armv8_2_sha3") ? FASTPQ_APPLE : FASTPQ_NEON) | has("hw.optional.arm.FEAT_DIT") * FASTPQ_DIT |
         has("hw.optional.arm.FEAT_SB") * FASTPQ_SB;
}
#elif defined(FASTPQ_ARM)
unsigned fastpq_cpu(void) { return FASTPQ_NEON; }
#elif defined(FASTPQ_X86)
#include <cpuid.h>
unsigned fastpq_cpu(void) {
  const unsigned avx2 = bit_AVX2 | bit_BMI | bit_BMI2, vbmi = bit_AVX512VBMI | bit_AVX512VBMI2 | bit_AVX512VNNI;
  const unsigned avx512 = bit_AVX512F | bit_AVX512DQ | bit_AVX512BW | bit_AVX512VL;
  unsigned a, b, c, d, high, xcr0;
  if (!__get_cpuid(1, &a, &b, &c, &d) || (~c & (bit_OSXSAVE | bit_AVX | bit_POPCNT))) return FASTPQ_PORTABLE;
  if (!__get_cpuid_count(7, 0, &a, &b, &c, &d)) return FASTPQ_PORTABLE;
  __asm__ volatile("xgetbv" : "=a"(xcr0), "=d"(high) : "c"(0));
  if ((xcr0 & 6) != 6 || (~b & avx2)) return FASTPQ_PORTABLE;
  if ((xcr0 & 0xe6) != 0xe6 || (~b & avx512)) return FASTPQ_AVX2;
  if (~c & vbmi) return FASTPQ_AVX512Y;
  /* On Ice Lake, as on Skylake, 512-bit code slows what follows it. Later Intel cores are recognized by AVX512-FP16. */
  unsigned intel = d >> 23 & 1 ? FASTPQ_AVX512 : FASTPQ_AVX512Y;
  __cpuid(0, a, b, c, d);
  return b == signature_AMD_ebx ? FASTPQ_ZEN : intel;
}
#else
unsigned fastpq_cpu(void) { return FASTPQ_PORTABLE; }
#endif

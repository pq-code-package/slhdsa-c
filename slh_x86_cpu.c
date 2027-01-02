/*
 * Copyright (c) The slhdsa-c project authors
 * SPDX-License-Identifier: Apache-2.0 OR ISC OR MIT
 */

/* === Runtime detection of x86-64 instruction set extensions */

#include "slh_x86_cpu.h"

#if defined(SLH_X86_64_ASM)

#if defined(SLH_TEST_DISPATCH_OVERRIDE)
#include <stdlib.h>
#endif

/* CPUID leaf 1, ECX */
#define CPUID_1C_SSSE3 (UINT32_C(1) << 9)
#define CPUID_1C_OSXSAVE (UINT32_C(1) << 27)
#define CPUID_1C_AVX (UINT32_C(1) << 28)

/* CPUID leaf 7, subleaf 0, EBX */
#define CPUID_7B_AVX2 (UINT32_C(1) << 5)
#define CPUID_7B_AVX512F (UINT32_C(1) << 16)
#define CPUID_7B_AVX512DQ (UINT32_C(1) << 17)
#define CPUID_7B_SHANI (UINT32_C(1) << 29)
#define CPUID_7B_AVX512BW (UINT32_C(1) << 30)
#define CPUID_7B_AVX512VL (UINT32_C(1) << 31)
#define CPUID_7B_AVX512 \
  (CPUID_7B_AVX512F | CPUID_7B_AVX512DQ | CPUID_7B_AVX512BW | CPUID_7B_AVX512VL)

/* XCR0: state components that the operating system saves and restores */
#define XCR0_YMM 0x06 /* XMM, YMM */
#define XCR0_ZMM 0xE6 /* XMM, YMM, opmask, ZMM */

/* marks the cached value as valid */
#define CPU_DETECTED (UINT32_C(1) << 31)

static void cpuid(uint32_t r[4], uint32_t leaf, uint32_t subleaf)
{
  __asm__ __volatile__("cpuid"
                       : "=a"(r[0]), "=b"(r[1]), "=c"(r[2]), "=d"(r[3])
                       : "a"(leaf), "c"(subleaf));
}

static uint32_t xgetbv0(void)
{
  uint32_t eax, edx;

  __asm__ __volatile__("xgetbv" : "=a"(eax), "=d"(edx) : "c"(0));
  return eax;
}

static uint32_t cpu_detect(void)
{
  uint32_t r[4];
  uint32_t c1, b7, xcr0;
  uint32_t cpu = 0;

  cpuid(r, 0, 0);
  if (r[0] < 7)
  {
    return 0;
  }
  cpuid(r, 1, 0);
  c1 = r[2];
  cpuid(r, 7, 0);
  b7 = r[1];

  if ((c1 & CPUID_1C_SSSE3) && (b7 & CPUID_7B_SHANI))
  {
    cpu |= SLH_CPU_SHANI;
  }

  xcr0 = 0;
  if ((c1 & CPUID_1C_OSXSAVE) && (c1 & CPUID_1C_AVX))
  {
    xcr0 = xgetbv0();
  }
  if ((xcr0 & XCR0_YMM) == XCR0_YMM && (b7 & CPUID_7B_AVX2))
  {
    cpu |= SLH_CPU_AVX2;
  }
  if ((xcr0 & XCR0_ZMM) == XCR0_ZMM &&
      (b7 & CPUID_7B_AVX512) == CPUID_7B_AVX512)
  {
    cpu |= SLH_CPU_AVX512;
  }

  return cpu;
}

/* Detection always has the same result, so it is fine if several threads */
/* race to fill in the cached value. */
static uint32_t cpu_cached = 0;

uint32_t slh_x86_cpu_features(void)
{
  uint32_t cpu = __atomic_load_n(&cpu_cached, __ATOMIC_RELAXED);

  if (cpu == 0)
  {
    cpu = cpu_detect();
#if defined(SLH_TEST_DISPATCH_OVERRIDE)
    if (getenv("SLH_X86_CPU") != NULL)
    {
      cpu &= (uint32_t)strtoul(getenv("SLH_X86_CPU"), NULL, 0);
    }
#endif
    cpu |= CPU_DETECTED;
    __atomic_store_n(&cpu_cached, cpu, __ATOMIC_RELAXED);
  }
  return cpu & ~CPU_DETECTED;
}

#if defined(SLH_TEST_DISPATCH_OVERRIDE)
void slh_x86_cpu_override(uint32_t mask)
{
  __atomic_store_n(&cpu_cached, (cpu_detect() & mask) | CPU_DETECTED,
                   __ATOMIC_RELAXED);
}
#endif

#else

/* ISO C forbids an empty translation unit */
typedef int slh_x86_cpu_unused_t;

#endif

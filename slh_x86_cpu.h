/*
 * Copyright (c) The slhdsa-c project authors
 * SPDX-License-Identifier: Apache-2.0 OR ISC OR MIT
 */

/* === Runtime detection of x86-64 instruction set extensions */

#ifndef _SLH_X86_CPU_H_
#define _SLH_X86_CPU_H_

/* Define SLH_NO_ASM to build the portable C code only. */

#if defined(__x86_64__) && defined(__ELF__) && !defined(SLH_NO_ASM)

#include <stdint.h>

#define SLH_X86_64_ASM

#define SLH_CPU_SHANI 1  /* SHA-NI and SSSE3 */
#define SLH_CPU_AVX2 2   /* AVX2, with YMM state enabled by the OS */
#define SLH_CPU_AVX512 4 /* AVX-512 F + BW + DQ + VL, with ZMM state enabled */

/* Return the set of extensions (SLH_CPU_*) that can be used. Thread safe. */
uint32_t slh_x86_cpu_features(void);

#if defined(SLH_TEST_DISPATCH_OVERRIDE)
/* For testing only: use just the supported extensions that are in "mask". */
/* The initial mask can be set with the environment variable SLH_X86_CPU. */
void slh_x86_cpu_override(uint32_t mask);
#endif

#endif

/* _SLH_X86_CPU_H_ */
#endif

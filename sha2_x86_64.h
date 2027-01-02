/*
 * Copyright (c) The slhdsa-c project authors
 * SPDX-License-Identifier: Apache-2.0 OR ISC OR MIT
 */

/* === x86-64 assembly language implementations of SHA2 (*_x86_64.S) */

#ifndef _SHA2_X86_64_H_
#define _SHA2_X86_64_H_

#include "slh_x86_cpu.h"

#if defined(SLH_X86_64_ASM)

#include <stdint.h>

/* Single lane; same interface as sha2_256_compress(). Needs SLH_CPU_SHANI. */
void slh_sha2_256_compress_shani(void *v);

/*
 * Multi-way compression functions: state = compress(state, msg) in each lane.
 * With L lanes, word i of lane l is at index L * i + l, both in the chaining
 * value and in the message block. Words are in native byte order.
 */

/* SLH_CPU_AVX512 */
void slh_sha2_256_compress_x16_avx512(uint32_t state[8 * 16],
                                      const uint32_t msg[16 * 16]);
void slh_sha2_512_compress_x8_avx512(uint64_t state[8 * 8],
                                     const uint64_t msg[16 * 8]);

/* SLH_CPU_AVX2 */
void slh_sha2_256_compress_x8_avx2(uint32_t state[8 * 8],
                                   const uint32_t msg[16 * 8]);
void slh_sha2_512_compress_x4_avx2(uint64_t state[8 * 4],
                                   const uint64_t msg[16 * 4]);

/*
 * Multi-way iteration of F (or PRF) of the SHA2 parameter sets, s >= 1 times.
 * Each lane of msg is a padded block ADRSc || x || 0x80 || 0 .. 0 || length,
 * where x has n = 16, 24, or 32 bytes. The chaining value "iv" has absorbed
 * PK.seed; it is common to all lanes. An iteration sets st = compress(iv, msg),
 * replaces x with the first n bytes of st, and increments the hash address,
 * i.e. the last two bytes of ADRSc. On return, st is the last output, and msg
 * is the input for a further iteration.
 */
void slh_sha2_256_chain_x16_avx512(uint32_t st[8 * 16], uint32_t msg[16 * 16],
                                   const uint32_t iv[8], uint32_t n,
                                   uint32_t s);
void slh_sha2_256_chain_x8_avx2(uint32_t st[8 * 8], uint32_t msg[16 * 8],
                                const uint32_t iv[8], uint32_t n, uint32_t s);

#endif

/* _SHA2_X86_64_H_ */
#endif

/*
 * Copyright (c) The slhdsa-c project authors
 * SPDX-License-Identifier: Apache-2.0 OR ISC OR MIT
 */

/* === FIPS 180-4 SHA2-256 / x86-64 SHA-NI compression function */

#if defined(__x86_64__) && defined(__ELF__) && !defined(SLH_NO_ASM)

#if defined(__CET__)
#include <cet.h>
#else
#define _CET_ENDBR
#endif

/* register usage */

#define MSG %xmm0 /* implicit operand of sha256rnds2 */
#define ABEF %xmm1
#define CDGH %xmm2
#define M0 %xmm3
#define M1 %xmm4
#define M2 %xmm5
#define M3 %xmm6
#define TMP %xmm7
#define SWAP %xmm8 /* byte order of 32-bit words */
#define SAVE0 %xmm9
#define SAVE1 %xmm10
#define KP %rax

/* Rounds i, .., i + 3. On input m0 = W[i .. i+3], m3 = W[i-4 .. i-1]. */
/* Advances the message schedule so that m1 = W[i+4 .. i+7] afterwards. */

.macro ROUNDS4 i, m0, m1, m2, m3
.if \i < 16
  movdqu 32+4*\i(%rdi), \m0
  pshufb SWAP, \m0
.endif
  movdqa 4*\i(KP), MSG
  paddd \m0, MSG
  sha256rnds2 %xmm0, ABEF, CDGH
.if (\i >= 12) && (\i < 60)
  movdqa \m0, TMP
  palignr $4, \m3, TMP
  paddd TMP, \m1
  sha256msg2 \m0, \m1
.endif
  punpckhqdq MSG, MSG
  sha256rnds2 %xmm0, CDGH, ABEF
.if (\i >= 4) && (\i < 52)
  sha256msg1 \m0, \m3
.endif
.endm

.text

/* void slh_sha2_256_compress_shani(void *v); */
/* */
/* Same interface as sha2_256_compress(): v points to an 8-word chaining */
/* value followed by a 16-word message block, all as big-endian bytes. */
/* There are no alignment requirements. Only the chaining value is modified. */

.globl slh_sha2_256_compress_shani
.hidden slh_sha2_256_compress_shani
.type slh_sha2_256_compress_shani,@function
.balign 32
slh_sha2_256_compress_shani:
.cfi_startproc
  _CET_ENDBR
  leaq .Lshani_k256(%rip), KP
  movdqa .Lshani_swap32(%rip), SWAP
  movdqa .Lshani_swap128(%rip), TMP

  /* reversing all 16 bytes gives DCBA and HGFE, least significant first */
  movdqu (%rdi), M0
  movdqu 16(%rdi), CDGH
  pshufb TMP, M0
  pshufb TMP, CDGH
  movdqa CDGH, ABEF
  punpckhqdq M0, ABEF
  punpcklqdq M0, CDGH
  movdqa ABEF, SAVE0
  movdqa CDGH, SAVE1

  ROUNDS4 0, M0, M1, M2, M3
  ROUNDS4 4, M1, M2, M3, M0
  ROUNDS4 8, M2, M3, M0, M1
  ROUNDS4 12, M3, M0, M1, M2
  ROUNDS4 16, M0, M1, M2, M3
  ROUNDS4 20, M1, M2, M3, M0
  ROUNDS4 24, M2, M3, M0, M1
  ROUNDS4 28, M3, M0, M1, M2
  ROUNDS4 32, M0, M1, M2, M3
  ROUNDS4 36, M1, M2, M3, M0
  ROUNDS4 40, M2, M3, M0, M1
  ROUNDS4 44, M3, M0, M1, M2
  ROUNDS4 48, M0, M1, M2, M3
  ROUNDS4 52, M1, M2, M3, M0
  ROUNDS4 56, M2, M3, M0, M1
  ROUNDS4 60, M3, M0, M1, M2

  paddd SAVE0, ABEF
  paddd SAVE1, CDGH

  /* back to big-endian bytes */
  movdqa .Lshani_swap128(%rip), TMP
  movdqa CDGH, M0
  punpckhqdq ABEF, M0
  punpcklqdq ABEF, CDGH
  pshufb TMP, M0
  pshufb TMP, CDGH
  movdqu M0, (%rdi)
  movdqu CDGH, 16(%rdi)

  /* FIPS 205, Section 3.1: Destruction of sensitive data. */
  pxor %xmm0, %xmm0
  pxor %xmm1, %xmm1
  pxor %xmm2, %xmm2
  pxor %xmm3, %xmm3
  pxor %xmm4, %xmm4
  pxor %xmm5, %xmm5
  pxor %xmm6, %xmm6
  pxor %xmm7, %xmm7
  pxor %xmm8, %xmm8
  pxor %xmm9, %xmm9
  pxor %xmm10, %xmm10
  ret
.cfi_endproc
.size slh_sha2_256_compress_shani,.-slh_sha2_256_compress_shani

.section .rodata
.balign 64
/* 4.2.2 SHA-224 and SHA-256 Constants */
.Lshani_k256:
  .long 0x428A2F98, 0x71374491, 0xB5C0FBCF, 0xE9B5DBA5
  .long 0x3956C25B, 0x59F111F1, 0x923F82A4, 0xAB1C5ED5
  .long 0xD807AA98, 0x12835B01, 0x243185BE, 0x550C7DC3
  .long 0x72BE5D74, 0x80DEB1FE, 0x9BDC06A7, 0xC19BF174
  .long 0xE49B69C1, 0xEFBE4786, 0x0FC19DC6, 0x240CA1CC
  .long 0x2DE92C6F, 0x4A7484AA, 0x5CB0A9DC, 0x76F988DA
  .long 0x983E5152, 0xA831C66D, 0xB00327C8, 0xBF597FC7
  .long 0xC6E00BF3, 0xD5A79147, 0x06CA6351, 0x14292967
  .long 0x27B70A85, 0x2E1B2138, 0x4D2C6DFC, 0x53380D13
  .long 0x650A7354, 0x766A0ABB, 0x81C2C92E, 0x92722C85
  .long 0xA2BFE8A1, 0xA81A664B, 0xC24B8B70, 0xC76C51A3
  .long 0xD192E819, 0xD6990624, 0xF40E3585, 0x106AA070
  .long 0x19A4C116, 0x1E376C08, 0x2748774C, 0x34B0BCB5
  .long 0x391C0CB3, 0x4ED8AA4A, 0x5B9CCA4F, 0x682E6FF3
  .long 0x748F82EE, 0x78A5636F, 0x84C87814, 0x8CC70208
  .long 0x90BEFFFA, 0xA4506CEB, 0xBEF9A3F7, 0xC67178F2
.Lshani_swap32:
  .byte 3, 2, 1, 0, 7, 6, 5, 4, 11, 10, 9, 8, 15, 14, 13, 12
.Lshani_swap128:
  .byte 15, 14, 13, 12, 11, 10, 9, 8, 7, 6, 5, 4, 3, 2, 1, 0

#endif

#if defined(__arm__) /* where "@" starts a comment */
.section .note.GNU-stack,"",%progbits
#elif defined(__ELF__)
.section .note.GNU-stack,"",@progbits
#endif

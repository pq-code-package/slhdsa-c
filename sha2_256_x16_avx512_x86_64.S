/*
 * Copyright (c) The slhdsa-c project authors
 * SPDX-License-Identifier: Apache-2.0 OR ISC OR MIT
 */

/* === FIPS 180-4 SHA2-256 / x86-64 AVX-512, 16 independent lanes */

/* Data layout: word i of lane l is at index 16 * i + l, both for the */
/* chaining value (i < 8) and the message block (i < 16). All words are in */
/* native byte order. There are no alignment requirements; buffers that are */
/* aligned to 64 bytes are faster. */

#if defined(__x86_64__) && defined(__ELF__) && !defined(SLH_NO_ASM)

#if defined(__CET__)
#include <cet.h>
#else
#define _CET_ENDBR
#endif

/* register usage: everything stays in registers during the 64 rounds */

#define SA %zmm0
#define SB %zmm1
#define SC %zmm2
#define SD %zmm3
#define SE %zmm4
#define SF %zmm5
#define SG %zmm6
#define SH %zmm7
#define W0 %zmm8
#define W1 %zmm9
#define W2 %zmm10
#define W3 %zmm11
#define W4 %zmm12
#define W5 %zmm13
#define W6 %zmm14
#define W7 %zmm15
#define W8 %zmm16
#define W9 %zmm17
#define W10 %zmm18
#define W11 %zmm19
#define W12 %zmm20
#define W13 %zmm21
#define W14 %zmm22
#define W15 %zmm23
#define T0 %zmm24
#define T1 %zmm25
#define T2 %zmm26
#define T3 %zmm27
#define T4 %zmm28
#define HADR %zmm29 /* chain: hash address in the upper half */
#define PAD %zmm30  /* chain: padding in the lower half */
#define KP %rax

/* One round with message word w and the constant at index k from KP. */
/* Ternary logic: 0x96 = x ^ y ^ z, 0xCA = Ch(x, y, z), 0xE8 = Maj(x, y, z). */
/* The additions are ordered so that the new e depends on e with a latency */
/* of just three instructions, and likewise for a. */

.macro ROUND a, b, c, d, e, f, g, h, w, k
  vpaddd \w, \h, \h
  vprord $6, \e, T0 /* Sigma1(e) */
  vprord $11, \e, T1
  vprord $25, \e, T2
  vmovdqa64 \e, T3 /* Ch(e, f, g) */
  vpaddd 4*\k(KP){1to16}, \h, \h
  vpternlogd $0x96, T2, T1, T0
  vpternlogd $0xCA, \g, \f, T3
  vpaddd \d, \h, T4
  vpaddd T3, T4, T4
  vpaddd T0, T4, T4 /* new e = d + T1 */
  vprord $2, \a, T0 /* Sigma0(a) */
  vprord $13, \a, T1
  vprord $22, \a, T2
  vmovdqa64 \a, T3 /* Maj(a, b, c) */
  vpsubd \d, T4, \h /* T1 */
  vmovdqa64 T4, \d
  vpternlogd $0x96, T2, T1, T0
  vpternlogd $0xE8, \c, \b, T3
  vpaddd T3, \h, \h
  vpaddd T0, \h, \h /* new a = T1 + T2 */
.endm

/* Message schedule: x0 += sigma0(x1) + x9 + sigma1(xe). */

.macro SCHED x0, x1, x9, xe
  vprord $7, \x1, T0
  vprord $18, \x1, T1
  vpsrld $3, \x1, T2
  vpaddd \x9, \x0, \x0
  vpternlogd $0x96, T2, T1, T0
  vprord $17, \xe, T1
  vprord $19, \xe, T2
  vpsrld $10, \xe, T3
  vpaddd T0, \x0, \x0
  vpternlogd $0x96, T3, T2, T1
  vpaddd T1, \x0, \x0
.endm

/* Rounds 0 - 4 and 5 - 15; they use the message block as it is. */

.macro ROUNDS_0_4
  ROUND SA, SB, SC, SD, SE, SF, SG, SH, W0, 0
  ROUND SH, SA, SB, SC, SD, SE, SF, SG, W1, 1
  ROUND SG, SH, SA, SB, SC, SD, SE, SF, W2, 2
  ROUND SF, SG, SH, SA, SB, SC, SD, SE, W3, 3
  ROUND SE, SF, SG, SH, SA, SB, SC, SD, W4, 4
.endm

.macro ROUNDS_5_15
  ROUND SD, SE, SF, SG, SH, SA, SB, SC, W5, 5
  ROUND SC, SD, SE, SF, SG, SH, SA, SB, W6, 6
  ROUND SB, SC, SD, SE, SF, SG, SH, SA, W7, 7
  ROUND SA, SB, SC, SD, SE, SF, SG, SH, W8, 8
  ROUND SH, SA, SB, SC, SD, SE, SF, SG, W9, 9
  ROUND SG, SH, SA, SB, SC, SD, SE, SF, W10, 10
  ROUND SF, SG, SH, SA, SB, SC, SD, SE, W11, 11
  ROUND SE, SF, SG, SH, SA, SB, SC, SD, W12, 12
  ROUND SD, SE, SF, SG, SH, SA, SB, SC, W13, 13
  ROUND SC, SD, SE, SF, SG, SH, SA, SB, W14, 14
  ROUND SB, SC, SD, SE, SF, SG, SH, SA, W15, 15
.endm

/* Rounds 16 - 63: three times 16 rounds, extending the message schedule. */
/* Advances KP and clobbers the counter cnt. */

.macro ROUNDS_16_63 cnt
  movl $3, \cnt
  .balign 32
8:
  addq $64, KP
  SCHED W0, W1, W9, W14
  ROUND SA, SB, SC, SD, SE, SF, SG, SH, W0, 0
  SCHED W1, W2, W10, W15
  ROUND SH, SA, SB, SC, SD, SE, SF, SG, W1, 1
  SCHED W2, W3, W11, W0
  ROUND SG, SH, SA, SB, SC, SD, SE, SF, W2, 2
  SCHED W3, W4, W12, W1
  ROUND SF, SG, SH, SA, SB, SC, SD, SE, W3, 3
  SCHED W4, W5, W13, W2
  ROUND SE, SF, SG, SH, SA, SB, SC, SD, W4, 4
  SCHED W5, W6, W14, W3
  ROUND SD, SE, SF, SG, SH, SA, SB, SC, W5, 5
  SCHED W6, W7, W15, W4
  ROUND SC, SD, SE, SF, SG, SH, SA, SB, W6, 6
  SCHED W7, W8, W0, W5
  ROUND SB, SC, SD, SE, SF, SG, SH, SA, W7, 7
  SCHED W8, W9, W1, W6
  ROUND SA, SB, SC, SD, SE, SF, SG, SH, W8, 8
  SCHED W9, W10, W2, W7
  ROUND SH, SA, SB, SC, SD, SE, SF, SG, W9, 9
  SCHED W10, W11, W3, W8
  ROUND SG, SH, SA, SB, SC, SD, SE, SF, W10, 10
  SCHED W11, W12, W4, W9
  ROUND SF, SG, SH, SA, SB, SC, SD, SE, W11, 11
  SCHED W12, W13, W5, W10
  ROUND SE, SF, SG, SH, SA, SB, SC, SD, W12, 12
  SCHED W13, W14, W6, W11
  ROUND SD, SE, SF, SG, SH, SA, SB, SC, W13, 13
  SCHED W14, W15, W7, W12
  ROUND SC, SD, SE, SF, SG, SH, SA, SB, W14, 14
  SCHED W15, W0, W8, W13
  ROUND SB, SC, SD, SE, SF, SG, SH, SA, W15, 15
  decl \cnt
  jnz 8b
.endm

/* FIPS 205, Section 3.1: Destruction of sensitive data. */

.macro CLEAR_ZMM
  .irp r, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15
  vpxord %zmm\r, %zmm\r, %zmm\r
  .endr
  .irp r, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31
  vpxord %zmm\r, %zmm\r, %zmm\r
  .endr
.endm

.text

/* void slh_sha2_256_compress_x16_avx512(uint32_t state[8 * 16], */
/*                                       const uint32_t msg[16 * 16]); */
/* */
/* state = compress(state, msg) in each lane. */

.globl slh_sha2_256_compress_x16_avx512
.hidden slh_sha2_256_compress_x16_avx512
.type slh_sha2_256_compress_x16_avx512,@function
.balign 64
slh_sha2_256_compress_x16_avx512:
.cfi_startproc
  _CET_ENDBR
  leaq .Lx16_k256(%rip), KP
  vmovdqu32 0*64(%rdi), SA
  vmovdqu32 1*64(%rdi), SB
  vmovdqu32 2*64(%rdi), SC
  vmovdqu32 3*64(%rdi), SD
  vmovdqu32 4*64(%rdi), SE
  vmovdqu32 5*64(%rdi), SF
  vmovdqu32 6*64(%rdi), SG
  vmovdqu32 7*64(%rdi), SH
  vmovdqu32 0*64(%rsi), W0
  vmovdqu32 1*64(%rsi), W1
  vmovdqu32 2*64(%rsi), W2
  vmovdqu32 3*64(%rsi), W3
  vmovdqu32 4*64(%rsi), W4
  vmovdqu32 5*64(%rsi), W5
  vmovdqu32 6*64(%rsi), W6
  vmovdqu32 7*64(%rsi), W7
  vmovdqu32 8*64(%rsi), W8
  vmovdqu32 9*64(%rsi), W9
  vmovdqu32 10*64(%rsi), W10
  vmovdqu32 11*64(%rsi), W11
  vmovdqu32 12*64(%rsi), W12
  vmovdqu32 13*64(%rsi), W13
  vmovdqu32 14*64(%rsi), W14
  vmovdqu32 15*64(%rsi), W15

  ROUNDS_0_4
  ROUNDS_5_15
  ROUNDS_16_63 %ecx

  vpaddd 0*64(%rdi), SA, SA
  vpaddd 1*64(%rdi), SB, SB
  vpaddd 2*64(%rdi), SC, SC
  vpaddd 3*64(%rdi), SD, SD
  vpaddd 4*64(%rdi), SE, SE
  vpaddd 5*64(%rdi), SF, SF
  vpaddd 6*64(%rdi), SG, SG
  vpaddd 7*64(%rdi), SH, SH
  vmovdqu32 SA, 0*64(%rdi)
  vmovdqu32 SB, 1*64(%rdi)
  vmovdqu32 SC, 2*64(%rdi)
  vmovdqu32 SD, 3*64(%rdi)
  vmovdqu32 SE, 4*64(%rdi)
  vmovdqu32 SF, 5*64(%rdi)
  vmovdqu32 SG, 6*64(%rdi)
  vmovdqu32 SH, 7*64(%rdi)

  CLEAR_ZMM
  vzeroupper
  ret
.cfi_endproc
.size slh_sha2_256_compress_x16_avx512,.-slh_sha2_256_compress_x16_avx512

/* void slh_sha2_256_chain_x16_avx512(uint32_t st[8 * 16], */
/*                                    uint32_t msg[16 * 16], */
/*                                    const uint32_t iv[8], */
/*                                    uint32_t n, uint32_t s); */
/* */
/* Iterates the function F (and PRF, which has the same structure) of the */
/* SLH-DSA SHA2 parameter sets s >= 1 times in each lane, n = 16, 24, 32. */
/* The chaining value iv, common to all lanes, has absorbed the block with */
/* PK.seed. Each lane of msg is the padded final block */
/* */
/*   ADRSc (22 bytes) || x (n bytes) || 0x80 || 0 .. 0 || length */
/* */
/* where the last two bytes of ADRSc are the low half of the hash address */
/* (or tree index). Each iteration computes st = compress(iv, msg), replaces */
/* x with the first n bytes of st, and increments the hash address modulo */
/* 2**16. Hence msg is ready for a further iteration on return. */

.globl slh_sha2_256_chain_x16_avx512
.hidden slh_sha2_256_chain_x16_avx512
.type slh_sha2_256_chain_x16_avx512,@function
.balign 64
slh_sha2_256_chain_x16_avx512:
.cfi_startproc
  _CET_ENDBR
  pushq %rbp
  .cfi_def_cfa_offset 16
  .cfi_offset %rbp, -16
  movq %rsp, %rbp
  .cfi_def_cfa_register %rbp
  subq $8*64, %rsp
  andq $-64, %rsp

  movl $0x55555555, %eax /* selects the lower half of 32-bit words */
  kmovd %eax, %k1
  vpbroadcastd .Lx16_pad(%rip), PAD

  /* the first five rounds are the same for all iterations */
  leaq .Lx16_k256(%rip), KP
  vpbroadcastd 0(%rdx), SA
  vpbroadcastd 4(%rdx), SB
  vpbroadcastd 8(%rdx), SC
  vpbroadcastd 12(%rdx), SD
  vpbroadcastd 16(%rdx), SE
  vpbroadcastd 20(%rdx), SF
  vpbroadcastd 24(%rdx), SG
  vpbroadcastd 28(%rdx), SH
  vmovdqu32 0*64(%rsi), W0
  vmovdqu32 1*64(%rsi), W1
  vmovdqu32 2*64(%rsi), W2
  vmovdqu32 3*64(%rsi), W3
  vmovdqu32 4*64(%rsi), W4
  ROUNDS_0_4
  vmovdqa64 SA, 0*64(%rsp)
  vmovdqa64 SB, 1*64(%rsp)
  vmovdqa64 SC, 2*64(%rsp)
  vmovdqa64 SD, 3*64(%rsp)
  vmovdqa64 SE, 4*64(%rsp)
  vmovdqa64 SF, 5*64(%rsp)
  vmovdqa64 SG, 6*64(%rsp)
  vmovdqa64 SH, 7*64(%rsp)

  vmovdqu32 5*64(%rsi), W5
  vmovdqu32 6*64(%rsi), W6
  vmovdqu32 7*64(%rsi), W7
  vmovdqu32 8*64(%rsi), W8
  vmovdqu32 9*64(%rsi), W9
  vmovdqu32 10*64(%rsi), W10
  vmovdqu32 11*64(%rsi), W11
  vmovdqu32 12*64(%rsi), W12
  vmovdqu32 13*64(%rsi), W13
  vmovdqa64 W5, HADR
  jmp 2f

  .balign 32
1:
  vmovdqu32 0*64(%rsi), W0
  vmovdqu32 1*64(%rsi), W1
  vmovdqu32 2*64(%rsi), W2
  vmovdqu32 3*64(%rsi), W3
  vmovdqu32 4*64(%rsi), W4
  vmovdqa64 0*64(%rsp), SA
  vmovdqa64 1*64(%rsp), SB
  vmovdqa64 2*64(%rsp), SC
  vmovdqa64 3*64(%rsp), SD
  vmovdqa64 4*64(%rsp), SE
  vmovdqa64 5*64(%rsp), SF
  vmovdqa64 6*64(%rsp), SG
  vmovdqa64 7*64(%rsp), SH
  leaq .Lx16_k256(%rip), KP
2:
  vmovdqu32 14*64(%rsi), W14
  vmovdqu32 15*64(%rsi), W15
  ROUNDS_5_15
  ROUNDS_16_63 %r9d
  vpaddd 0(%rdx){1to16}, SA, SA
  vpaddd 4(%rdx){1to16}, SB, SB
  vpaddd 8(%rdx){1to16}, SC, SC
  vpaddd 12(%rdx){1to16}, SD, SD
  vpaddd 16(%rdx){1to16}, SE, SE
  vpaddd 20(%rdx){1to16}, SF, SF
  vpaddd 24(%rdx){1to16}, SG, SG
  vpaddd 28(%rdx){1to16}, SH, SH

  /* next message: shift by 16 bits, as the offset of x is 22 bytes */
  vpaddd .Lx16_inc(%rip){1to16}, HADR, HADR
  vprord $16, SA, T0
  vprord $16, SB, T1
  vprord $16, SC, T2
  vprord $16, SD, T3
  vprord $16, SE, W0
  vprord $16, SF, W1
  vprord $16, SG, W2
  vprord $16, SH, W3
  vpblendmw T0, HADR, W5{%k1}
  vpblendmw T1, T0, W6{%k1}
  vpblendmw T2, T1, W7{%k1}
  vpblendmw T3, T2, W8{%k1}
  vpblendmw W0, T3, W9{%k1}
  vpblendmw W1, W0, W10{%k1}
  vpblendmw W2, W1, W11{%k1}
  vpblendmw W3, W2, W12{%k1}
  vpblendmw PAD, W3, W13{%k1}
  cmpl $24, %ecx
  ja 4f
  vpxord W13, W13, W13
  vpxord W12, W12, W12
  je 3f
  vpxord W11, W11, W11
  vpxord W10, W10, W10
  vpblendmw PAD, T3, W9{%k1}
  jmp 4f
3:
  vpblendmw PAD, W1, W11{%k1}
4:
  decl %r8d
  jnz 1b

  vmovdqu32 SA, 0*64(%rdi)
  vmovdqu32 SB, 1*64(%rdi)
  vmovdqu32 SC, 2*64(%rdi)
  vmovdqu32 SD, 3*64(%rdi)
  vmovdqu32 SE, 4*64(%rdi)
  vmovdqu32 SF, 5*64(%rdi)
  vmovdqu32 SG, 6*64(%rdi)
  vmovdqu32 SH, 7*64(%rdi)
  vmovdqu32 W5, 5*64(%rsi)
  vmovdqu32 W6, 6*64(%rsi)
  vmovdqu32 W7, 7*64(%rsi)
  vmovdqu32 W8, 8*64(%rsi)
  vmovdqu32 W9, 9*64(%rsi)
  vmovdqu32 W10, 10*64(%rsi)
  vmovdqu32 W11, 11*64(%rsi)
  vmovdqu32 W12, 12*64(%rsi)
  vmovdqu32 W13, 13*64(%rsi)

  CLEAR_ZMM
  .irp i, 0, 1, 2, 3, 4, 5, 6, 7
  vmovdqa64 %zmm0, \i*64(%rsp)
  .endr
  vzeroupper
  leave
  .cfi_def_cfa %rsp, 8
  ret
.cfi_endproc
.size slh_sha2_256_chain_x16_avx512,.-slh_sha2_256_chain_x16_avx512

.section .rodata
.balign 64
/* 4.2.2 SHA-224 and SHA-256 Constants */
.Lx16_k256:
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
.Lx16_pad:
  .long 0x00008000
.Lx16_inc:
  .long 0x00010000

#endif

#if defined(__arm__) /* where "@" starts a comment */
.section .note.GNU-stack,"",%progbits
#elif defined(__ELF__)
.section .note.GNU-stack,"",@progbits
#endif

/*
 * Copyright (c) The slhdsa-c project authors
 * SPDX-License-Identifier: Apache-2.0 OR ISC OR MIT
 */

/* === FIPS 180-4 SHA2-512 / x86-64 AVX-512, 8 independent lanes */

/* Data layout: word i of lane l is at index 8 * i + l, both for the */
/* chaining value (i < 8) and the message block (i < 16). All words are in */
/* native byte order. There are no alignment requirements; buffers that are */
/* aligned to 64 bytes are faster. */

#if defined(__x86_64__) && defined(__ELF__) && !defined(SLH_NO_ASM)

#if defined(__CET__)
#include <cet.h>
#else
#define _CET_ENDBR
#endif

/* register usage: everything stays in registers during the 80 rounds */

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
#define KP %rax

/* One round with message word w and the constant at index k from KP. */
/* Ternary logic: 0x96 = x ^ y ^ z, 0xCA = Ch(x, y, z), 0xE8 = Maj(x, y, z). */
/* The additions are ordered so that the new e depends on e with a latency */
/* of just three instructions, and likewise for a. */

.macro ROUND a, b, c, d, e, f, g, h, w, k
  vpaddq \w, \h, \h
  vprorq $14, \e, T0 /* Sigma1(e) */
  vprorq $18, \e, T1
  vprorq $41, \e, T2
  vmovdqa64 \e, T3 /* Ch(e, f, g) */
  vpaddq 8*\k(KP){1to8}, \h, \h
  vpternlogq $0x96, T2, T1, T0
  vpternlogq $0xCA, \g, \f, T3
  vpaddq \d, \h, T4
  vpaddq T3, T4, T4
  vpaddq T0, T4, T4 /* new e = d + T1 */
  vprorq $28, \a, T0 /* Sigma0(a) */
  vprorq $34, \a, T1
  vprorq $39, \a, T2
  vmovdqa64 \a, T3 /* Maj(a, b, c) */
  vpsubq \d, T4, \h /* T1 */
  vmovdqa64 T4, \d
  vpternlogq $0x96, T2, T1, T0
  vpternlogq $0xE8, \c, \b, T3
  vpaddq T3, \h, \h
  vpaddq T0, \h, \h /* new a = T1 + T2 */
.endm

/* Message schedule: x0 += sigma0(x1) + x9 + sigma1(xe). */

.macro SCHED x0, x1, x9, xe
  vprorq $1, \x1, T0
  vprorq $8, \x1, T1
  vpsrlq $7, \x1, T2
  vpaddq \x9, \x0, \x0
  vpternlogq $0x96, T2, T1, T0
  vprorq $19, \xe, T1
  vprorq $61, \xe, T2
  vpsrlq $6, \xe, T3
  vpaddq T0, \x0, \x0
  vpternlogq $0x96, T3, T2, T1
  vpaddq T1, \x0, \x0
.endm

.text

/* void slh_sha2_512_compress_x8_avx512(uint64_t state[8 * 8], */
/*                                      const uint64_t msg[16 * 8]); */
/* */
/* state = compress(state, msg) in each lane. */

.globl slh_sha2_512_compress_x8_avx512
.hidden slh_sha2_512_compress_x8_avx512
.type slh_sha2_512_compress_x8_avx512,@function
.balign 64
slh_sha2_512_compress_x8_avx512:
.cfi_startproc
  _CET_ENDBR
  leaq .Lx8_k512(%rip), KP
  vmovdqu64 0*64(%rdi), SA
  vmovdqu64 1*64(%rdi), SB
  vmovdqu64 2*64(%rdi), SC
  vmovdqu64 3*64(%rdi), SD
  vmovdqu64 4*64(%rdi), SE
  vmovdqu64 5*64(%rdi), SF
  vmovdqu64 6*64(%rdi), SG
  vmovdqu64 7*64(%rdi), SH
  vmovdqu64 0*64(%rsi), W0
  vmovdqu64 1*64(%rsi), W1
  vmovdqu64 2*64(%rsi), W2
  vmovdqu64 3*64(%rsi), W3
  vmovdqu64 4*64(%rsi), W4
  vmovdqu64 5*64(%rsi), W5
  vmovdqu64 6*64(%rsi), W6
  vmovdqu64 7*64(%rsi), W7
  vmovdqu64 8*64(%rsi), W8
  vmovdqu64 9*64(%rsi), W9
  vmovdqu64 10*64(%rsi), W10
  vmovdqu64 11*64(%rsi), W11
  vmovdqu64 12*64(%rsi), W12
  vmovdqu64 13*64(%rsi), W13
  vmovdqu64 14*64(%rsi), W14
  vmovdqu64 15*64(%rsi), W15

  /* rounds 0 - 15 use the message block as it is */
  ROUND SA, SB, SC, SD, SE, SF, SG, SH, W0, 0
  ROUND SH, SA, SB, SC, SD, SE, SF, SG, W1, 1
  ROUND SG, SH, SA, SB, SC, SD, SE, SF, W2, 2
  ROUND SF, SG, SH, SA, SB, SC, SD, SE, W3, 3
  ROUND SE, SF, SG, SH, SA, SB, SC, SD, W4, 4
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

  /* rounds 16 - 79: four times 16 rounds, extending the message schedule */
  movl $4, %ecx
  .balign 32
1:
  addq $128, KP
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
  decl %ecx
  jnz 1b

  vpaddq 0*64(%rdi), SA, SA
  vpaddq 1*64(%rdi), SB, SB
  vpaddq 2*64(%rdi), SC, SC
  vpaddq 3*64(%rdi), SD, SD
  vpaddq 4*64(%rdi), SE, SE
  vpaddq 5*64(%rdi), SF, SF
  vpaddq 6*64(%rdi), SG, SG
  vpaddq 7*64(%rdi), SH, SH
  vmovdqu64 SA, 0*64(%rdi)
  vmovdqu64 SB, 1*64(%rdi)
  vmovdqu64 SC, 2*64(%rdi)
  vmovdqu64 SD, 3*64(%rdi)
  vmovdqu64 SE, 4*64(%rdi)
  vmovdqu64 SF, 5*64(%rdi)
  vmovdqu64 SG, 6*64(%rdi)
  vmovdqu64 SH, 7*64(%rdi)

  /* FIPS 205, Section 3.1: Destruction of sensitive data. */
  .irp r, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13
  vpxorq %zmm\r, %zmm\r, %zmm\r
  .endr
  .irp r, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28
  vpxorq %zmm\r, %zmm\r, %zmm\r
  .endr
  vzeroupper
  ret
.cfi_endproc
.size slh_sha2_512_compress_x8_avx512,.-slh_sha2_512_compress_x8_avx512

.section .rodata
.balign 64
/* 4.2.3 SHA-384, SHA-512, SHA-512/224 and SHA-512/256 Constants */
.Lx8_k512:
  .quad 0x428A2F98D728AE22, 0x7137449123EF65CD
  .quad 0xB5C0FBCFEC4D3B2F, 0xE9B5DBA58189DBBC
  .quad 0x3956C25BF348B538, 0x59F111F1B605D019
  .quad 0x923F82A4AF194F9B, 0xAB1C5ED5DA6D8118
  .quad 0xD807AA98A3030242, 0x12835B0145706FBE
  .quad 0x243185BE4EE4B28C, 0x550C7DC3D5FFB4E2
  .quad 0x72BE5D74F27B896F, 0x80DEB1FE3B1696B1
  .quad 0x9BDC06A725C71235, 0xC19BF174CF692694
  .quad 0xE49B69C19EF14AD2, 0xEFBE4786384F25E3
  .quad 0x0FC19DC68B8CD5B5, 0x240CA1CC77AC9C65
  .quad 0x2DE92C6F592B0275, 0x4A7484AA6EA6E483
  .quad 0x5CB0A9DCBD41FBD4, 0x76F988DA831153B5
  .quad 0x983E5152EE66DFAB, 0xA831C66D2DB43210
  .quad 0xB00327C898FB213F, 0xBF597FC7BEEF0EE4
  .quad 0xC6E00BF33DA88FC2, 0xD5A79147930AA725
  .quad 0x06CA6351E003826F, 0x142929670A0E6E70
  .quad 0x27B70A8546D22FFC, 0x2E1B21385C26C926
  .quad 0x4D2C6DFC5AC42AED, 0x53380D139D95B3DF
  .quad 0x650A73548BAF63DE, 0x766A0ABB3C77B2A8
  .quad 0x81C2C92E47EDAEE6, 0x92722C851482353B
  .quad 0xA2BFE8A14CF10364, 0xA81A664BBC423001
  .quad 0xC24B8B70D0F89791, 0xC76C51A30654BE30
  .quad 0xD192E819D6EF5218, 0xD69906245565A910
  .quad 0xF40E35855771202A, 0x106AA07032BBD1B8
  .quad 0x19A4C116B8D2D0C8, 0x1E376C085141AB53
  .quad 0x2748774CDF8EEB99, 0x34B0BCB5E19B48A8
  .quad 0x391C0CB3C5C95A63, 0x4ED8AA4AE3418ACB
  .quad 0x5B9CCA4F7763E373, 0x682E6FF3D6B2B8A3
  .quad 0x748F82EE5DEFB2FC, 0x78A5636F43172F60
  .quad 0x84C87814A1F0AB72, 0x8CC702081A6439EC
  .quad 0x90BEFFFA23631E28, 0xA4506CEBDE82BDE9
  .quad 0xBEF9A3F7B2C67915, 0xC67178F2E372532B
  .quad 0xCA273ECEEA26619C, 0xD186B8C721C0C207
  .quad 0xEADA7DD6CDE0EB1E, 0xF57D4F7FEE6ED178
  .quad 0x06F067AA72176FBA, 0x0A637DC5A2C898A6
  .quad 0x113F9804BEF90DAE, 0x1B710B35131C471B
  .quad 0x28DB77F523047D84, 0x32CAAB7B40C72493
  .quad 0x3C9EBE0A15C9BEBC, 0x431D67C49C100D4C
  .quad 0x4CC5D4BECB3E42B6, 0x597F299CFC657E2A
  .quad 0x5FCB6FAB3AD6FAEC, 0x6C44198C4A475817

#endif

#if defined(__arm__) /* where "@" starts a comment */
.section .note.GNU-stack,"",%progbits
#elif defined(__ELF__)
.section .note.GNU-stack,"",@progbits
#endif

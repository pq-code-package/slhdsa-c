/*
 * Copyright (c) The slhdsa-c project authors
 * SPDX-License-Identifier: Apache-2.0 OR ISC OR MIT
 */

/* === FIPS 180-4 SHA2-512 / x86-64 AVX2, 4 independent lanes */

/* Data layout: word i of lane l is at index 4 * i + l, both for the */
/* chaining value (i < 8) and the message block (i < 16). All words are in */
/* native byte order. There are no alignment requirements; buffers that are */
/* aligned to 32 bytes are faster. */

#if defined(__x86_64__) && defined(__ELF__) && !defined(SLH_NO_ASM)

#if defined(__CET__)
#include <cet.h>
#else
#define _CET_ENDBR
#endif

/* register usage */

#define SA %ymm0
#define SB %ymm1
#define SC %ymm2
#define SD %ymm3
#define SE %ymm4
#define SF %ymm5
#define SG %ymm6
#define SH %ymm7
#define T0 %ymm8
#define T1 %ymm9
#define T2 %ymm10
#define T3 %ymm11
#define T4 %ymm12
#define X0 %ymm13 /* b ^ c in even rounds */
#define X1 %ymm14 /* b ^ c in odd rounds */
#define T5 %ymm15
#define KP %rax

/* One round with message word i and the constant at index k from KP. */
/* On input bc = b ^ c; sets ab = a ^ b, which is b ^ c of the next round. */

.macro ROUND a, b, c, d, e, f, g, h, i, k, bc, ab
  vpbroadcastq 8*\k(KP), T0
  vpaddq 32*\i(%rsp), \h, \h
  vpaddq T0, \h, \h
  vpsrlq $14, \e, T0 /* Sigma1(e) */
  vpsllq $50, \e, T1
  vpsrlq $18, \e, T2
  vpsllq $46, \e, T3
  vpxor T1, T0, T0
  vpxor T3, T2, T2
  vpsrlq $41, \e, T1
  vpsllq $23, \e, T3
  vpxor T2, T0, T0
  vpxor T3, T1, T1
  vpxor \f, \g, T4 /* Ch(e, f, g) = g ^ (e & (f ^ g)) */
  vpxor T1, T0, T0
  vpand \e, T4, T4
  vpxor \g, T4, T4
  vpaddq T4, \h, \h
  vpaddq T0, \h, \h /* T1 */
  vpaddq \h, \d, \d /* new e = d + T1 */
  vpsrlq $28, \a, T0 /* Sigma0(a) */
  vpsllq $36, \a, T1
  vpsrlq $34, \a, T2
  vpsllq $30, \a, T3
  vpxor T1, T0, T0
  vpxor T3, T2, T2
  vpsrlq $39, \a, T1
  vpsllq $25, \a, T3
  vpxor T2, T0, T0
  vpxor T3, T1, T1
  vpxor \a, \b, \ab /* Maj(a, b, c) = b ^ ((a ^ b) & (b ^ c)) */
  vpxor T1, T0, T0
  vpand \ab, \bc, \bc
  vpxor \b, \bc, \bc
  vpaddq \bc, \h, \h
  vpaddq T0, \h, \h /* new a = T1 + T2 */
.endm

/* Message schedule: w[i0] += sigma0(w[i1]) + w[i9] + sigma1(w[ie]). */

.macro SCHED i0, i1, i9, ie
  vmovdqa 32*\i1(%rsp), T4
  vmovdqa 32*\ie(%rsp), T5
  vpsrlq $1, T4, T0
  vpsllq $63, T4, T1
  vpsrlq $8, T4, T2
  vpsllq $56, T4, T3
  vpxor T1, T0, T0
  vpxor T3, T2, T2
  vpsrlq $7, T4, T4
  vpxor T2, T0, T0
  vpxor T4, T0, T0
  vpsrlq $19, T5, T1
  vpsllq $45, T5, T2
  vpsrlq $61, T5, T3
  vpsllq $3, T5, T4
  vpxor T2, T1, T1
  vpxor T4, T3, T3
  vpsrlq $6, T5, T5
  vpxor T3, T1, T1
  vpxor T5, T1, T1
  vpaddq 32*\i0(%rsp), T0, T0
  vpaddq 32*\i9(%rsp), T1, T1
  vpaddq T1, T0, T0
  vmovdqa T0, 32*\i0(%rsp)
.endm

.text

/* void slh_sha2_512_compress_x4_avx2(uint64_t state[8 * 4], */
/*                                    const uint64_t msg[16 * 4]); */
/* */
/* state = compress(state, msg) in each lane. */

.globl slh_sha2_512_compress_x4_avx2
.hidden slh_sha2_512_compress_x4_avx2
.type slh_sha2_512_compress_x4_avx2,@function
.balign 32
slh_sha2_512_compress_x4_avx2:
.cfi_startproc
  _CET_ENDBR
  pushq %rbp
  .cfi_def_cfa_offset 16
  .cfi_offset %rbp, -16
  movq %rsp, %rbp
  .cfi_def_cfa_register %rbp
  subq $16*32, %rsp /* message schedule */
  andq $-32, %rsp

  .irp i, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15
  vmovdqu 32*\i(%rsi), T0
  vmovdqa T0, 32*\i(%rsp)
  .endr
  leaq .Lx4_k512(%rip), KP
  vmovdqu 0*32(%rdi), SA
  vmovdqu 1*32(%rdi), SB
  vmovdqu 2*32(%rdi), SC
  vmovdqu 3*32(%rdi), SD
  vmovdqu 4*32(%rdi), SE
  vmovdqu 5*32(%rdi), SF
  vmovdqu 6*32(%rdi), SG
  vmovdqu 7*32(%rdi), SH
  vpxor SB, SC, X0

  /* rounds 0 - 15 use the message block as it is */
  ROUND SA, SB, SC, SD, SE, SF, SG, SH, 0, 0, X0, X1
  ROUND SH, SA, SB, SC, SD, SE, SF, SG, 1, 1, X1, X0
  ROUND SG, SH, SA, SB, SC, SD, SE, SF, 2, 2, X0, X1
  ROUND SF, SG, SH, SA, SB, SC, SD, SE, 3, 3, X1, X0
  ROUND SE, SF, SG, SH, SA, SB, SC, SD, 4, 4, X0, X1
  ROUND SD, SE, SF, SG, SH, SA, SB, SC, 5, 5, X1, X0
  ROUND SC, SD, SE, SF, SG, SH, SA, SB, 6, 6, X0, X1
  ROUND SB, SC, SD, SE, SF, SG, SH, SA, 7, 7, X1, X0
  ROUND SA, SB, SC, SD, SE, SF, SG, SH, 8, 8, X0, X1
  ROUND SH, SA, SB, SC, SD, SE, SF, SG, 9, 9, X1, X0
  ROUND SG, SH, SA, SB, SC, SD, SE, SF, 10, 10, X0, X1
  ROUND SF, SG, SH, SA, SB, SC, SD, SE, 11, 11, X1, X0
  ROUND SE, SF, SG, SH, SA, SB, SC, SD, 12, 12, X0, X1
  ROUND SD, SE, SF, SG, SH, SA, SB, SC, 13, 13, X1, X0
  ROUND SC, SD, SE, SF, SG, SH, SA, SB, 14, 14, X0, X1
  ROUND SB, SC, SD, SE, SF, SG, SH, SA, 15, 15, X1, X0

  /* rounds 16 - 79: four times 16 rounds, extending the message schedule */
  movl $4, %ecx
  .balign 32
1:
  addq $128, KP
  SCHED 0, 1, 9, 14
  ROUND SA, SB, SC, SD, SE, SF, SG, SH, 0, 0, X0, X1
  SCHED 1, 2, 10, 15
  ROUND SH, SA, SB, SC, SD, SE, SF, SG, 1, 1, X1, X0
  SCHED 2, 3, 11, 0
  ROUND SG, SH, SA, SB, SC, SD, SE, SF, 2, 2, X0, X1
  SCHED 3, 4, 12, 1
  ROUND SF, SG, SH, SA, SB, SC, SD, SE, 3, 3, X1, X0
  SCHED 4, 5, 13, 2
  ROUND SE, SF, SG, SH, SA, SB, SC, SD, 4, 4, X0, X1
  SCHED 5, 6, 14, 3
  ROUND SD, SE, SF, SG, SH, SA, SB, SC, 5, 5, X1, X0
  SCHED 6, 7, 15, 4
  ROUND SC, SD, SE, SF, SG, SH, SA, SB, 6, 6, X0, X1
  SCHED 7, 8, 0, 5
  ROUND SB, SC, SD, SE, SF, SG, SH, SA, 7, 7, X1, X0
  SCHED 8, 9, 1, 6
  ROUND SA, SB, SC, SD, SE, SF, SG, SH, 8, 8, X0, X1
  SCHED 9, 10, 2, 7
  ROUND SH, SA, SB, SC, SD, SE, SF, SG, 9, 9, X1, X0
  SCHED 10, 11, 3, 8
  ROUND SG, SH, SA, SB, SC, SD, SE, SF, 10, 10, X0, X1
  SCHED 11, 12, 4, 9
  ROUND SF, SG, SH, SA, SB, SC, SD, SE, 11, 11, X1, X0
  SCHED 12, 13, 5, 10
  ROUND SE, SF, SG, SH, SA, SB, SC, SD, 12, 12, X0, X1
  SCHED 13, 14, 6, 11
  ROUND SD, SE, SF, SG, SH, SA, SB, SC, 13, 13, X1, X0
  SCHED 14, 15, 7, 12
  ROUND SC, SD, SE, SF, SG, SH, SA, SB, 14, 14, X0, X1
  SCHED 15, 0, 8, 13
  ROUND SB, SC, SD, SE, SF, SG, SH, SA, 15, 15, X1, X0
  decl %ecx
  jnz 1b

  vpaddq 0*32(%rdi), SA, SA
  vpaddq 1*32(%rdi), SB, SB
  vpaddq 2*32(%rdi), SC, SC
  vpaddq 3*32(%rdi), SD, SD
  vpaddq 4*32(%rdi), SE, SE
  vpaddq 5*32(%rdi), SF, SF
  vpaddq 6*32(%rdi), SG, SG
  vpaddq 7*32(%rdi), SH, SH
  vmovdqu SA, 0*32(%rdi)
  vmovdqu SB, 1*32(%rdi)
  vmovdqu SC, 2*32(%rdi)
  vmovdqu SD, 3*32(%rdi)
  vmovdqu SE, 4*32(%rdi)
  vmovdqu SF, 5*32(%rdi)
  vmovdqu SG, 6*32(%rdi)
  vmovdqu SH, 7*32(%rdi)

  /* FIPS 205, Section 3.1: Destruction of sensitive data. */
  .irp r, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15
  vpxor %ymm\r, %ymm\r, %ymm\r
  .endr
  .irp i, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15
  vmovdqa %ymm0, 32*\i(%rsp)
  .endr
  vzeroupper
  leave
  .cfi_def_cfa %rsp, 8
  ret
.cfi_endproc
.size slh_sha2_512_compress_x4_avx2,.-slh_sha2_512_compress_x4_avx2

.section .rodata
.balign 64
/* 4.2.3 SHA-384, SHA-512, SHA-512/224 and SHA-512/256 Constants */
.Lx4_k512:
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

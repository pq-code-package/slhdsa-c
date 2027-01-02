/*
 * Copyright (c) The slhdsa-c project authors
 * SPDX-License-Identifier: Apache-2.0 OR ISC OR MIT
 */

/* === FIPS 180-4 SHA2-256 / x86-64 AVX2, 8 independent lanes */

/* Data layout: word i of lane l is at index 8 * i + l, both for the */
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

/* stack frame: 16 message schedule words, then 8 state words (chain) */

#define MID 16*32
#define HADR 24*32 /* chain: hash address in the upper half */

/* One round with message word i and the constant at index k from KP. */
/* On input bc = b ^ c; sets ab = a ^ b, which is b ^ c of the next round. */

.macro ROUND a, b, c, d, e, f, g, h, i, k, bc, ab
  vpbroadcastd 4*\k(KP), T0
  vpaddd 32*\i(%rsp), \h, \h
  vpaddd T0, \h, \h
  vpsrld $6, \e, T0 /* Sigma1(e) */
  vpslld $26, \e, T1
  vpsrld $11, \e, T2
  vpslld $21, \e, T3
  vpxor T1, T0, T0
  vpxor T3, T2, T2
  vpsrld $25, \e, T1
  vpslld $7, \e, T3
  vpxor T2, T0, T0
  vpxor T3, T1, T1
  vpxor \f, \g, T4 /* Ch(e, f, g) = g ^ (e & (f ^ g)) */
  vpxor T1, T0, T0
  vpand \e, T4, T4
  vpxor \g, T4, T4
  vpaddd T4, \h, \h
  vpaddd T0, \h, \h /* T1 */
  vpaddd \h, \d, \d /* new e = d + T1 */
  vpsrld $2, \a, T0 /* Sigma0(a) */
  vpslld $30, \a, T1
  vpsrld $13, \a, T2
  vpslld $19, \a, T3
  vpxor T1, T0, T0
  vpxor T3, T2, T2
  vpsrld $22, \a, T1
  vpslld $10, \a, T3
  vpxor T2, T0, T0
  vpxor T3, T1, T1
  vpxor \a, \b, \ab /* Maj(a, b, c) = b ^ ((a ^ b) & (b ^ c)) */
  vpxor T1, T0, T0
  vpand \ab, \bc, \bc
  vpxor \b, \bc, \bc
  vpaddd \bc, \h, \h
  vpaddd T0, \h, \h /* new a = T1 + T2 */
.endm

/* Message schedule: w[i0] += sigma0(w[i1]) + w[i9] + sigma1(w[ie]). */

.macro SCHED i0, i1, i9, ie
  vmovdqa 32*\i1(%rsp), T4
  vmovdqa 32*\ie(%rsp), T5
  vpsrld $7, T4, T0
  vpslld $25, T4, T1
  vpsrld $18, T4, T2
  vpslld $14, T4, T3
  vpxor T1, T0, T0
  vpxor T3, T2, T2
  vpsrld $3, T4, T4
  vpxor T2, T0, T0
  vpxor T4, T0, T0
  vpsrld $17, T5, T1
  vpslld $15, T5, T2
  vpsrld $19, T5, T3
  vpslld $13, T5, T4
  vpxor T2, T1, T1
  vpxor T4, T3, T3
  vpsrld $10, T5, T5
  vpxor T3, T1, T1
  vpxor T5, T1, T1
  vpaddd 32*\i0(%rsp), T0, T0
  vpaddd 32*\i9(%rsp), T1, T1
  vpaddd T1, T0, T0
  vmovdqa T0, 32*\i0(%rsp)
.endm

/* Rounds 0 - 4 and 5 - 15; they use the message block as it is. */

.macro ROUNDS_0_4
  ROUND SA, SB, SC, SD, SE, SF, SG, SH, 0, 0, X0, X1
  ROUND SH, SA, SB, SC, SD, SE, SF, SG, 1, 1, X1, X0
  ROUND SG, SH, SA, SB, SC, SD, SE, SF, 2, 2, X0, X1
  ROUND SF, SG, SH, SA, SB, SC, SD, SE, 3, 3, X1, X0
  ROUND SE, SF, SG, SH, SA, SB, SC, SD, 4, 4, X0, X1
.endm

.macro ROUNDS_5_15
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
.endm

/* Rounds 16 - 63: three times 16 rounds, extending the message schedule. */
/* Advances KP and clobbers the counter cnt. */

.macro ROUNDS_16_63 cnt
  movl $3, \cnt
  .balign 32
8:
  addq $64, KP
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
  decl \cnt
  jnz 8b
.endm

/* copy message word i to the stack */

.macro COPYW i
  vmovdqu 32*\i(%rsi), T0
  vmovdqa T0, 32*\i(%rsp)
.endm

/* FIPS 205, Section 3.1: Destruction of sensitive data. */

.macro CLEAR_YMM
  .irp r, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15
  vpxor %ymm\r, %ymm\r, %ymm\r
  .endr
.endm

.text

/* void slh_sha2_256_compress_x8_avx2(uint32_t state[8 * 8], */
/*                                    const uint32_t msg[16 * 8]); */
/* */
/* state = compress(state, msg) in each lane. */

.globl slh_sha2_256_compress_x8_avx2
.hidden slh_sha2_256_compress_x8_avx2
.type slh_sha2_256_compress_x8_avx2,@function
.balign 32
slh_sha2_256_compress_x8_avx2:
.cfi_startproc
  _CET_ENDBR
  pushq %rbp
  .cfi_def_cfa_offset 16
  .cfi_offset %rbp, -16
  movq %rsp, %rbp
  .cfi_def_cfa_register %rbp
  subq $16*32, %rsp
  andq $-32, %rsp

  .irp i, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15
  COPYW \i
  .endr
  leaq .Lx8_k256(%rip), KP
  vmovdqu 0*32(%rdi), SA
  vmovdqu 1*32(%rdi), SB
  vmovdqu 2*32(%rdi), SC
  vmovdqu 3*32(%rdi), SD
  vmovdqu 4*32(%rdi), SE
  vmovdqu 5*32(%rdi), SF
  vmovdqu 6*32(%rdi), SG
  vmovdqu 7*32(%rdi), SH
  vpxor SB, SC, X0

  ROUNDS_0_4
  ROUNDS_5_15
  ROUNDS_16_63 %ecx

  vpaddd 0*32(%rdi), SA, SA
  vpaddd 1*32(%rdi), SB, SB
  vpaddd 2*32(%rdi), SC, SC
  vpaddd 3*32(%rdi), SD, SD
  vpaddd 4*32(%rdi), SE, SE
  vpaddd 5*32(%rdi), SF, SF
  vpaddd 6*32(%rdi), SG, SG
  vpaddd 7*32(%rdi), SH, SH
  vmovdqu SA, 0*32(%rdi)
  vmovdqu SB, 1*32(%rdi)
  vmovdqu SC, 2*32(%rdi)
  vmovdqu SD, 3*32(%rdi)
  vmovdqu SE, 4*32(%rdi)
  vmovdqu SF, 5*32(%rdi)
  vmovdqu SG, 6*32(%rdi)
  vmovdqu SH, 7*32(%rdi)

  CLEAR_YMM
  .irp i, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15
  vmovdqa %ymm0, 32*\i(%rsp)
  .endr
  vzeroupper
  leave
  .cfi_def_cfa %rsp, 8
  ret
.cfi_endproc
.size slh_sha2_256_compress_x8_avx2,.-slh_sha2_256_compress_x8_avx2

/* void slh_sha2_256_chain_x8_avx2(uint32_t st[8 * 8], uint32_t msg[16 * 8], */
/*                                 const uint32_t iv[8], */
/*                                 uint32_t n, uint32_t s); */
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

.globl slh_sha2_256_chain_x8_avx2
.hidden slh_sha2_256_chain_x8_avx2
.type slh_sha2_256_chain_x8_avx2,@function
.balign 32
slh_sha2_256_chain_x8_avx2:
.cfi_startproc
  _CET_ENDBR
  pushq %rbp
  .cfi_def_cfa_offset 16
  .cfi_offset %rbp, -16
  movq %rsp, %rbp
  .cfi_def_cfa_register %rbp
  subq $25*32, %rsp
  andq $-32, %rsp

  /* the first five rounds are the same for all iterations */
  .irp i, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15
  COPYW \i
  .endr
  vmovdqa 5*32(%rsp), T0
  vmovdqa T0, HADR(%rsp)
  leaq .Lx8_k256(%rip), KP
  vpbroadcastd 0(%rdx), SA
  vpbroadcastd 4(%rdx), SB
  vpbroadcastd 8(%rdx), SC
  vpbroadcastd 12(%rdx), SD
  vpbroadcastd 16(%rdx), SE
  vpbroadcastd 20(%rdx), SF
  vpbroadcastd 24(%rdx), SG
  vpbroadcastd 28(%rdx), SH
  vpxor SB, SC, X0
  ROUNDS_0_4
  vmovdqa SA, MID+0*32(%rsp)
  vmovdqa SB, MID+1*32(%rsp)
  vmovdqa SC, MID+2*32(%rsp)
  vmovdqa SD, MID+3*32(%rsp)
  vmovdqa SE, MID+4*32(%rsp)
  vmovdqa SF, MID+5*32(%rsp)
  vmovdqa SG, MID+6*32(%rsp)
  vmovdqa SH, MID+7*32(%rsp)
  jmp 2f

  .balign 32
1:
  /* restore the words that were overwritten by the message schedule */
  .irp i, 0, 1, 2, 3, 4, 14, 15
  COPYW \i
  .endr
  leaq .Lx8_k256(%rip), KP
  vmovdqa MID+0*32(%rsp), SA
  vmovdqa MID+1*32(%rsp), SB
  vmovdqa MID+2*32(%rsp), SC
  vmovdqa MID+3*32(%rsp), SD
  vmovdqa MID+4*32(%rsp), SE
  vmovdqa MID+5*32(%rsp), SF
  vmovdqa MID+6*32(%rsp), SG
  vmovdqa MID+7*32(%rsp), SH
  vpxor SE, SF, X1
2:
  ROUNDS_5_15
  ROUNDS_16_63 %r9d
  vpbroadcastd 0(%rdx), T0
  vpbroadcastd 4(%rdx), T1
  vpbroadcastd 8(%rdx), T2
  vpbroadcastd 12(%rdx), T3
  vpaddd T0, SA, SA
  vpaddd T1, SB, SB
  vpaddd T2, SC, SC
  vpaddd T3, SD, SD
  vpbroadcastd 16(%rdx), T0
  vpbroadcastd 20(%rdx), T1
  vpbroadcastd 24(%rdx), T2
  vpbroadcastd 28(%rdx), T3
  vpaddd T0, SE, SE
  vpaddd T1, SF, SF
  vpaddd T2, SG, SG
  vpaddd T3, SH, SH
  vmovdqu SA, 0*32(%rdi)
  vmovdqu SB, 1*32(%rdi)
  vmovdqu SC, 2*32(%rdi)
  vmovdqu SD, 3*32(%rdi)
  vmovdqu SE, 4*32(%rdi)
  vmovdqu SF, 5*32(%rdi)
  vmovdqu SG, 6*32(%rdi)
  vmovdqu SH, 7*32(%rdi)

  /* next message: shift by 16 bits, as the offset of x is 22 bytes */
  vmovdqa .Lx8_rot16(%rip), T5
  vpshufb T5, SA, SA
  vpshufb T5, SB, SB
  vpshufb T5, SC, SC
  vpshufb T5, SD, SD
  vpshufb T5, SE, SE
  vpshufb T5, SF, SF
  vpshufb T5, SG, SG
  vpshufb T5, SH, SH
  vmovdqa HADR(%rsp), T4
  vpaddd .Lx8_inc(%rip), T4, T4
  vmovdqa .Lx8_pad(%rip), T5
  vmovdqa T4, HADR(%rsp)
  vpblendw $0x55, SA, T4, T4
  vpblendw $0x55, SB, SA, T0
  vpblendw $0x55, SC, SB, T1
  vpblendw $0x55, SD, SC, T2
  vmovdqa T4, 5*32(%rsp)
  vmovdqa T0, 6*32(%rsp)
  vmovdqa T1, 7*32(%rsp)
  vmovdqa T2, 8*32(%rsp)
  cmpl $24, %ecx
  jae 3f
  vpblendw $0x55, T5, SD, T0
  vpxor T1, T1, T1
  vmovdqa T0, 9*32(%rsp)
  vmovdqa T1, 10*32(%rsp)
  vmovdqa T1, 11*32(%rsp)
  vmovdqa T1, 12*32(%rsp)
  vmovdqa T1, 13*32(%rsp)
  jmp 5f
3:
  vpblendw $0x55, SE, SD, T0
  vpblendw $0x55, SF, SE, T1
  vmovdqa T0, 9*32(%rsp)
  vmovdqa T1, 10*32(%rsp)
  ja 4f
  vpblendw $0x55, T5, SF, T0
  vpxor T1, T1, T1
  vmovdqa T0, 11*32(%rsp)
  vmovdqa T1, 12*32(%rsp)
  vmovdqa T1, 13*32(%rsp)
  jmp 5f
4:
  vpblendw $0x55, SG, SF, T0
  vpblendw $0x55, SH, SG, T1
  vpblendw $0x55, T5, SH, T2
  vmovdqa T0, 11*32(%rsp)
  vmovdqa T1, 12*32(%rsp)
  vmovdqa T2, 13*32(%rsp)
5:
  decl %r8d
  jnz 1b

  .irp i, 5, 6, 7, 8, 9, 10, 11, 12, 13
  vmovdqa 32*\i(%rsp), T0
  vmovdqu T0, 32*\i(%rsi)
  .endr

  CLEAR_YMM
  .irp i, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12
  vmovdqa %ymm0, 32*\i(%rsp)
  .endr
  .irp i, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24
  vmovdqa %ymm0, 32*\i(%rsp)
  .endr
  vzeroupper
  leave
  .cfi_def_cfa %rsp, 8
  ret
.cfi_endproc
.size slh_sha2_256_chain_x8_avx2,.-slh_sha2_256_chain_x8_avx2

.section .rodata
.balign 64
/* 4.2.2 SHA-224 and SHA-256 Constants */
.Lx8_k256:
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
.Lx8_rot16:
  .byte 2, 3, 0, 1, 6, 7, 4, 5, 10, 11, 8, 9, 14, 15, 12, 13
  .byte 2, 3, 0, 1, 6, 7, 4, 5, 10, 11, 8, 9, 14, 15, 12, 13
.Lx8_pad:
  .long 0x00008000, 0x00008000, 0x00008000, 0x00008000
  .long 0x00008000, 0x00008000, 0x00008000, 0x00008000
.Lx8_inc:
  .long 0x00010000, 0x00010000, 0x00010000, 0x00010000
  .long 0x00010000, 0x00010000, 0x00010000, 0x00010000

#endif

#if defined(__arm__) /* where "@" starts a comment */
.section .note.GNU-stack,"",%progbits
#elif defined(__ELF__)
.section .note.GNU-stack,"",@progbits
#endif

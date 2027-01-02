/*
 * Copyright (c) The slhdsa-c project authors
 * SPDX-License-Identifier: Apache-2.0 OR ISC OR MIT
 */

/* === Multi-way hashing for the SHA2 parameter sets of SLH-DSA */

/*
 * Nearly all hashing in SLH-DSA is done to compute Merkle trees: XMSS trees,
 * whose leaves are WOTS+ public keys, and FORS trees. The functions in this
 * file compute entire trees with several hashes in parallel.
 *
 * Hash values are kept as columns of 32-bit words: word i of column j is at
 * index i * stride + j. For message blocks, the stride is the number of lanes
 * (L) of the SHA2-256 implementation. Words are in native byte order.
 *
 * All branches and memory addresses depend on public values only: parameters,
 * addresses, and the (public) digest that is being signed.
 */

#include "slh_sha2_mw.h"

#if defined(SLH_SHA2_MW)

#include <string.h>
#include "plat_local.h"
#include "sha2_api.h"
#include "sha2_x86_64.h"
#include "slh_adrs.h"
#include "slh_var.h"

#define MW_ALIGN __attribute__((aligned(64)))

/* This code is used only if AVX2 is available, so the compiler may use it. */
#define MW_AVX2 __attribute__((target("avx2")))

/* maximum number of lanes */
#define MW_MAX_L 16
#define MW_MAX_L512 8

/* maximum number of 32-bit words in a hash value */
#define MW_MAX_NW (SLH_MAX_N / 4)

/* Trees are split into subtrees with up to 2**MW_LG_SUB leaves. */
#define MW_LG_SUB 8
#define MW_SUB (1 << MW_LG_SUB)
#define MW_TOP (1 << (SLH_MAX_A - MW_LG_SUB))

/* A set of multi-way implementations. The number of SHA2-512 lanes divides */
/* the number of SHA2-256 lanes. */
typedef struct
{
  uint32_t l256; /* number of lanes */
  uint32_t l512;
  void (*chain)(uint32_t *st, uint32_t *msg, const uint32_t *iv, uint32_t n,
                uint32_t s);
  void (*compress256)(uint32_t *state, const uint32_t *msg);
  void (*compress512)(uint64_t *state, const uint64_t *msg);
  /* Use a single lane for up to this number of blocks. */
  uint32_t seq256; /* portable C code */
  uint32_t seq256_shani;
  uint32_t seq512;
} mw_ops_t;

static const mw_ops_t mw_avx512 = {
    16,
    8,
    slh_sha2_256_chain_x16_avx512,
    slh_sha2_256_compress_x16_avx512,
    slh_sha2_512_compress_x8_avx512,
    1,
    3,
    0};

static const mw_ops_t mw_avx2 = {8,
                                 4,
                                 slh_sha2_256_chain_x8_avx2,
                                 slh_sha2_256_compress_x8_avx2,
                                 slh_sha2_512_compress_x4_avx2,
                                 2,
                                 7,
                                 1};

static const mw_ops_t *mw_get_ops(const slh_param_t *prm)
{
  uint32_t cpu = slh_x86_cpu_features();

  /* FIPS 205 parameter sets always have w = 16 */
  if (!slh_is_sha2(prm) || prm->lg_w != 4 || !(cpu & SLH_CPU_AVX2))
  {
    return NULL;
  }
  return cpu & SLH_CPU_AVX512 ? &mw_avx512 : &mw_avx2;
}

int slh_mw_available(const slh_param_t *prm) { return mw_get_ops(prm) != NULL; }

typedef struct
{
  const mw_ops_t *ops;
  const slh_var_t *var;
  uint32_t l;        /* number of SHA2-256 lanes */
  uint32_t n;        /* hash size in bytes */
  uint32_t nw;       /* hash size in 32-bit words */
  uint32_t seq256;   /* use a single lane for up to this number of blocks */
  uint32_t iv256[8]; /* state after absorbing PK.seed */
  uint64_t iv512[8];

  /* work area for PRF and F: message blocks and output */
  MW_ALIGN uint32_t m[16 * MW_MAX_L];
  MW_ALIGN uint32_t st[8 * MW_MAX_L];

  /* work area for H: inputs, message blocks, and output */
  MW_ALIGN uint32_t x[2 * MW_MAX_NW * MW_MAX_L];
  MW_ALIGN uint32_t hm256[16 * MW_MAX_L];
  MW_ALIGN uint64_t hm512[16 * MW_MAX_L512];
  MW_ALIGN uint32_t hs256[8 * MW_MAX_L];
  MW_ALIGN uint64_t hs512[8 * MW_MAX_L512];
} mw_ctx_t;

static void mw_init(mw_ctx_t *ctx, const slh_var_t *var)
{
  uint32_t i;

  memset(ctx, 0, sizeof(*ctx));
  ctx->ops = mw_get_ops(var->prm);
  ctx->var = var;
  ctx->l = ctx->ops->l256;
  ctx->n = var->prm->n;
  ctx->nw = ctx->n / 4;
  ctx->seq256 = slh_x86_cpu_features() & SLH_CPU_SHANI ? ctx->ops->seq256_shani
                                                       : ctx->ops->seq256;
  for (i = 0; i < 8; i++)
  {
    ctx->iv256[i] = rev8_be32(var->sha2_256_pk_seed.s[i]);
    ctx->iv512[i] = ctx->n > 16 ? rev8_be64(var->sha2_512_pk_seed.s[i]) : 0;
  }
}

/* === helper functions for columns */

static SLH_INLINE uint32_t mw_min(uint32_t x, uint32_t y)
{
  return x < y ? x : y;
}

static SLH_INLINE void mw_fill(uint32_t *v, uint32_t x, uint32_t cnt)
{
  uint32_t i;

  for (i = 0; i < cnt; i++)
  {
    v[i] = x;
  }
}

/* write a column with nw words as bytes */
static SLH_INLINE void mw_store(uint8_t *b, const uint32_t *v, uint32_t stride,
                                uint32_t nw)
{
  uint32_t i;

  for (i = 0; i < nw; i++)
  {
    put32u_be(b + 4 * i, v[i * stride]);
  }
}

/* read a column with nw words from bytes */
static SLH_INLINE void mw_load(uint32_t *v, uint32_t stride, const uint8_t *b,
                               uint32_t nw)
{
  uint32_t i;

  for (i = 0; i < nw; i++)
  {
    v[i * stride] = get32u_be(b + 4 * i);
  }
}

/*
 * The compressed address ADRSc is the first part of all hash inputs, after the
 * block with PK.seed. Its 22 bytes are 5 1/2 message words:
 *
 *   w[0]   layer address (1 byte), tree address (3 of 8 bytes)
 *   w[1]   tree address (4 bytes)
 *   w[2]   tree address (1 byte), type (1 byte), key pair address (2 bytes)
 *   w[3]   key pair address (2 bytes), chain address / tree height (2 bytes)
 *   w[4]   chain address / tree height (2 bytes), hash address / tree index
 *   w[5]   hash address / tree index (2 bytes)
 *
 * The following hash values are not aligned; they start in the lower half of
 * w[5]. The chain address / tree height is always less than 2**16.
 */
static void mw_adrs(uint32_t w[4], const slh_var_t *var, uint32_t type,
                    uint32_t kp)
{
  uint32_t t1 = rev8_be32(var->adrs->u32[2]);
  uint32_t t0 = rev8_be32(var->adrs->u32[3]);

  w[0] = (rev8_be32(var->adrs->u32[0]) << 24) | (t1 >> 8);
  w[1] = (t1 << 24) | (t0 >> 8);
  w[2] = (t0 << 24) | (type << 16) | (kp >> 16);
  w[3] = kp << 16;
}

/* === PRF and F: a single SHA2-256 block for all parameter sets */

/* set up all lanes; w[4], w[5] and the hash input still need to be set */
static void mw_f_init(const mw_ctx_t *ctx, uint32_t *m, uint32_t type,
                      uint32_t kp)
{
  uint32_t i, l = ctx->l;
  uint32_t w[4];

  mw_adrs(w, ctx->var, type, kp);
  for (i = 0; i < 4; i++)
  {
    mw_fill(m + i * l, w[i], l);
  }
  mw_fill(m + 4 * l, 0, 11 * l);
  mw_fill(m + 15 * l, 8 * (64 + 22 + ctx->n), l);
}

/* set the last address word and the n-byte hash input in one lane */
static void mw_f_set(const mw_ctx_t *ctx, uint32_t *m, uint32_t adr,
                     const uint8_t *x)
{
  uint32_t i, t, u;
  uint32_t l = ctx->l;

  m += 5 * l;
  t = adr;
  for (i = 0; i < ctx->nw; i++)
  {
    u = get32u_be(x + 4 * i);
    m[i * l] = (t << 16) | (u >> 16);
    t = u;
  }
  m[i * l] = (t << 16) | 0x8000;
}

/* Iterate F s times, or compute PRF (s = 1) in all lanes of ctx->m. */
static SLH_INLINE void mw_chain(mw_ctx_t *ctx, uint32_t s)
{
  ctx->ops->chain(ctx->st, ctx->m, ctx->iv256, ctx->n, s);
}

/* Use the output of PRF as an input of F with the same address, except for */
/* the type. This undoes the increment of the last address word. */
static MW_AVX2 void mw_prf_to_f(mw_ctx_t *ctx, uint32_t prf_type,
                                uint32_t f_type)
{
  uint32_t i, l = ctx->l;
  uint32_t t = (prf_type ^ f_type) << 16;

  for (i = 0; i < l; i++)
  {
    ctx->m[2 * l + i] ^= t;
  }
  for (i = 0; i < l; i++)
  {
    ctx->m[5 * l + i] -= 0x10000;
  }
}

/* truncated output of cnt SHA2-512 lanes as columns of 32-bit words */
static MW_AVX2 void mw_out512(const mw_ctx_t *ctx, uint32_t *v, uint32_t stride,
                              const uint64_t *s, uint32_t cnt)
{
  uint32_t i, j;
  uint32_t l512 = ctx->ops->l512;

  for (i = 0; i < ctx->nw / 2; i++)
  {
    for (j = 0; j < cnt; j++)
    {
      v[j] = (uint32_t)(s[j] >> 32);
      v[stride + j] = (uint32_t)s[j];
    }
    v += 2 * stride;
    s += l512;
  }
}

/* === H: a single block of SHA2-256 (n = 16) or SHA2-512 (n = 24, 32) */

/* Set the message words that are the same for all nodes of a tree: most of */
/* ADRSc, zero padding, and length. */
static void mw_h_init(mw_ctx_t *ctx, uint32_t type, uint32_t kp)
{
  uint32_t i, w[4];
  uint32_t l = ctx->l;
  uint32_t l512 = ctx->ops->l512;

  mw_adrs(w, ctx->var, type, kp);
  memset(ctx->hm256, 0, sizeof(ctx->hm256));
  memset(ctx->hm512, 0, sizeof(ctx->hm512));
  for (i = 0; i < 4; i++)
  {
    mw_fill(ctx->hm256 + i * l, w[i], l);
  }
  mw_fill(ctx->hm256 + 15 * l, 8 * (64 + 22 + 2 * ctx->n), l);
  for (i = 0; i < l512; i++)
  {
    ctx->hm512[i] = ((uint64_t)w[0] << 32) | w[1];
    ctx->hm512[l512 + i] = ((uint64_t)w[2] << 32) | w[3];
    ctx->hm512[15 * l512 + i] = 8 * (128 + 22 + 2 * ctx->n);
  }
}

static MW_AVX2 void mw_h_256(mw_ctx_t *ctx, uint32_t *node, uint32_t stride,
                             uint32_t height, const uint32_t *ix, uint32_t cnt)
{
  uint32_t b[8 + 16];
  uint32_t i, j;
  uint32_t l = ctx->l;
  uint32_t *m = ctx->hm256 + 4 * l;
  uint32_t *s = ctx->hs256;
  const uint32_t *t;
  const uint32_t *x = ctx->x;

  /* tree height, tree index, both children, and the first byte of padding */
  for (j = 0; j < l; j++)
  {
    m[j] = (height << 16) | (ix[j] >> 16);
  }
  t = ix;
  for (i = 0; i < 2 * ctx->nw; i++)
  {
    m += l;
    for (j = 0; j < l; j++)
    {
      m[j] = (t[j] << 16) | (x[j] >> 16);
    }
    t = x;
    x += l;
  }
  m += l;
  for (j = 0; j < l; j++)
  {
    m[j] = (t[j] << 16) | 0x8000;
  }

  if (cnt > ctx->seq256)
  {
    for (i = 0; i < 8; i++)
    {
      mw_fill(s + i * l, ctx->iv256[i], l);
    }
    ctx->ops->compress256(s, ctx->hm256);
    for (i = 0; i < ctx->nw; i++)
    {
      for (j = 0; j < cnt; j++)
      {
        node[i * stride + j] = s[i * l + j];
      }
    }
    return;
  }

  for (j = 0; j < cnt; j++)
  {
    memcpy(b, ctx->var->sha2_256_pk_seed.s, 32);
    for (i = 0; i < 16; i++)
    {
      b[8 + i] = rev8_be32(ctx->hm256[i * l + j]);
    }
    sha2_256_compress(b);
    for (i = 0; i < ctx->nw; i++)
    {
      node[i * stride + j] = rev8_be32(b[i]);
    }
  }

  /* FIPS 205, Section 3.1: Destruction of sensitive data. */
  slh_zeroize(b, sizeof(b));
}

static MW_AVX2 void mw_h_512(mw_ctx_t *ctx, uint32_t *node, uint32_t stride,
                             uint32_t height, const uint32_t *ix, uint32_t cnt)
{
  uint64_t b[8 + 16];
  uint32_t i, j, k, c;
  uint32_t l = ctx->l;
  uint32_t l512 = ctx->ops->l512;
  uint64_t h = (uint64_t)height << 48;
  uint64_t *m;
  const uint32_t *x, *x1, *x2;

  for (k = 0; k < cnt; k += l512)
  {
    c = mw_min(cnt - k, l512);

    /* tree height, tree index, both children, and the first byte of padding */
    m = ctx->hm512 + 2 * l512;
    x = ctx->x + k;
    for (j = 0; j < l512; j++)
    {
      m[j] = h | ((uint64_t)ix[k + j] << 16) | (x[j] >> 16);
    }
    for (i = 1; i < ctx->nw; i++)
    {
      m += l512;
      x1 = x + l;
      x2 = x + 2 * l;
      for (j = 0; j < l512; j++)
      {
        m[j] = ((uint64_t)x[j] << 48) | ((uint64_t)x1[j] << 16) | (x2[j] >> 16);
      }
      x = x2;
    }
    m += l512;
    x1 = x + l;
    for (j = 0; j < l512; j++)
    {
      m[j] = ((uint64_t)x[j] << 48) | ((uint64_t)x1[j] << 16) | 0x8000;
    }

    if (c > ctx->ops->seq512)
    {
      for (i = 0; i < 8; i++)
      {
        for (j = 0; j < l512; j++)
        {
          ctx->hs512[i * l512 + j] = ctx->iv512[i];
        }
      }
      ctx->ops->compress512(ctx->hs512, ctx->hm512);
      mw_out512(ctx, node + k, stride, ctx->hs512, c);
      continue;
    }

    for (j = 0; j < c; j++)
    {
      memcpy(b, ctx->var->sha2_512_pk_seed.s, 64);
      for (i = 0; i < 16; i++)
      {
        b[8 + i] = rev8_be64(ctx->hm512[i * l512 + j]);
      }
      sha2_512_compress(b);
      for (i = 0; i < ctx->nw / 2; i++)
      {
        b[i] = rev8_be64(b[i]);
        node[2 * i * stride + k + j] = (uint32_t)(b[i] >> 32);
        node[(2 * i + 1) * stride + k + j] = (uint32_t)b[i];
      }
      /* FIPS 205, Section 3.1: Destruction of sensitive data. */
      slh_zeroize(b, sizeof(b));
    }
  }
}

/* Hash cnt <= L pairs of nodes. Column j of ctx->x has the 2 * nw words of */
/* the children of the node with index ix[j]. Needs mw_h_init(). */
static void mw_h(mw_ctx_t *ctx, uint32_t *node, uint32_t stride,
                 uint32_t height, const uint32_t *ix, uint32_t cnt)
{
  if (ctx->n == 16)
  {
    mw_h_256(ctx, node, stride, height, ix, cnt);
  }
  else
  {
    mw_h_512(ctx, node, stride, height, ix, cnt);
  }
}

/* === T_len: incremental hashing of WOTS+ public keys in up to L lanes */

typedef struct
{
  MW_ALIGN uint32_t m[32 * MW_MAX_L]; /* message block */
  MW_ALIGN uint64_t m512[16 * MW_MAX_L512];
  MW_ALIGN uint32_t s256[8 * MW_MAX_L];
  MW_ALIGN uint64_t s512[8 * MW_MAX_L]; /* L / L512 states */
  uint32_t t[MW_MAX_L]; /* last word; its lower half is not in m yet */
  uint32_t pos;         /* number of words in the message block */
  uint32_t bw;          /* size of the message block in words */
  uint32_t cnt;         /* number of lanes used */
} mw_tl_t;

static void mw_tl_init(const mw_ctx_t *ctx, mw_tl_t *tl, uint32_t kp,
                       uint32_t cnt)
{
  uint32_t i, j;
  uint32_t l = ctx->l;
  uint32_t l512 = ctx->ops->l512;
  uint32_t w[4];

  memset(tl, 0, sizeof(*tl));
  tl->cnt = cnt;
  tl->bw = ctx->n == 16 ? 16 : 32;
  tl->pos = 5;
  for (j = 0; j < cnt; j++)
  {
    mw_adrs(w, ctx->var, ADRS_WOTS_PK, kp + j);
    for (i = 0; i < 4; i++)
    {
      tl->m[i * l + j] = w[i];
    }
  }
  for (i = 0; i < 8; i++)
  {
    mw_fill(tl->s256 + i * l, ctx->iv256[i], l);
    for (j = 0; j < l; j++)
    {
      tl->s512[(j / l512 * 8 + i) * l512 + j % l512] = ctx->iv512[i];
    }
  }
}

static MW_AVX2 void mw_tl_compress(const mw_ctx_t *ctx, mw_tl_t *tl)
{
  uint32_t i, j, k;
  uint32_t l = ctx->l;
  uint32_t l512 = ctx->ops->l512;
  const uint32_t *w;

  tl->pos = 0;
  if (ctx->n == 16)
  {
    ctx->ops->compress256(tl->s256, tl->m);
    return;
  }
  for (k = 0; k < tl->cnt; k += l512)
  {
    w = tl->m + k;
    for (i = 0; i < 16; i++)
    {
      for (j = 0; j < l512; j++)
      {
        tl->m512[i * l512 + j] = ((uint64_t)w[j] << 32) | w[l + j];
      }
      w += 2 * l;
    }
    ctx->ops->compress512(tl->s512 + 8 * k, tl->m512);
  }
}

/* append one hash value in each lane */
static MW_AVX2 void mw_tl_update(const mw_ctx_t *ctx, mw_tl_t *tl,
                                 const uint32_t *x)
{
  uint32_t i, j;
  uint32_t l = ctx->l;
  uint32_t *m;

  for (i = 0; i < ctx->nw; i++)
  {
    m = tl->m + tl->pos * l;
    for (j = 0; j < tl->cnt; j++)
    {
      m[j] = (tl->t[j] << 16) | (x[j] >> 16);
      tl->t[j] = x[j];
    }
    x += l;
    tl->pos++;
    if (tl->pos == tl->bw)
    {
      mw_tl_compress(ctx, tl);
    }
  }
}

/* finalize, given the number of bytes hashed after the block with PK.seed */
static void mw_tl_final(const mw_ctx_t *ctx, mw_tl_t *tl, uint32_t *v,
                        uint32_t stride, uint32_t sz)
{
  uint32_t i, j;
  uint32_t l = ctx->l;
  uint32_t l512 = ctx->ops->l512;

  for (j = 0; j < tl->cnt; j++)
  {
    tl->m[tl->pos * l + j] = (tl->t[j] << 16) | 0x8000;
  }
  tl->pos++;
  mw_fill(tl->m + tl->pos * l, 0, (tl->bw - tl->pos) * l);
  /* the length field has 1/8 of the size of a block */
  if (tl->pos > tl->bw - tl->bw / 8)
  {
    mw_tl_compress(ctx, tl);
    mw_fill(tl->m, 0, tl->bw * l);
  }
  mw_fill(tl->m + (tl->bw - 1) * l, 8 * (4 * tl->bw + sz), l);
  mw_tl_compress(ctx, tl);

  if (ctx->n == 16)
  {
    for (i = 0; i < ctx->nw; i++)
    {
      for (j = 0; j < tl->cnt; j++)
      {
        v[i * stride + j] = tl->s256[i * l + j];
      }
    }
  }
  else
  {
    for (j = 0; j < tl->cnt; j += l512)
    {
      mw_out512(ctx, v + j, stride, tl->s512 + 8 * j,
                mw_min(tl->cnt - j, l512));
    }
  }

  /* FIPS 205, Section 3.1: Destruction of sensitive data. */
  slh_zeroize(tl, sizeof(*tl));
}

/* === Merkle trees */

/* Generate WOTS+ public keys (Algorithm 6) for cnt consecutive key pairs kp, */
/* where cnt divides L. Each lane computes one chain; L / cnt chains of each */
/* key pair are processed at a time. If sig is not NULL, also write a WOTS+ */
/* signature (Algorithm 7) of vm[] with key pair idx, which must be one of */
/* the key pairs. Its components are intermediate values of the chains. */
static void mw_wots_pk_gen(mw_ctx_t *ctx, uint32_t *v, uint32_t stride,
                           uint32_t kp, uint32_t cnt, uint8_t *sig,
                           const uint32_t *vm, uint32_t idx)
{
  MW_ALIGN uint32_t m0[16 * MW_MAX_L];
  mw_tl_t tl;
  uint32_t c, i, j, s, t, end;
  uint32_t l = ctx->l;
  uint32_t len = 2 * ctx->n + 3;
  uint32_t nc = l / cnt;
  const uint32_t w1 = 15;

  /* message block for PRF, without the chain address */
  mw_f_init(ctx, m0, ADRS_WOTS_PRF, 0);
  for (j = 0; j < l; j++)
  {
    m0[2 * l + j] |= (kp + j % cnt) >> 16;
    m0[3 * l + j] = (kp + j % cnt) << 16;
    mw_f_set(ctx, m0 + j, 0, ctx->var->sk_seed);
  }

  mw_tl_init(ctx, &tl, kp, cnt);
  for (c = 0; c < len; c += nc)
  {
    end = mw_min(c + nc, len);

    /* secret values; lanes that are not needed are computed, but not used */
    memcpy(ctx->m, m0, sizeof(m0));
    for (j = 0; j < l; j++)
    {
      ctx->m[4 * l + j] = (c + j / cnt) << 16;
    }
    mw_chain(ctx, 1);
    mw_prf_to_f(ctx, ADRS_WOTS_PRF, ADRS_WOTS_HASH);

    /* hash chains; stop after s steps to get the signature */
    s = 0;
    while (1)
    {
      t = w1;
      for (i = c; i < end && sig != NULL; i++)
      {
        if (vm[i] == s)
        {
          mw_store(sig + i * ctx->n, ctx->st + (i - c) * cnt + (idx - kp), l,
                   ctx->nw);
        }
        else if (vm[i] > s)
        {
          t = mw_min(t, vm[i]);
        }
      }
      if (s == w1)
      {
        break;
      }
      mw_chain(ctx, t - s);
      s = t;
    }

    for (i = c; i < end; i++)
    {
      mw_tl_update(ctx, &tl, ctx->st + (i - c) * cnt);
    }
  }
  mw_tl_final(ctx, &tl, v, stride, 22 + len * ctx->n);

  /* FIPS 205, Section 3.1: Destruction of sensitive data. */
  slh_zeroize(m0, sizeof(m0));
}

/* Generate cnt <= L consecutive leaves of a FORS tree, where m0 is a message */
/* block for PRF. If leaf idx is one of them, write its secret value to sk. */
static MW_AVX2 void mw_fors_leaves(mw_ctx_t *ctx, uint32_t *v, uint32_t stride,
                                   const uint32_t *m0, uint32_t i, uint32_t cnt,
                                   uint8_t *sk, uint32_t idx)
{
  uint32_t j, k;
  uint32_t l = ctx->l;

  memcpy(ctx->m, m0, sizeof(ctx->m));
  for (j = 0; j < l; j++)
  {
    ctx->m[4 * l + j] = (i + j) >> 16;
    ctx->m[5 * l + j] |= (i + j) << 16;
  }
  mw_chain(ctx, 1);
  if (idx - i < cnt)
  {
    mw_store(sk, ctx->st + (idx - i), l, ctx->nw);
  }
  mw_prf_to_f(ctx, ADRS_FORS_PRF, ADRS_FORS_TREE);
  mw_chain(ctx, 1);
  for (k = 0; k < ctx->nw; k++)
  {
    for (j = 0; j < cnt; j++)
    {
      v[k * stride + j] = ctx->st[k * l + j];
    }
  }
}

/* Compute the root, in column 0, from 2**lg nodes with the given height; */
/* i is the index of the first node. If auth is not NULL, also write the */
/* nodes that are in the authentication path of leaf idx. Needs mw_h_init(). */
static MW_AVX2 void mw_root(mw_ctx_t *ctx, uint32_t *v, uint32_t stride,
                            uint32_t lg, uint32_t height, uint32_t i,
                            uint8_t *auth, uint32_t idx)
{
  uint32_t ix[MW_MAX_L];
  uint32_t cnt, j, k, c, s;
  uint32_t l = ctx->l;
  uint32_t nw = ctx->nw;
  uint32_t *x0, *x1;
  const uint32_t *u;

  for (; lg > 0; lg--)
  {
    cnt = UINT32_C(1) << lg;
    s = ((idx >> height) ^ 1) - i;
    if (auth != NULL && s < cnt)
    {
      mw_store(auth + height * ctx->n, v + s, stride, nw);
    }
    height++;
    i >>= 1;
    cnt >>= 1;
    for (j = 0; j < cnt; j += l)
    {
      c = mw_min(cnt - j, l);
      for (k = 0; k < nw; k++)
      {
        x0 = ctx->x + k * l;
        x1 = x0 + nw * l;
        u = v + k * stride + 2 * j;
        for (s = 0; s < c; s++)
        {
          x0[s] = u[2 * s];
          x1[s] = u[2 * s + 1];
        }
      }
      for (s = 0; s < l; s++)
      {
        ix[s] = i + j + s;
      }
      mw_h(ctx, v + j, stride, height, ix, c);
    }
  }
}

/* Compute the node with index i and height z of an XMSS or FORS tree, and */
/* optionally a signature with leaf idx: sx has the WOTS+ signature or FORS */
/* secret value, followed by the authentication path. */
static void mw_node(mw_ctx_t *ctx, uint32_t type, uint8_t *node, uint32_t i,
                    uint32_t z, uint8_t *sx, const uint32_t *vm, uint32_t idx)
{
  MW_ALIGN uint32_t v[MW_MAX_NW * MW_SUB];
  MW_ALIGN uint32_t top[MW_MAX_NW * MW_TOP];
  MW_ALIGN uint32_t m0[16 * MW_MAX_L];
  uint32_t j, k, kp, cnt;
  uint32_t lg = mw_min(z, MW_LG_SUB);
  uint8_t *auth = NULL;

  memset(v, 0, sizeof(v));
  memset(top, 0, sizeof(top));

  /* leaves computed at a time */
  cnt = mw_min(UINT32_C(1) << lg, ctx->l);
  i <<= z;

  if (type == ADRS_TREE)
  {
    kp = 0;
    auth = sx != NULL ? sx + (2 * ctx->n + 3) * ctx->n : NULL;
  }
  else
  {
    kp = adrs_get_key_pair_address(ctx->var);
    auth = sx + ctx->n;
    mw_f_init(ctx, m0, ADRS_FORS_PRF, kp);
    for (j = 0; j < ctx->l; j++)
    {
      mw_f_set(ctx, m0 + j, 0, ctx->var->sk_seed);
    }
  }
  mw_h_init(ctx, type, kp);

  for (j = 0; j < (UINT32_C(1) << (z - lg)); j++)
  {
    for (k = 0; k < (UINT32_C(1) << lg); k += cnt)
    {
      if (type == ADRS_TREE)
      {
        mw_wots_pk_gen(ctx, v + k, MW_SUB, i + k, cnt,
                       idx - (i + k) < cnt ? sx : NULL, vm, idx);
      }
      else
      {
        mw_fors_leaves(ctx, v + k, MW_SUB, m0, i + k, cnt, sx, idx);
      }
    }
    mw_root(ctx, v, MW_SUB, lg, 0, i, auth, idx);
    for (k = 0; k < ctx->nw; k++)
    {
      top[k * MW_TOP + j] = v[k * MW_SUB];
    }
    i += UINT32_C(1) << lg;
  }
  i -= UINT32_C(1) << z;
  mw_root(ctx, top, MW_TOP, z - lg, lg, i >> lg, auth, idx);
  if (node != NULL)
  {
    mw_store(node, top, MW_TOP, ctx->nw);
  }

  /* FIPS 205, Section 3.1: Destruction of sensitive data. */
  slh_zeroize(v, sizeof(v));
  slh_zeroize(top, sizeof(top));
  slh_zeroize(m0, sizeof(m0));
}

void slh_mw_xmss_node(slh_var_t *var, uint8_t *node, uint32_t i, uint32_t z,
                      uint8_t *sx, const uint32_t *vm, uint32_t idx)
{
  mw_ctx_t ctx;

  mw_init(&ctx, var);
  mw_node(&ctx, ADRS_TREE, node, i, z, sx, vm, idx);

  /* FIPS 205, Section 3.1: Destruction of sensitive data. */
  slh_zeroize(&ctx, sizeof(ctx));
}

void slh_mw_fors_sign(slh_var_t *var, uint8_t *sf, const uint32_t *vi)
{
  const slh_param_t *prm = var->prm;
  mw_ctx_t ctx;
  uint32_t i;

  mw_init(&ctx, var);
  for (i = 0; i < prm->k; i++)
  {
    mw_node(&ctx, ADRS_FORS_TREE, NULL, i, prm->a, sf, NULL,
            (i << prm->a) + vi[i]);
    sf += (1 + prm->a) * prm->n;
  }

  /* FIPS 205, Section 3.1: Destruction of sensitive data. */
  slh_zeroize(&ctx, sizeof(ctx));
}

/* === Signature verification */

void slh_mw_wots_chains(slh_var_t *var, uint8_t *tmp, const uint8_t *sig,
                        const uint32_t *vm)
{
  mw_ctx_t ctx;
  uint32_t ord[SLH_MAX_LEN];
  uint32_t chain[MW_MAX_L] = {0}; /* chain computed in each lane, */
  uint32_t left[MW_MAX_L] = {0};  /* and the number of steps left */
  uint32_t c, i, j, l, s;
  uint32_t n = var->prm->n;
  uint32_t len = 2 * n + 3;
  const uint32_t w1 = 15;

  mw_init(&ctx, var);
  l = ctx.l;

  /* sort chains by length; the longest ones are started first */
  c = 0;
  for (s = w1; s > 0; s--)
  {
    for (i = 0; i < len; i++)
    {
      if (w1 - vm[i] == s)
      {
        ord[c++] = i;
      }
    }
  }
  /* nothing to do for the others */
  for (i = 0; i < len; i++)
  {
    if (vm[i] == w1)
    {
      memcpy(tmp + i * n, sig + i * n, n);
    }
  }

  mw_f_init(&ctx, ctx.m, ADRS_WOTS_HASH, adrs_get_key_pair_address(var));
  i = 0;
  while (1)
  {
    /* fill idle lanes, and get the number of steps until one is done */
    s = 0;
    for (j = 0; j < l; j++)
    {
      if (left[j] == 0 && i < c)
      {
        chain[j] = ord[i++];
        left[j] = w1 - vm[chain[j]];
        ctx.m[4 * l + j] = chain[j] << 16;
        mw_f_set(&ctx, ctx.m + j, vm[chain[j]], sig + chain[j] * n);
      }
      if (left[j] > 0 && (s == 0 || left[j] < s))
      {
        s = left[j];
      }
    }
    if (s == 0)
    {
      break;
    }

    mw_chain(&ctx, s);
    for (j = 0; j < l; j++)
    {
      if (left[j] > 0)
      {
        left[j] -= s;
        if (left[j] == 0)
        {
          mw_store(tmp + chain[j] * n, ctx.st + j, l, ctx.nw);
        }
      }
    }
  }

  /* FIPS 205, Section 3.1: Destruction of sensitive data. */
  slh_zeroize(&ctx, sizeof(ctx));
}

void slh_mw_fors_roots(slh_var_t *var, uint8_t *root, const uint8_t *sf,
                       const uint32_t *vi)
{
  const slh_param_t *prm = var->prm;
  mw_ctx_t ctx;
  uint32_t ix[MW_MAX_L] = {0};
  uint32_t i, j, k, l, c, h, kp;
  uint32_t n = prm->n;
  uint32_t sz = (1 + prm->a) * n; /* signature size for one tree */
  uint32_t *x0, *x1;

  mw_init(&ctx, var);
  l = ctx.l;
  kp = adrs_get_key_pair_address(var);
  mw_h_init(&ctx, ADRS_FORS_TREE, kp);

  /* each lane computes the path from a leaf to the root in one tree */
  for (i = 0; i < prm->k; i += l)
  {
    c = mw_min(prm->k - i, l);
    mw_f_init(&ctx, ctx.m, ADRS_FORS_TREE, kp);
    for (j = 0; j < c; j++)
    {
      ix[j] = ((i + j) << prm->a) + vi[i + j];
      ctx.m[4 * l + j] = ix[j] >> 16;
      mw_f_set(&ctx, ctx.m + j, ix[j], sf + (i + j) * sz);
    }
    mw_chain(&ctx, 1);

    for (h = 0; h < prm->a; h++)
    {
      for (j = 0; j < c; j++)
      {
        /* a node with an odd index is the right child */
        x0 = ctx.x + (ix[j] & 1 ? ctx.nw * l : 0) + j;
        x1 = ctx.x + (ix[j] & 1 ? 0 : ctx.nw * l) + j;
        for (k = 0; k < ctx.nw; k++)
        {
          x0[k * l] = ctx.st[k * l + j];
        }
        mw_load(x1, l, sf + (i + j) * sz + (1 + h) * n, ctx.nw);
        ix[j] >>= 1;
      }
      mw_h(&ctx, ctx.st, l, h + 1, ix, c);
    }
    for (j = 0; j < c; j++)
    {
      mw_store(root + (i + j) * n, ctx.st + j, l, ctx.nw);
    }
  }

  /* FIPS 205, Section 3.1: Destruction of sensitive data. */
  slh_zeroize(&ctx, sizeof(ctx));
}

#else

/* ISO C forbids an empty translation unit */
typedef int slh_sha2_mw_unused_t;

#endif

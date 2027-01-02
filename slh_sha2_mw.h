/*
 * Copyright (c) The slhdsa-c project authors
 * SPDX-License-Identifier: Apache-2.0 OR ISC OR MIT
 */

/* === Multi-way hashing for the SHA2 parameter sets of SLH-DSA */

#ifndef _SLH_SHA2_MW_H_
#define _SLH_SHA2_MW_H_

#include "slh_param.h"
#include "slh_x86_cpu.h"

/* SLH_EXPERIMENTAL counts the calls of single-lane compression functions, */
/* and has trees that are too large for the fixed-size buffers used here. */

#if defined(SLH_X86_64_ASM) && !defined(SLH_EXPERIMENTAL)

#define SLH_SHA2_MW

/* Return nonzero if parameter set *prm is instantiated with SHA2. */
/* (Implemented in slh_sha2.c) */
int slh_is_sha2(const slh_param_t *prm);

/* Return nonzero if the functions below can be used: *prm is a SHA2 */
/* parameter set, and the CPU supports a multi-way implementation. */
int slh_mw_available(const slh_param_t *prm);

/* These functions use the layer, tree, and (FORS) key pair address of ADRS. */
/* They leave ADRS unchanged. */

/* Algorithm 9: Compute the node with index i and height z of an XMSS tree. */
/* If sx is not NULL, also write an XMSS signature (Algorithm 10) with leaf */
/* index idx; vm[] has the message and checksum in base w. In this case the */
/* node must be the root of the tree (i = 0, z = hp). */
void slh_mw_xmss_node(slh_var_t *var, uint8_t *node, uint32_t i, uint32_t z,
                      uint8_t *sx, const uint32_t *vm, uint32_t idx);

/* Algorithm 8: From a WOTS+ signature, compute the ends of all hash chains. */
void slh_mw_wots_chains(slh_var_t *var, uint8_t *tmp, const uint8_t *sig,
                        const uint32_t *vm);

/* Algorithm 16: Sign with FORS; vi[] has the message as k indices. */
void slh_mw_fors_sign(slh_var_t *var, uint8_t *sf, const uint32_t *vi);

/* Algorithm 17: From a FORS signature, compute the roots of the k trees. */
void slh_mw_fors_roots(slh_var_t *var, uint8_t *root, const uint8_t *sf,
                       const uint32_t *vi);

#endif

/* _SLH_SHA2_MW_H_ */
#endif

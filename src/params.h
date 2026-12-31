/* Copyright (c) 2026 Mounir R'Quiba. MIT license, see LICENSE. https://bitcoin2050.org */

/*
 * The parameters of BIP 363 and the constants derived from them.
 *
 * Section names refer to SHRINCS/shrincs-bip@dfc4508 SHRINCS.md (version 0.2.0): "Stateful
 * Parameters", "Stateless Parameters" and "Derived Constants". Each derived constant is
 * computed with the formula of the BIP, and a compile-time assertion checks it against the
 * value the BIP prints, so that a typo in a formula or in a value fails the build.
 */
#ifndef SHRINCS_PARAMS_H
#define SHRINCS_PARAMS_H

#include <stdint.h>

/* A compile-time assertion in C99: an array of negative size does not compile. */
#define SHRINCS_STATIC_ASSERT(condition, name) typedef char shrincs_static_assert_##name[(condition) ? 1 : -1]

/* ceildiv(a, b) of the BIP ("Utilities"). */
#define SHRINCS_CEILDIV(dividend, divisor) (((dividend) + (divisor) - 1u) / (divisor))

/* Bytes of every tweakable-hash and pseudorandom-function output: n of FIPS 205 (16, NIST
 * security category 1). */
#define SHRINCS_HASH_SIZE_BYTES 16u
/* Bytes of a SHA-256 digest and of a block (FIPS 180-4, section 1). */
#define SHRINCS_SHA256_DIGEST_SIZE_BYTES 32u
#define SHRINCS_SHA256_BLOCK_SIZE_BYTES 64u
/* Bytes of an address, ADRS: the 22-byte compressed form of FIPS 205. */
#define SHRINCS_ADDRESS_SIZE_BYTES 22u

/* ---- Stateful parameters ("Stateful Parameters"). */
#define SHRINCS_WOTS_C_CHAIN_BITS 4u
#define SHRINCS_WOTS_C_CHAIN_COUNT 32u
/* The height of the FXMSS root, and the indicator byte of a stateless signature. */
#define SHRINCS_FXMSS_HEIGHT 255u
#define SHRINCS_BXMSS_MAX_DEPTH 32u
#define SHRINCS_FXMSS_INDEX_BITS 32u

/* ---- Stateless parameters ("Stateless Parameters"; FIPS 205 names in comments). */
#define SHRINCS_WOTS_TW_CHAIN_BITS 4u /* lg_w */
#define SHRINCS_SPHX_LAYER_COUNT 5u   /* d */
#define SHRINCS_SPHX_XMSS_HEIGHT 9u   /* h' */
#define SHRINCS_SPHX_FORS_HEIGHT 13u  /* a */
#define SHRINCS_SPHX_FORS_COUNT 10u   /* k */

/* ---- Derived stateful constants. */
#define SHRINCS_WOTS_C_CHAIN_LAST_INDEX ((1u << SHRINCS_WOTS_C_CHAIN_BITS) - 1u)
#define SHRINCS_WOTS_C_CHAINS_SIZE_BYTES (SHRINCS_WOTS_C_CHAIN_COUNT * SHRINCS_HASH_SIZE_BYTES)
/* WOTS_C_CONSTANT_SUM = ceildiv((COUNT - 1)(2^BITS - 1) + 2^BITS - 2^(BITS*COUNT - 128), 2). */
#define SHRINCS_WOTS_C_PADDING_BITS (SHRINCS_WOTS_C_CHAIN_BITS * SHRINCS_WOTS_C_CHAIN_COUNT - 128u)
#define SHRINCS_WOTS_C_CONSTANT_SUM                                                                                    \
    SHRINCS_CEILDIV((SHRINCS_WOTS_C_CHAIN_COUNT - 1u) * ((1u << SHRINCS_WOTS_C_CHAIN_BITS) - 1u) +                     \
                        (1u << SHRINCS_WOTS_C_CHAIN_BITS) - (1u << SHRINCS_WOTS_C_PADDING_BITS),                       \
                    2u)
/* Bytes of the grinding counter at the start of a WOTS+C signature. */
#define SHRINCS_WOTS_C_COUNTER_SIZE_BYTES 2u
#define SHRINCS_WOTS_C_SIGNATURE_SIZE_BYTES (SHRINCS_WOTS_C_COUNTER_SIZE_BYTES + SHRINCS_WOTS_C_CHAINS_SIZE_BYTES)
#define SHRINCS_FXMSS_SIGNATURE_SIZE_MIN_BYTES (SHRINCS_WOTS_C_SIGNATURE_SIZE_BYTES + SHRINCS_HASH_SIZE_BYTES)
#define SHRINCS_FXMSS_SIGNATURE_SIZE_MAX_BYTES                                                                         \
    (SHRINCS_WOTS_C_SIGNATURE_SIZE_BYTES + SHRINCS_HASH_SIZE_BYTES * SHRINCS_FXMSS_HEIGHT)
#define SHRINCS_INDICATOR_SIZE_BYTES 1u
#define SHRINCS_RANDOMIZER_SIZE_BYTES SHRINCS_HASH_SIZE_BYTES
/* Bytes of the leaf index in a stateful signature: ceildiv(min(leaf_depth, FXMSS_INDEX_BITS), 8). The
 * writer, the reader and the sizes below all take the width from here. */
#define SHRINCS_LEAF_INDEX_SIZE_BYTES(leaf_depth)                                                                      \
    SHRINCS_CEILDIV((leaf_depth) < SHRINCS_FXMSS_INDEX_BITS ? (leaf_depth) : SHRINCS_FXMSS_INDEX_BITS, 8u)
#define SHRINCS_MAX_LEAF_INDEX_SIZE_BYTES SHRINCS_LEAF_INDEX_SIZE_BYTES(SHRINCS_FXMSS_HEIGHT)
#define SHRINCS_SF_SIGNATURE_SIZE_MIN_BYTES                                                                            \
    (SHRINCS_INDICATOR_SIZE_BYTES + SHRINCS_RANDOMIZER_SIZE_BYTES + SHRINCS_LEAF_INDEX_SIZE_BYTES(1u) +                \
     SHRINCS_FXMSS_SIGNATURE_SIZE_MIN_BYTES)
#define SHRINCS_SF_SIGNATURE_SIZE_MAX_BYTES                                                                            \
    (SHRINCS_INDICATOR_SIZE_BYTES + SHRINCS_RANDOMIZER_SIZE_BYTES + SHRINCS_MAX_LEAF_INDEX_SIZE_BYTES +                \
     SHRINCS_FXMSS_SIGNATURE_SIZE_MAX_BYTES)

/* ---- Derived stateless constants. */
#define SHRINCS_WOTS_TW_CHAIN_LAST_INDEX ((1u << SHRINCS_WOTS_TW_CHAIN_BITS) - 1u)
#define SHRINCS_WOTS_TW_CHAIN_COUNT1 SHRINCS_CEILDIV(128u, SHRINCS_WOTS_TW_CHAIN_BITS) /* len1 */
#define SHRINCS_WOTS_TW_CHECKSUM_MAX (SHRINCS_WOTS_TW_CHAIN_COUNT1 * SHRINCS_WOTS_TW_CHAIN_LAST_INDEX)
/* len2: the bits of the largest checksum (480 has 9) over the chain bits, rounded up. */
#define SHRINCS_WOTS_TW_CHECKSUM_BITS 9u
#define SHRINCS_WOTS_TW_CHAIN_COUNT2 SHRINCS_CEILDIV(SHRINCS_WOTS_TW_CHECKSUM_BITS, SHRINCS_WOTS_TW_CHAIN_BITS)
#define SHRINCS_WOTS_TW_CHAIN_COUNT (SHRINCS_WOTS_TW_CHAIN_COUNT1 + SHRINCS_WOTS_TW_CHAIN_COUNT2)
#define SHRINCS_WOTS_TW_CHAINS_SIZE_BYTES (SHRINCS_WOTS_TW_CHAIN_COUNT * SHRINCS_HASH_SIZE_BYTES)
#define SHRINCS_SPHX_XMSS_SIGNATURE_SIZE_BYTES                                                                         \
    (SHRINCS_WOTS_TW_CHAINS_SIZE_BYTES + SHRINCS_HASH_SIZE_BYTES * SHRINCS_SPHX_XMSS_HEIGHT)
#define SHRINCS_HYPERTREE_SIGNATURE_SIZE_BYTES (SHRINCS_SPHX_LAYER_COUNT * SHRINCS_SPHX_XMSS_SIGNATURE_SIZE_BYTES)
#define SHRINCS_FORS_DIGEST_SIZE_BYTES SHRINCS_CEILDIV(SHRINCS_SPHX_FORS_COUNT *SHRINCS_SPHX_FORS_HEIGHT, 8u)
#define SHRINCS_FORS_TREE_SIGNATURE_SIZE_BYTES (SHRINCS_HASH_SIZE_BYTES * (SHRINCS_SPHX_FORS_HEIGHT + 1u))
#define SHRINCS_FORS_SIGNATURE_SIZE_BYTES (SHRINCS_SPHX_FORS_COUNT * SHRINCS_FORS_TREE_SIGNATURE_SIZE_BYTES)
#define SHRINCS_SPHX_SIGNATURE_SIZE_BYTES                                                                              \
    (SHRINCS_RANDOMIZER_SIZE_BYTES + SHRINCS_FORS_SIGNATURE_SIZE_BYTES + SHRINCS_HYPERTREE_SIGNATURE_SIZE_BYTES)
#define SHRINCS_SL_SIGNATURE_SIZE_BYTES (SHRINCS_INDICATOR_SIZE_BYTES + SHRINCS_SPHX_SIGNATURE_SIZE_BYTES)
#define SHRINCS_SPHX_TREE_INDEX_BITS (SHRINCS_SPHX_XMSS_HEIGHT * (SHRINCS_SPHX_LAYER_COUNT - 1u))
#define SHRINCS_SPHX_DIGEST_TREE_INDEX_SIZE_BYTES SHRINCS_CEILDIV(SHRINCS_SPHX_TREE_INDEX_BITS, 8u)
#define SHRINCS_SPHX_DIGEST_LEAF_INDEX_SIZE_BYTES SHRINCS_CEILDIV(SHRINCS_SPHX_XMSS_HEIGHT, 8u)
#define SHRINCS_SPHX_DIGEST_PREFIX_SIZE_BYTES                                                                          \
    (SHRINCS_FORS_DIGEST_SIZE_BYTES + SHRINCS_SPHX_DIGEST_TREE_INDEX_SIZE_BYTES +                                      \
     SHRINCS_SPHX_DIGEST_LEAF_INDEX_SIZE_BYTES)

/* ---- Keys, contexts and messages ("SHRINCS Keys", "Contexts", "Maximum Message Length"). */
#define SHRINCS_PUBLIC_KEY_SIZE_BYTES (3u * SHRINCS_HASH_SIZE_BYTES)
#define SHRINCS_SECRET_KEY_SIZE_BYTES (5u * SHRINCS_HASH_SIZE_BYTES + 2u)
#define SHRINCS_SEED_SIZE_BYTES (3u * SHRINCS_HASH_SIZE_BYTES)
#define SHRINCS_MAX_CONTEXT_SIZE_BYTES 255u
#define SHRINCS_MAX_MESSAGE_SIZE_BYTES ((UINT64_C(1) << 61) - 384u)

/* The values the BIP prints next to each formula ("Derived Constants"). */
SHRINCS_STATIC_ASSERT(SHRINCS_WOTS_C_CHAINS_SIZE_BYTES == 512u, wots_c_chains_size);
SHRINCS_STATIC_ASSERT(SHRINCS_WOTS_C_CONSTANT_SUM == 240u, wots_c_constant_sum);
SHRINCS_STATIC_ASSERT(SHRINCS_FXMSS_SIGNATURE_SIZE_MIN_BYTES == 530u, fxmss_signature_size_min);
SHRINCS_STATIC_ASSERT(SHRINCS_FXMSS_SIGNATURE_SIZE_MAX_BYTES == 4594u, fxmss_signature_size_max);
SHRINCS_STATIC_ASSERT(SHRINCS_SF_SIGNATURE_SIZE_MIN_BYTES == 548u, sf_signature_size_min);
SHRINCS_STATIC_ASSERT(SHRINCS_SF_SIGNATURE_SIZE_MAX_BYTES == 4615u, sf_signature_size_max);
SHRINCS_STATIC_ASSERT(SHRINCS_WOTS_TW_CHAIN_COUNT1 == 32u, wots_tw_chain_count1);
SHRINCS_STATIC_ASSERT(SHRINCS_WOTS_TW_CHECKSUM_MAX == 480u, wots_tw_checksum_max);
SHRINCS_STATIC_ASSERT((SHRINCS_WOTS_TW_CHECKSUM_MAX >> (SHRINCS_WOTS_TW_CHECKSUM_BITS - 1u)) == 1u,
                      wots_tw_checksum_bits);
SHRINCS_STATIC_ASSERT(SHRINCS_WOTS_TW_CHAIN_COUNT2 == 3u, wots_tw_chain_count2);
SHRINCS_STATIC_ASSERT(SHRINCS_WOTS_TW_CHAIN_COUNT == 35u, wots_tw_chain_count);
SHRINCS_STATIC_ASSERT(SHRINCS_WOTS_TW_CHAINS_SIZE_BYTES == 560u, wots_tw_chains_size);
SHRINCS_STATIC_ASSERT(SHRINCS_SPHX_XMSS_SIGNATURE_SIZE_BYTES == 704u, sphx_xmss_signature_size);
SHRINCS_STATIC_ASSERT(SHRINCS_HYPERTREE_SIGNATURE_SIZE_BYTES == 3520u, hypertree_signature_size);
SHRINCS_STATIC_ASSERT(SHRINCS_FORS_DIGEST_SIZE_BYTES == 17u, fors_digest_size);
SHRINCS_STATIC_ASSERT(SHRINCS_FORS_SIGNATURE_SIZE_BYTES == 2240u, fors_signature_size);
SHRINCS_STATIC_ASSERT(SHRINCS_SPHX_SIGNATURE_SIZE_BYTES == 5776u, sphx_signature_size);
SHRINCS_STATIC_ASSERT(SHRINCS_SL_SIGNATURE_SIZE_BYTES == 5777u, sl_signature_size);
SHRINCS_STATIC_ASSERT(SHRINCS_SPHX_TREE_INDEX_BITS == 36u, sphx_tree_index_bits);
SHRINCS_STATIC_ASSERT(SHRINCS_SPHX_DIGEST_TREE_INDEX_SIZE_BYTES == 5u, sphx_digest_tree_index_size);
SHRINCS_STATIC_ASSERT(SHRINCS_SPHX_DIGEST_LEAF_INDEX_SIZE_BYTES == 2u, sphx_digest_leaf_index_size);
SHRINCS_STATIC_ASSERT(SHRINCS_SPHX_DIGEST_PREFIX_SIZE_BYTES == 24u, sphx_digest_prefix_size);
SHRINCS_STATIC_ASSERT(SHRINCS_SECRET_KEY_SIZE_BYTES == 82u, secret_key_size);
/* The two signature shapes stay distinguishable by length ("Stateful Constants"). */
SHRINCS_STATIC_ASSERT(SHRINCS_SF_SIGNATURE_SIZE_MAX_BYTES < SHRINCS_SL_SIGNATURE_SIZE_BYTES, shapes_distinct);
/* The SLH-DSA digest prefix fits in one SHA-256 output (H_msg_sl, footnote on MGF1). */
SHRINCS_STATIC_ASSERT(SHRINCS_SPHX_DIGEST_PREFIX_SIZE_BYTES <= SHRINCS_SHA256_DIGEST_SIZE_BYTES, prefix_fits);

#endif

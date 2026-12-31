/* Copyright (c) 2026 Mounir R'Quiba. MIT license, see LICENSE. https://bitcoin2050.org */

/*
 * The signer's side of WOTS-TW and WOTS+C: public keys (wots_tw_pubkey_gen,
 * wots_c_pubkey_gen) and signatures (wots_tw_sign, wots_c_sign), for up to four keys at once.
 * The engine chooses which chains it walks side by side (chains.h).
 *
 * The secret preimages and every chain value below a signed index are secrets: the buffers
 * that held them are wiped before returning.
 */
#ifndef SHRINCS_WOTS_KEYS_H
#define SHRINCS_WOTS_KEYS_H

#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include "wipe.h"
#include "address.h"
#include "chains.h"
#include "params.h"
#include "tweakable.h"

/* Which scheme a WOTS key belongs to. */
typedef enum shrincs_wots_key_kind {
    /* A WOTS-TW key of the hypertree: its XMSS tree and leaf. */
    SHRINCS_WOTS_HYPERTREE_LEAF,
    /* A WOTS+C leaf of the FXMSS tree, bound to the tree structure by its PRF. */
    SHRINCS_WOTS_FXMSS_LEAF
} shrincs_wots_key_kind;

/* The position of one WOTS key. */
typedef struct shrincs_wots_key {
    shrincs_wots_key_kind kind;
    /* The XMSS tree (hypertree leaf) or the FXMSS leaf's height and index. */
    shrincs_address_prefix prefix;
    /* The key pair index in its XMSS tree (hypertree leaf only). */
    uint32_t keypair_index;
    /* The FXMSS structure bytes the WOTS+C PRF binds (FXMSS leaf only). */
    unsigned char structure[2];
} shrincs_wots_key;

static shrincs_wots_key shrincs_hypertree_leaf_key(shrincs_address_prefix tree, uint32_t keypair_index) {
    shrincs_wots_key key;
    key.kind = SHRINCS_WOTS_HYPERTREE_LEAF;
    key.prefix = tree;
    key.keypair_index = keypair_index;
    key.structure[0] = 0;
    key.structure[1] = 0;
    return key;
}

static shrincs_wots_key shrincs_fxmss_leaf_key(shrincs_address_prefix leaf, const unsigned char structure[2]) {
    shrincs_wots_key key;
    key.kind = SHRINCS_WOTS_FXMSS_LEAF;
    key.prefix = leaf;
    key.keypair_index = 0;
    key.structure[0] = structure[0];
    key.structure[1] = structure[1];
    return key;
}

/* Chains of the key: 35 (WOTS-TW) or 32 (WOTS+C). */
static size_t shrincs_wots_chain_count(const shrincs_wots_key *key) {
    if (key->kind == SHRINCS_WOTS_HYPERTREE_LEAF) {
        return SHRINCS_WOTS_TW_CHAIN_COUNT;
    }
    return SHRINCS_WOTS_C_CHAIN_COUNT;
}

/* WotsTwPrf or WotsCPrf, chain 0. */
static shrincs_address shrincs_wots_prf_address(const shrincs_wots_key *key) {
    if (key->kind == SHRINCS_WOTS_HYPERTREE_LEAF) {
        return shrincs_address_wots_tw_prf(key->prefix, key->keypair_index, 0);
    }
    return shrincs_address_wots_c_prf(key->prefix, key->structure, 0);
}

/* WotsTwHash or WotsCHash, chain 0. */
static shrincs_address shrincs_wots_hash_address(const shrincs_wots_key *key) {
    if (key->kind == SHRINCS_WOTS_HYPERTREE_LEAF) {
        return shrincs_address_wots_tw_hash(key->prefix, key->keypair_index, 0);
    }
    return shrincs_address_wots_c_hash(key->prefix, 0);
}

/* WotsTwPk or WotsCPk. */
static shrincs_address shrincs_wots_public_key_address(const shrincs_wots_key *key) {
    if (key->kind == SHRINCS_WOTS_HYPERTREE_LEAF) {
        return shrincs_address_wots_tw_public_key(key->prefix, key->keypair_index);
    }
    return shrincs_address_wots_c_public_key(key->prefix);
}

#if SHRINCS_HAS_INSTRUCTION_ENGINE
/* The three addresses of a key, for the engine on instructions. */
static shrincs_key_addresses shrincs_wots_key_addresses(const shrincs_wots_key *key) {
    shrincs_key_addresses addresses = {shrincs_wots_prf_address(key), shrincs_wots_hash_address(key),
                                       shrincs_wots_public_key_address(key)};
    return addresses;
}
#endif

/* PRF(pk_seed, sk_seed, ADRS) for every chain of every key: the secret preimages. */
static void shrincs_secret_preimages(shrincs_tweakable_hash *hashes,
                                     const unsigned char secret_seed[SHRINCS_HASH_SIZE_BYTES],
                                     const shrincs_wots_key *keys, size_t key_count, shrincs_hash_value *preimages) {
    shrincs_block blocks[SHRINCS_MAX_WALKED_CHAINS];
    size_t block_count = 0;
    for (size_t key = 0; key < key_count; key++) {
        shrincs_address prf_address = shrincs_wots_prf_address(&keys[key]);
        size_t chain_count = shrincs_wots_chain_count(&keys[key]);
        for (size_t chain = 0; chain < chain_count; chain++) {
            shrincs_address chain_address = shrincs_address_with_chain_index(prf_address, (uint32_t)chain);
            shrincs_f_block(&blocks[block_count], &chain_address, secret_seed);
            block_count++;
        }
    }
    shrincs_hash_blocks_of(hashes, blocks, block_count, preimages, SHRINCS_SECRET_VALUES);
    shrincs_wipe_bytes(blocks, block_count * sizeof(shrincs_block));
}

/* Walks the chains of `keys` from index 0 for `step_counts` steps, secrets wiped. */
static void shrincs_walk_keys(shrincs_tweakable_hash *hashes, const shrincs_wots_key *keys, size_t key_count,
                              const uint8_t *step_counts, size_t chain_total, shrincs_hash_value *values) {
    static const uint8_t zero_start_indexes[SHRINCS_MAX_WALKED_CHAINS] = {0};
    shrincs_address key_addresses[SHRINCS_MAX_LANES];
    for (size_t key = 0; key < key_count; key++) {
        key_addresses[key] = shrincs_wots_hash_address(&keys[key]);
    }
    shrincs_chain_walk walk = {key_addresses,      shrincs_wots_chain_count(&keys[0]),
                               zero_start_indexes, step_counts,
                               chain_total,        SHRINCS_SECRET_VALUES};
    shrincs_walk_chains(hashes, &walk, values);
}

/* The public keys of up to four keys of one scheme, in order. */
static void shrincs_wots_public_keys(shrincs_tweakable_hash *hashes,
                                     const unsigned char secret_seed[SHRINCS_HASH_SIZE_BYTES],
                                     const shrincs_wots_key *keys, size_t key_count, shrincs_hash_value *public_keys) {
    if (key_count == 0) {
        return;
    }
    size_t chains_per_key = shrincs_wots_chain_count(&keys[0]);
#if SHRINCS_HAS_INSTRUCTION_ENGINE
    if (shrincs_runs_side_by_side(hashes)) {
        shrincs_key_addresses addresses_per_key[SHRINCS_MAX_LANES];
        for (size_t key = 0; key < key_count; key++) {
            addresses_per_key[key] = shrincs_wots_key_addresses(&keys[key]);
        }
        hashes->hashing.compressions += SHRINCS_SIDE_BY_SIDE(hashes, public_keys)(
            &hashes->seeded_state, secret_seed, addresses_per_key, key_count, chains_per_key, public_keys);
        return;
    }
#endif
    size_t chain_total = key_count * chains_per_key;
    uint8_t full_walks[SHRINCS_MAX_WALKED_CHAINS];
    for (size_t chain = 0; chain < chain_total; chain++) {
        full_walks[chain] = SHRINCS_WOTS_TW_CHAIN_LAST_INDEX;
    }
    shrincs_hash_value values[SHRINCS_MAX_WALKED_CHAINS];
    shrincs_secret_preimages(hashes, secret_seed, keys, key_count, values);
    shrincs_walk_keys(hashes, keys, key_count, full_walks, chain_total, values);
    shrincs_address addresses[SHRINCS_MAX_LANES];
    const unsigned char *tips_per_key[SHRINCS_MAX_LANES];
    for (size_t key = 0; key < key_count; key++) {
        addresses[key] = shrincs_wots_public_key_address(&keys[key]);
        tips_per_key[key] = values[key * chains_per_key].bytes;
    }
    shrincs_t_many(hashes, addresses, tips_per_key, chains_per_key * SHRINCS_HASH_SIZE_BYTES, key_count, public_keys);
}

/* The chain values of one key at `indexes`: the WOTS signature's values. */
static void shrincs_wots_sign_chains(shrincs_tweakable_hash *hashes,
                                     const unsigned char secret_seed[SHRINCS_HASH_SIZE_BYTES],
                                     const shrincs_wots_key *key, const uint8_t *indexes,
                                     shrincs_hash_value *signature_values) {
    size_t chain_count = shrincs_wots_chain_count(key);
#if SHRINCS_HAS_INSTRUCTION_ENGINE
    if (shrincs_runs_side_by_side(hashes)) {
        shrincs_key_addresses addresses = shrincs_wots_key_addresses(key);
        hashes->hashing.compressions += SHRINCS_SIDE_BY_SIDE(hashes, signature_values)(
            &hashes->seeded_state, secret_seed, &addresses, indexes, chain_count, signature_values);
        return;
    }
#endif
    shrincs_secret_preimages(hashes, secret_seed, key, 1u, signature_values);
    shrincs_walk_keys(hashes, key, 1u, indexes, chain_count, signature_values);
}

#endif

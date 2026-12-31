/* Copyright (c) 2026 Mounir R'Quiba. MIT license, see LICENSE. https://bitcoin2050.org */

/*
 * The verifier's side of the two Winternitz one-time signatures: WOTS-TW on the stateless
 * path (FIPS 205, Algorithm 8) and WOTS+C on the stateful path (BIP 363, "WOTS+C").
 */
#ifndef SHRINCS_WOTS_H
#define SHRINCS_WOTS_H

#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include "address.h"
#include "chains.h"
#include "indexes.h"
#include "params.h"
#include "tweakable.h"

/* The steps from each start index to the last index of its chain. Start indexes come from
 * 4-bit values: never above the last index. */
static void shrincs_remaining_steps(uint8_t *step_counts, const uint8_t *start_indexes, size_t chain_count,
                                    unsigned last_index) {
    for (size_t i = 0; i < chain_count; i++) {
        step_counts[i] = (uint8_t)(last_index - start_indexes[i]);
    }
}

/* wots_tw_pubkey_from_sig: the WOTS-TW public key a signature on `message` implies, for the
 * key pair `keypair_index` of the XMSS tree at `tree`. */
static void shrincs_wots_tw_public_key_in_tree(shrincs_tweakable_hash *hashes,
                                               unsigned char public_key[SHRINCS_HASH_SIZE_BYTES],
                                               const unsigned char *chain_values,
                                               const unsigned char message[SHRINCS_HASH_SIZE_BYTES],
                                               const shrincs_address_prefix *tree, uint32_t keypair_index) {
    uint8_t start_indexes[SHRINCS_WOTS_TW_CHAIN_COUNT];
    shrincs_wots_tw_message_to_indexes(start_indexes, message);
#if SHRINCS_HAS_INSTRUCTION_ENGINE
    if (shrincs_runs_side_by_side(hashes)) {
        shrincs_address chains = shrincs_address_wots_tw_hash(*tree, keypair_index, 0);
        shrincs_address tips = shrincs_address_wots_tw_public_key(*tree, keypair_index);
        hashes->hashing.compressions += SHRINCS_SIDE_BY_SIDE(hashes, public_key_from_signature)(
            &hashes->seeded_state, &chains, &tips, start_indexes, chain_values, SHRINCS_WOTS_TW_CHAIN_COUNT,
            public_key);
        return;
    }
#endif
    uint8_t step_counts[SHRINCS_WOTS_TW_CHAIN_COUNT];
    shrincs_remaining_steps(step_counts, start_indexes, SHRINCS_WOTS_TW_CHAIN_COUNT, SHRINCS_WOTS_TW_CHAIN_LAST_INDEX);
    shrincs_address key_address;
    shrincs_address_write_wots_tw_hash(&key_address, tree, keypair_index, 0);
    shrincs_chain_walk walk = {&key_address, SHRINCS_WOTS_TW_CHAIN_COUNT, start_indexes,
                               step_counts,  SHRINCS_WOTS_TW_CHAIN_COUNT, SHRINCS_PUBLIC_VALUES};
    shrincs_hash_value chain_tips[SHRINCS_WOTS_TW_CHAIN_COUNT];
    memcpy(chain_tips, chain_values, SHRINCS_WOTS_TW_CHAINS_SIZE_BYTES);
    shrincs_walk_chains(hashes, &walk, chain_tips);
    shrincs_address public_key_address;
    shrincs_address_write_wots_tw_public_key(&public_key_address, tree, keypair_index);
    shrincs_compress_values(hashes, public_key, &public_key_address, chain_tips[0].bytes,
                            SHRINCS_WOTS_TW_CHAINS_SIZE_BYTES);
}

/* The same, the tree given by value: for the signer. */
static void shrincs_wots_tw_public_key_from_signature(shrincs_tweakable_hash *hashes,
                                                      unsigned char public_key[SHRINCS_HASH_SIZE_BYTES],
                                                      const unsigned char *chain_values,
                                                      const unsigned char message[SHRINCS_HASH_SIZE_BYTES],
                                                      shrincs_address_prefix tree, uint32_t keypair_index) {
    shrincs_wots_tw_public_key_in_tree(hashes, public_key, chain_values, message, &tree, keypair_index);
}

/*
 * wots_c_pubkey_from_sig: the WOTS+C public key a signature on `message_digest` implies.
 * Returns 0 when the grinding hash of `counter` does not reach the constant sum (the
 * counter is refused), 1 otherwise.
 */
static int shrincs_wots_c_public_key_from_signature(
    shrincs_tweakable_hash *hashes, unsigned char public_key[SHRINCS_HASH_SIZE_BYTES], uint16_t counter,
    const unsigned char *chain_values, const unsigned char message_digest[SHRINCS_SHA256_DIGEST_SIZE_BYTES],
    const shrincs_address_prefix *leaf) {
    shrincs_address grind_address;
    shrincs_address_write_wots_c_grind(&grind_address, leaf);
    unsigned char grind_hash[SHRINCS_HASH_SIZE_BYTES];
    shrincs_grind_hash(hashes, grind_hash, &grind_address, message_digest, counter);
    uint8_t start_indexes[SHRINCS_WOTS_C_CHAIN_COUNT];
    if (!shrincs_wots_c_constant_sum_indexes(start_indexes, grind_hash)) {
        return 0;
    }
#if SHRINCS_HAS_INSTRUCTION_ENGINE
    if (shrincs_runs_side_by_side(hashes)) {
        shrincs_address chains = shrincs_address_wots_c_hash(*leaf, 0);
        shrincs_address tips = shrincs_address_wots_c_public_key(*leaf);
        hashes->hashing.compressions += SHRINCS_SIDE_BY_SIDE(hashes, public_key_from_signature)(
            &hashes->seeded_state, &chains, &tips, start_indexes, chain_values, SHRINCS_WOTS_C_CHAIN_COUNT, public_key);
        return 1;
    }
#endif
    uint8_t step_counts[SHRINCS_WOTS_C_CHAIN_COUNT];
    shrincs_remaining_steps(step_counts, start_indexes, SHRINCS_WOTS_C_CHAIN_COUNT, SHRINCS_WOTS_C_CHAIN_LAST_INDEX);
    shrincs_address key_address;
    shrincs_address_write_wots_c_hash(&key_address, leaf, 0);
    shrincs_chain_walk walk = {&key_address, SHRINCS_WOTS_C_CHAIN_COUNT, start_indexes,
                               step_counts,  SHRINCS_WOTS_C_CHAIN_COUNT, SHRINCS_PUBLIC_VALUES};
    shrincs_hash_value chain_tips[SHRINCS_WOTS_C_CHAIN_COUNT];
    memcpy(chain_tips, chain_values, SHRINCS_WOTS_C_CHAINS_SIZE_BYTES);
    shrincs_walk_chains(hashes, &walk, chain_tips);
    shrincs_address public_key_address;
    shrincs_address_write_wots_c_public_key(&public_key_address, leaf);
    shrincs_compress_values(hashes, public_key, &public_key_address, chain_tips[0].bytes,
                            SHRINCS_WOTS_C_CHAINS_SIZE_BYTES);
    return 1;
}

#endif

/* Copyright (c) 2026 Mounir R'Quiba. MIT license, see LICENSE. https://bitcoin2050.org */

/*
 * One layer of the hypertree signed from nothing: its tree, then the signature. The library computes the trees of
 * every layer before it signs with any of them; a test that follows a fault from one layer to the next needs them
 * one by one.
 */
#ifndef TEST_SHRINCS_WHOLE_LAYER_H
#define TEST_SHRINCS_WHOLE_LAYER_H

#include <stdint.h>

#include "test_support.h"

/* xmss_sign, written to the signature, then the root it implies (xmss_pubkey_from_sig). */
static void shrincs_write_xmss_signature(shrincs_tweakable_hash *hashes, unsigned char root[SHRINCS_HASH_SIZE_BYTES],
                                         const unsigned char *secret_seed,
                                         const unsigned char message[SHRINCS_HASH_SIZE_BYTES],
                                         shrincs_address_prefix tree, uint32_t keypair_index,
                                         shrincs_signature_writer *signature) {
    shrincs_layer_leaf leaf = {tree, keypair_index};
    shrincs_leaf_source leaves = shrincs_layer_leaves(secret_seed, tree);
    shrincs_layer_tree computed;
    shrincs_followed_leaf followed = {keypair_index, computed.path.nodes};
    shrincs_subtree whole_tree = {SHRINCS_SPHX_XMSS_HEIGHT, 0};
    shrincs_hash_value nodes[SHRINCS_WOTS_CHUNK_LEAVES];
    shrincs_chunk_room room = {nodes, SHRINCS_WOTS_CHUNK_HEIGHT};
    shrincs_subtree_root(hashes, &leaves, computed.root.bytes, whole_tree, &followed, room);
    (void)shrincs_write_layer(hashes, secret_seed, &leaf, &computed, message, signature);
    memcpy(root, computed.root.bytes, SHRINCS_HASH_SIZE_BYTES);
}

#endif

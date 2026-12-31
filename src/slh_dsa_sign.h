/* Copyright (c) 2026 Mounir R'Quiba. MIT license, see LICENSE. https://bitcoin2050.org */

/*
 * The stateless path of the signer: fors_sign, xmss_sign and hypertree_sign (FIPS 205,
 * Algorithms 16, 10 and 12), written straight into the signature from the trees computed before
 * (stateless_trees.h).
 *
 * Each part is held to the root of its tree, as a verifier climbs to it: a wrong node anywhere on the way is seen
 * before the signature is given.
 */
#ifndef SHRINCS_SLH_DSA_SIGN_H
#define SHRINCS_SLH_DSA_SIGN_H

#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include "address.h"
#include "engine.h"
#include "indexes.h"
#include "message_digest.h"
#include "params.h"
#include "signature_writer.h"
#include "stateless_trees.h"
#include "trees.h"
#include "tweakable.h"
#include "wots.h"
#include "wots_keys.h"

static int shrincs_same_value(const unsigned char first[SHRINCS_HASH_SIZE_BYTES],
                              const unsigned char second[SHRINCS_HASH_SIZE_BYTES]) {
    return memcmp(first, second, SHRINCS_HASH_SIZE_BYTES) == 0;
}

/* fors_sign: the values of the ten trees, then the FORS public key, which the first layer signs. Returns 0 when the
 * values do not lead to the roots of the trees. */
static int shrincs_write_fors(shrincs_tweakable_hash *hashes, const shrincs_stateless_digest_fields *fields,
                              const shrincs_stateless_trees *trees, shrincs_signature_writer *signature,
                              unsigned char fors_public_key[SHRINCS_HASH_SIZE_BYTES]) {
    shrincs_layer_leaf bottom = shrincs_leaf_of_layer(fields, 0);
    shrincs_hash_value roots[SHRINCS_SPHX_FORS_COUNT];
    shrincs_fors_tree_signature views[SHRINCS_SPHX_FORS_COUNT];
    for (size_t i = 0; i < SHRINCS_SPHX_FORS_COUNT; i++) {
        const shrincs_fors_tree *tree = &trees->fors[i];
        shrincs_writer_append(signature, tree->values[0].bytes, SHRINCS_FORS_TREE_SIGNATURE_SIZE_BYTES);
        views[i].preimage = tree->values[0].bytes;
        views[i].authentication_path = tree->values[1].bytes;
        roots[i] = tree->root;
    }
    shrincs_address roots_address;
    shrincs_address_write_fors_roots(&roots_address, &bottom.tree, bottom.keypair_index);
    shrincs_compress_values(hashes, fors_public_key, &roots_address, roots[0].bytes,
                            SHRINCS_SPHX_FORS_COUNT * SHRINCS_HASH_SIZE_BYTES);
    unsigned char implied[SHRINCS_HASH_SIZE_BYTES];
    shrincs_fors_public_key_from_signature(hashes, implied, views, fields->fors_digest, bottom.tree,
                                           bottom.keypair_index);
    return shrincs_same_value(implied, fors_public_key);
}

/* xmss_sign for one layer: the chain values that sign `message`, then the path. Returns 0 when they do not lead to
 * the root of the tree. */
static int shrincs_write_layer(shrincs_tweakable_hash *hashes, const unsigned char *secret_seed,
                               const shrincs_layer_leaf *leaf, const shrincs_layer_tree *tree,
                               const unsigned char message[SHRINCS_HASH_SIZE_BYTES],
                               shrincs_signature_writer *signature) {
    uint8_t indexes[SHRINCS_WOTS_TW_CHAIN_COUNT];
    shrincs_wots_tw_message_to_indexes(indexes, message);
    shrincs_wots_key key = shrincs_hypertree_leaf_key(leaf->tree, leaf->keypair_index);
    shrincs_hash_value chain_values[SHRINCS_WOTS_TW_CHAIN_COUNT];
    shrincs_wots_sign_chains(hashes, secret_seed, &key, indexes, chain_values);
    shrincs_writer_append(signature, chain_values[0].bytes, SHRINCS_WOTS_TW_CHAINS_SIZE_BYTES);
    shrincs_writer_append(signature, tree->path.nodes[0].bytes, SHRINCS_SPHX_XMSS_HEIGHT * SHRINCS_HASH_SIZE_BYTES);
    unsigned char wots_public_key[SHRINCS_HASH_SIZE_BYTES];
    shrincs_wots_tw_public_key_from_signature(hashes, wots_public_key, chain_values[0].bytes, message, leaf->tree,
                                              leaf->keypair_index);
    unsigned char implied[SHRINCS_HASH_SIZE_BYTES];
    shrincs_xmss_root_from_leaf(hashes, implied, wots_public_key, leaf->keypair_index, leaf->tree,
                                tree->path.nodes[0].bytes);
    return shrincs_same_value(implied, tree->root.bytes);
}

/* fors_sign, then hypertree_sign: each layer signs the root of the layer below, starting with the FORS public key.
 * The randomizer is already written. Returns 0 when a part does not lead to the root of its tree. */
static int shrincs_write_from_trees(shrincs_tweakable_hash *hashes, const unsigned char *secret_seed,
                                    const shrincs_stateless_digest_fields *fields, const shrincs_stateless_trees *trees,
                                    shrincs_signature_writer *signature) {
    unsigned char fors_public_key[SHRINCS_HASH_SIZE_BYTES];
    if (!shrincs_write_fors(hashes, fields, trees, signature, fors_public_key)) {
        return 0;
    }
    const unsigned char *message = fors_public_key;
    for (unsigned layer = 0; layer < SHRINCS_SPHX_LAYER_COUNT; layer++) {
        shrincs_layer_leaf leaf = shrincs_leaf_of_layer(fields, layer);
        const shrincs_layer_tree *tree = &trees->layers[layer];
        if (!shrincs_write_layer(hashes, secret_seed, &leaf, tree, message, signature)) {
            return 0;
        }
        message = tree->root.bytes;
    }
    return 1;
}

#endif

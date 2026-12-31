/* Copyright (c) 2026 Mounir R'Quiba. MIT license, see LICENSE. https://bitcoin2050.org */

/*
 * shrincs_sign (BIP 363, "SHRINCS Algorithms"), split along its two paths:
 * - the stateless path can sign at any time;
 * - the stateful path only takes a reservation, which signs once and which a record gives after
 *   it has moved its counter forward, in memory (state.h). Storing the record before the signature
 *   is the caller's part ("On Managing State"): an older copy of it gives the same leaf again, and
 *   nothing here can see it.
 */
#ifndef SHRINCS_SIGN_H
#define SHRINCS_SIGN_H

#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include "../include/shrincs.h"
#include "wipe.h"
#include "fxmss_sign.h"
#include "kept_trees.h"
#include "keys.h"
#include "message_digest.h"
#include "params.h"
#include "signature.h"
#include "signature_writer.h"
#include "slh_dsa_sign.h"
#include "stateful_tree.h"
#include "stateless_trees.h"
#include "structure.h"
#include "trees.h"
#include "tweakable.h"
#include "verify.h"
#include "wots_keys.h"

/* The checks both paths make first: the message's and the context's lengths. */
static shrincs_status shrincs_checked_sign_inputs(size_t message_length, size_t context_length,
                                                  shrincs_error_detail *detail) {
    if ((uint64_t)message_length > SHRINCS_MAX_MESSAGE_SIZE_BYTES) {
        detail->length_bytes = message_length;
        return SHRINCS_MESSAGE_TOO_LONG;
    }
    if (context_length > SHRINCS_MAX_CONTEXT_SIZE_BYTES) {
        detail->length_bytes = context_length;
        return SHRINCS_CONTEXT_TOO_LONG;
    }
    return SHRINCS_OK;
}

/* The path in the top tree of the leaf that signs, once it is known: from the trees that the caller has kept, or
 * from a first computation that has led to the root of the key. */
typedef struct shrincs_known_top {
    int is_known;
    shrincs_layer_path path;
} shrincs_known_top;

/* What a signature without state takes from the message: its randomizer, and the leaves that sign. */
static void shrincs_stateless_choice(shrincs_tweakable_hash *hashes, const shrincs_secret_key *key,
                                     const shrincs_bound_message *bound, const unsigned char *optional_randomness,
                                     unsigned char randomizer[SHRINCS_HASH_SIZE_BYTES],
                                     shrincs_stateless_digest_fields *fields) {
    const unsigned char *randomness = optional_randomness != NULL ? optional_randomness : key->public_seed;
    shrincs_stateless_randomizer(&hashes->hashing, randomizer, key->message_seed, randomness, bound);
    shrincs_digest_key digest_key = {randomizer, key->public_seed, key->stateless_root};
    unsigned char digest[SHRINCS_SHA256_DIGEST_SIZE_BYTES];
    shrincs_stateless_message_digest(&hashes->hashing, &digest_key, bound, digest);
    shrincs_split_stateless_digest(fields, digest);
}

/* The stateless path (slh_dsa_sign behind the indicator byte); `signature` holds at least the stateless size.
 * SHRINCS_COMPUTATION_FAULT when a part of it does not lead to the root of its tree. The path in the top tree is
 * read from `top`, or from `kept_trees`, or else computed. */
static shrincs_status shrincs_sign_stateless_internal(shrincs_engine engine, const shrincs_secret_key *key,
                                                      const shrincs_bound_message *bound,
                                                      const unsigned char *optional_randomness,
                                                      const shrincs_help *help, const shrincs_hash_value *kept_trees,
                                                      shrincs_known_top *top, shrincs_signature_writer *signature) {
    shrincs_tweakable_hash hashes;
    shrincs_tweakable_init(&hashes, engine, key->public_seed);
    unsigned char randomizer[SHRINCS_HASH_SIZE_BYTES];
    shrincs_stateless_digest_fields fields;
    shrincs_stateless_choice(&hashes, key, bound, optional_randomness, randomizer, &fields);
    if (kept_trees != NULL && !top->is_known) {
        shrincs_layer_leaf leaf = shrincs_leaf_of_layer(&fields, SHRINCS_TOP_LAYER);
        shrincs_kept_path(kept_trees, SHRINCS_SPHX_XMSS_HEIGHT, leaf.keypair_index, top->path.nodes);
        top->is_known = 1;
    }
    shrincs_stateless_trees trees;
    if (!shrincs_compute_stateless_trees(&hashes, key->secret_seed, &fields, top->is_known ? &top->path : NULL,
                                         key->stateless_root, help, &trees)) {
        return SHRINCS_JOB_NOT_RUN;
    }
    static const unsigned char stateless_indicator[1] = {SHRINCS_FXMSS_HEIGHT};
    shrincs_writer_append(signature, stateless_indicator, SHRINCS_INDICATOR_SIZE_BYTES);
    shrincs_writer_append(signature, randomizer, SHRINCS_RANDOMIZER_SIZE_BYTES);
    if (!shrincs_write_from_trees(&hashes, key->secret_seed, &fields, &trees, signature)) {
        return SHRINCS_COMPUTATION_FAULT;
    }
    /* Only the root of the key vouches for a tree computed once. With another root, the top tree is computed twice, as
     * the others are: this tells a key that has changed from a computation that went wrong (shrincs.c). */
    const shrincs_layer_tree *top_tree = &trees.layers[SHRINCS_TOP_LAYER];
    if (shrincs_same_value(top_tree->root.bytes, key->stateless_root)) {
        top->path = top_tree->path;
        top->is_known = 1;
    }
    return SHRINCS_OK;
}

/* What the stateful path signs with: the seeds, the root, and the structure bytes the
 * WOTS+C PRF binds. */
typedef struct shrincs_stateful_signer {
    const unsigned char *secret_seed;
    const unsigned char *message_seed;
    const unsigned char *public_seed;
    const unsigned char *stateful_root;
    unsigned char structure_bytes[2];
} shrincs_stateful_signer;

/* Writes the signature of `message` by `leaf`, whose authentication path is `path`. Nothing here says that it is good:
 * the caller has it verified before it is given (shrincs.c). Writes nothing and returns
 * SHRINCS_WOTS_C_GRIND_EXHAUSTED when no counter reaches the constant sum. */
static shrincs_status shrincs_stateful_signer_write(const shrincs_stateful_signer *signer,
                                                    shrincs_tweakable_hash *hashes, shrincs_fxmss_leaf leaf,
                                                    const shrincs_bound_message *message,
                                                    const shrincs_hash_value *path, size_t path_length,
                                                    shrincs_signature_writer *writer) {
    unsigned char leaf_position[SHRINCS_LEAF_POSITION_SIZE_BYTES];
    shrincs_encode_leaf_position(leaf_position, leaf.height, leaf.index);
    unsigned char randomizer[SHRINCS_HASH_SIZE_BYTES];
    shrincs_stateful_randomizer(&hashes->hashing, randomizer, signer->message_seed, signer->public_seed, leaf_position,
                                message);
    shrincs_digest_key digest_key = {randomizer, signer->public_seed, signer->stateful_root};
    unsigned char digest[SHRINCS_SHA256_DIGEST_SIZE_BYTES];
    shrincs_stateful_message_digest(&hashes->hashing, &digest_key, leaf_position, message, digest);
    shrincs_address_prefix leaf_prefix = {leaf.height, leaf.index};
    uint16_t counter = 0;
    uint8_t indexes[SHRINCS_WOTS_C_CHAIN_COUNT];
    if (!shrincs_grind_counter(hashes, &counter, indexes, digest, leaf_prefix)) {
        return SHRINCS_WOTS_C_GRIND_EXHAUSTED;
    }
    shrincs_wots_key key = shrincs_fxmss_leaf_key(leaf_prefix, signer->structure_bytes);
    shrincs_hash_value chain_values[SHRINCS_WOTS_C_CHAIN_COUNT];
    shrincs_wots_sign_chains(hashes, signer->secret_seed, &key, indexes, chain_values);
    shrincs_stateful_signature signature = {leaf,          randomizer, counter, chain_values[0].bytes,
                                            path[0].bytes, path_length};
    shrincs_encode_stateful(writer, &signature);
    return SHRINCS_OK;
}

/* The stateful signature of `leaf` under the key's own tree, not verified yet. Its path is read from `kept_trees`, or
 * computed when it is NULL. */
static shrincs_status shrincs_write_stateful(shrincs_engine engine, const shrincs_secret_key *key,
                                             shrincs_fxmss_leaf leaf, const shrincs_bound_message *bound,
                                             const shrincs_help *help, const shrincs_hash_value *kept_trees,
                                             shrincs_signature_writer *signature) {
    shrincs_tweakable_hash hashes;
    shrincs_tweakable_init(&hashes, engine, key->public_seed);
    shrincs_hash_value nodes[SHRINCS_MAX_UNBALANCED_LEAVES];
    const shrincs_hash_value *path = nodes;
    if (kept_trees != NULL) {
        shrincs_kept_stateful_path(kept_trees, key->structure, leaf, nodes);
    } else {
        shrincs_stateful_tree tree = {key->secret_seed, key->structure, &leaf, nodes};
        if (!shrincs_compute_stateful_tree(&tree, &hashes, help)) {
            return SHRINCS_JOB_NOT_RUN;
        }
        path = shrincs_stateful_path(&tree, &hashes);
    }
    shrincs_stateful_signer signer = {key->secret_seed,
                                      key->message_seed,
                                      key->public_seed,
                                      key->stateful_root,
                                      {key->structure.shape, key->structure.depth}};
    size_t leaf_depth = SHRINCS_FXMSS_HEIGHT - leaf.height;
    return shrincs_stateful_signer_write(&signer, &hashes, leaf, bound, path, leaf_depth, signature);
}

#endif

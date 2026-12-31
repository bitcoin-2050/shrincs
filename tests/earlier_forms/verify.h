/* Copyright (c) 2026 Mounir R'Quiba. MIT license, see LICENSE. https://bitcoin2050.org */

/*
 * shrincs_verify (BIP 363, "SHRINCS Algorithms"): checks a stateful or a stateless
 * signature against a 48-byte public key. Verification touches no secret: its timing may
 * depend on its inputs.
 */
#ifndef SHRINCS_VERIFY_H
#define SHRINCS_VERIFY_H

#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include "../include/shrincs.h"
#include "address.h"
#include "message_digest.h"
#include "params.h"
#include "signature.h"
#include "trees.h"
#include "tweakable.h"
#include "wots.h"

/* The three parts of a public key: pk_seed || sl_root || sf_root ("SHRINCS Keys"). */
#define SHRINCS_PUBLIC_SEED_OFFSET 0u
#define SHRINCS_STATELESS_ROOT_OFFSET SHRINCS_HASH_SIZE_BYTES
#define SHRINCS_STATEFUL_ROOT_OFFSET (2u * SHRINCS_HASH_SIZE_BYTES)

/* fxmss_pubkey_from_sig: the root a stateful signature on `message_digest` leads to. Returns 0 when
 * its counter does not reach the constant sum, 1 otherwise. The signer makes the same climb before it
 * gives a signature. */
static int shrincs_stateful_root_from_signature(shrincs_tweakable_hash *hashes,
                                                unsigned char root[SHRINCS_HASH_SIZE_BYTES],
                                                const shrincs_stateful_signature *signature,
                                                const unsigned char message_digest[SHRINCS_SHA256_DIGEST_SIZE_BYTES]) {
    shrincs_address_prefix leaf_prefix = {signature->leaf.height, signature->leaf.index};
    unsigned char leaf_public_key[SHRINCS_HASH_SIZE_BYTES];
    if (!shrincs_wots_c_public_key_from_signature(hashes, leaf_public_key, signature->counter, signature->chain_values,
                                                  message_digest, leaf_prefix)) {
        return 0;
    }
    shrincs_fxmss_root_from_leaf(hashes, root, leaf_public_key, signature->leaf, signature->authentication_path,
                                 signature->path_length);
    return 1;
}

/* The stateful path: H_msg_sf, the WOTS+C key, the climb to sf_root. */
static shrincs_status shrincs_verify_stateful(shrincs_tweakable_hash *hashes,
                                              const shrincs_stateful_signature *signature,
                                              const shrincs_bound_message *message, const unsigned char *public_key,
                                              shrincs_error_detail *detail) {
    const unsigned char *public_seed = &public_key[SHRINCS_PUBLIC_SEED_OFFSET];
    const unsigned char *stateful_root = &public_key[SHRINCS_STATEFUL_ROOT_OFFSET];
    unsigned char leaf_position[SHRINCS_LEAF_POSITION_SIZE_BYTES];
    shrincs_encode_leaf_position(leaf_position, signature->leaf.height, signature->leaf.index);
    shrincs_digest_key digest_key = {signature->randomizer, public_seed, stateful_root};
    unsigned char message_digest[SHRINCS_SHA256_DIGEST_SIZE_BYTES];
    shrincs_stateful_message_digest(&hashes->hashing, &digest_key, leaf_position, message, message_digest);
    unsigned char root[SHRINCS_HASH_SIZE_BYTES];
    if (!shrincs_stateful_root_from_signature(hashes, root, signature, message_digest)) {
        detail->counter = signature->counter;
        return SHRINCS_WOTS_C_COUNTER_REJECTED;
    }
    if (memcmp(root, stateful_root, SHRINCS_HASH_SIZE_BYTES) != 0) {
        return SHRINCS_STATEFUL_ROOT_MISMATCH;
    }
    return SHRINCS_OK;
}

/* hypertree_verify without the final comparison: each layer's XMSS root is the message the
 * next layer up signs. */
static void shrincs_hypertree_root(shrincs_tweakable_hash *hashes, unsigned char root[SHRINCS_HASH_SIZE_BYTES],
                                   const shrincs_stateless_signature *signature,
                                   const unsigned char fors_public_key[SHRINCS_HASH_SIZE_BYTES],
                                   uint64_t bottom_tree_index, uint32_t bottom_leaf_index) {
    unsigned char message[SHRINCS_HASH_SIZE_BYTES];
    memcpy(message, fors_public_key, SHRINCS_HASH_SIZE_BYTES);
    uint64_t tree_index = bottom_tree_index;
    uint32_t leaf_index = bottom_leaf_index;
    for (unsigned layer = 0; layer < SHRINCS_SPHX_LAYER_COUNT; layer++) {
        shrincs_address_prefix tree = {(uint8_t)layer, tree_index};
        unsigned char wots_public_key[SHRINCS_HASH_SIZE_BYTES];
        shrincs_wots_tw_public_key_from_signature(hashes, wots_public_key, signature->layers[layer].wots_chain_values,
                                                  message, tree, leaf_index);
        shrincs_xmss_root_from_leaf(hashes, message, wots_public_key, leaf_index, tree,
                                    signature->layers[layer].authentication_path);
        leaf_index = (uint32_t)(tree_index % ((uint64_t)1 << SHRINCS_SPHX_XMSS_HEIGHT));
        tree_index >>= SHRINCS_SPHX_XMSS_HEIGHT;
    }
    memcpy(root, message, SHRINCS_HASH_SIZE_BYTES);
}

/* The stateless path (slh_dsa_verify): H_msg_sl, the FORS key, then one XMSS tree per
 * hypertree layer up to sl_root. */
static shrincs_status shrincs_verify_stateless(shrincs_tweakable_hash *hashes,
                                               const shrincs_stateless_signature *signature,
                                               const shrincs_bound_message *message, const unsigned char *public_key) {
    const unsigned char *public_seed = &public_key[SHRINCS_PUBLIC_SEED_OFFSET];
    const unsigned char *stateless_root = &public_key[SHRINCS_STATELESS_ROOT_OFFSET];
    shrincs_digest_key digest_key = {signature->randomizer, public_seed, stateless_root};
    unsigned char digest[SHRINCS_SHA256_DIGEST_SIZE_BYTES];
    shrincs_stateless_message_digest(&hashes->hashing, &digest_key, message, digest);
    shrincs_stateless_digest_fields fields;
    shrincs_split_stateless_digest(&fields, digest);
    shrincs_address_prefix bottom_tree = {0, fields.tree_index};
    unsigned char fors_public_key[SHRINCS_HASH_SIZE_BYTES];
    shrincs_fors_public_key_from_signature(hashes, fors_public_key, signature->fors_trees, fields.fors_digest,
                                           bottom_tree, fields.leaf_index);
    unsigned char root[SHRINCS_HASH_SIZE_BYTES];
    shrincs_hypertree_root(hashes, root, signature, fors_public_key, fields.tree_index, fields.leaf_index);
    if (memcmp(root, stateless_root, SHRINCS_HASH_SIZE_BYTES) != 0) {
        return SHRINCS_STATELESS_ROOT_MISMATCH;
    }
    return SHRINCS_OK;
}

/* The length checks that come before any other: message, context, public key. */
static shrincs_status shrincs_verify_input_lengths(size_t message_length, size_t context_length,
                                                   size_t public_key_length, shrincs_error_detail *detail) {
    if ((uint64_t)message_length > SHRINCS_MAX_MESSAGE_SIZE_BYTES) {
        detail->length_bytes = message_length;
        return SHRINCS_MESSAGE_TOO_LONG;
    }
    if (context_length > SHRINCS_MAX_CONTEXT_SIZE_BYTES) {
        detail->length_bytes = context_length;
        return SHRINCS_CONTEXT_TOO_LONG;
    }
    if (public_key_length != SHRINCS_PUBLIC_KEY_SIZE_BYTES) {
        detail->length_bytes = public_key_length;
        return SHRINCS_PUBLIC_KEY_LENGTH;
    }
    return SHRINCS_OK;
}

/* The whole verification, on an engine known to be available; `detail` is never NULL. */
static shrincs_status shrincs_verify_internal(shrincs_engine engine, const unsigned char *message,
                                              size_t message_length, const unsigned char *signature,
                                              size_t signature_length, const unsigned char *context,
                                              size_t context_length, const unsigned char *public_key,
                                              size_t public_key_length, shrincs_verified *verified,
                                              shrincs_error_detail *detail) {
    shrincs_status length_status =
        shrincs_verify_input_lengths(message_length, context_length, public_key_length, detail);
    if (length_status != SHRINCS_OK) {
        return length_status;
    }
    shrincs_signature_view view;
    shrincs_status decode_status = shrincs_decode_signature(&view, signature, signature_length, detail);
    if (decode_status != SHRINCS_OK) {
        return decode_status;
    }
    shrincs_tweakable_hash hashes;
    shrincs_tweakable_init(&hashes, engine, &public_key[SHRINCS_PUBLIC_SEED_OFFSET]);
    shrincs_bound_message bound;
    shrincs_status path_status = SHRINCS_OK;
    if (view.kind == SHRINCS_KIND_STATELESS) {
        shrincs_bound_message_init(&bound, context, context_length, &public_key[SHRINCS_STATEFUL_ROOT_OFFSET], message,
                                   message_length);
        path_status = shrincs_verify_stateless(&hashes, &view.stateless, &bound, public_key);
    } else {
        shrincs_bound_message_init(&bound, context, context_length, &public_key[SHRINCS_STATELESS_ROOT_OFFSET], message,
                                   message_length);
        path_status = shrincs_verify_stateful(&hashes, &view.stateful, &bound, public_key, detail);
    }
    if (path_status != SHRINCS_OK) {
        return path_status;
    }
    verified->kind = view.kind;
    verified->leaf_height = view.kind == SHRINCS_KIND_STATEFUL ? view.stateful.leaf.height : 0u;
    verified->compressions = hashes.hashing.compressions;
    return SHRINCS_OK;
}

#endif

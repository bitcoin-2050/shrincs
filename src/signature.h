/* Copyright (c) 2026 Mounir R'Quiba. MIT license, see LICENSE. https://bitcoin2050.org */

/*
 * Decoding a SHRINCS signature into views, without copying (BIP 363, shrincs_verify,
 * slh_dsa_verify, fxmss_pubkey_from_sig).
 *
 * The indicator byte chooses the path: FXMSS_HEIGHT (255) means stateless; any lower value
 * is the height of the WOTS+C leaf of a stateful signature. Every length is checked before
 * any hash, and each refusal names its cause with its values.
 */
#ifndef SHRINCS_SIGNATURE_H
#define SHRINCS_SIGNATURE_H

#include <stddef.h>
#include <stdint.h>

#include "../include/shrincs.h"
#include "params.h"
#include "signature_writer.h"
#include "trees.h"

/* One layer of a hypertree signature: a WOTS-TW signature (35 values) and its XMSS path (9
 * nodes). */
typedef struct shrincs_xmss_layer_signature {
    const unsigned char *wots_chain_values;
    const unsigned char *authentication_path;
} shrincs_xmss_layer_signature;

/* A stateless signature: an SLH-DSA signature after the indicator byte. */
typedef struct shrincs_stateless_signature {
    const unsigned char *randomizer;
    shrincs_fors_tree_signature fors_trees[SHRINCS_SPHX_FORS_COUNT];
    shrincs_xmss_layer_signature layers[SHRINCS_SPHX_LAYER_COUNT];
} shrincs_stateless_signature;

/* A stateful signature. */
typedef struct shrincs_stateful_signature {
    shrincs_fxmss_leaf leaf;
    const unsigned char *randomizer;
    uint16_t counter;
    const unsigned char *chain_values;
    const unsigned char *authentication_path;
    size_t path_length;
} shrincs_stateful_signature;

/* A decoded signature: one of the two paths. */
typedef struct shrincs_signature_view {
    shrincs_signature_kind kind;
    shrincs_stateless_signature stateless;
    shrincs_stateful_signature stateful;
} shrincs_signature_view;

/* The SLH-DSA part: exactly SPHX_SIGNATURE_SIZE bytes, read in order. */
static void shrincs_decode_stateless(shrincs_stateless_signature *view, const unsigned char *body) {
    const unsigned char *cursor = body;
    view->randomizer = cursor;
    cursor += SHRINCS_HASH_SIZE_BYTES;
    for (size_t tree = 0; tree < SHRINCS_SPHX_FORS_COUNT; tree++) {
        view->fors_trees[tree].preimage = cursor;
        cursor += SHRINCS_HASH_SIZE_BYTES;
        view->fors_trees[tree].authentication_path = cursor;
        cursor += SHRINCS_HASH_SIZE_BYTES * SHRINCS_SPHX_FORS_HEIGHT;
    }
    for (size_t layer = 0; layer < SHRINCS_SPHX_LAYER_COUNT; layer++) {
        view->layers[layer].wots_chain_values = cursor;
        cursor += SHRINCS_WOTS_TW_CHAINS_SIZE_BYTES;
        view->layers[layer].authentication_path = cursor;
        cursor += SHRINCS_HASH_SIZE_BYTES * SHRINCS_SPHX_XMSS_HEIGHT;
    }
}

/* Writes a leaf index, big-endian, on the bytes its depth gives, and returns their count. The
 * encoding of the index is this function and the next one, on the width of params.h. */
static size_t shrincs_encode_leaf_index(unsigned char index_bytes[SHRINCS_MAX_LEAF_INDEX_SIZE_BYTES],
                                        shrincs_fxmss_leaf leaf) {
    size_t index_size_bytes = SHRINCS_LEAF_INDEX_SIZE_BYTES(SHRINCS_FXMSS_HEIGHT - leaf.height);
    for (size_t i = 0; i < index_size_bytes; i++) {
        index_bytes[i] = (unsigned char)(leaf.index >> (8u * (index_size_bytes - 1u - i)));
    }
    return index_size_bytes;
}

/* The big-endian leaf index, refused when it does not fit `leaf_depth` bits; at the index
 * width or deeper, every encoded index fits. */
static shrincs_status shrincs_decode_leaf_index(uint32_t *leaf_index, const unsigned char *index_bytes,
                                                size_t index_size_bytes, unsigned leaf_depth,
                                                shrincs_error_detail *detail) {
    uint32_t value = 0;
    for (size_t i = 0; i < index_size_bytes; i++) {
        value = (value << 8) | index_bytes[i];
    }
    int fits_depth = leaf_depth >= SHRINCS_FXMSS_INDEX_BITS || value < ((uint32_t)1 << leaf_depth);
    if (!fits_depth) {
        detail->leaf_depth = (uint8_t)leaf_depth;
        detail->leaf_index = value;
        return SHRINCS_MALFORMED_LEAF_INDEX_OUT_OF_RANGE;
    }
    *leaf_index = value;
    return SHRINCS_OK;
}

/* The stateful part: randomizer, leaf index, WOTS+C signature, authentication path,
 * checked in the order of shrincs_verify in the BIP. `detail` is never NULL here. */
static shrincs_status shrincs_decode_stateful(shrincs_stateful_signature *view, uint8_t leaf_height,
                                              const unsigned char *signature, size_t length_bytes,
                                              shrincs_error_detail *detail) {
    if (length_bytes < SHRINCS_SF_SIGNATURE_SIZE_MIN_BYTES || length_bytes > SHRINCS_SF_SIGNATURE_SIZE_MAX_BYTES) {
        detail->length_bytes = length_bytes;
        return SHRINCS_MALFORMED_STATEFUL_LENGTH_OUT_OF_RANGE;
    }
    unsigned leaf_depth = SHRINCS_FXMSS_HEIGHT - leaf_height;
    size_t index_size_bytes = SHRINCS_LEAF_INDEX_SIZE_BYTES(leaf_depth);
    const unsigned char *randomizer = &signature[SHRINCS_INDICATOR_SIZE_BYTES];
    const unsigned char *index_bytes = randomizer + SHRINCS_RANDOMIZER_SIZE_BYTES;
    uint32_t leaf_index = 0;
    shrincs_status index_status =
        shrincs_decode_leaf_index(&leaf_index, index_bytes, index_size_bytes, leaf_depth, detail);
    if (index_status != SHRINCS_OK) {
        return index_status;
    }
    size_t header_bytes = SHRINCS_INDICATOR_SIZE_BYTES + SHRINCS_RANDOMIZER_SIZE_BYTES + index_size_bytes;
    size_t fxmss_part_bytes = length_bytes - header_bytes;
    size_t expected_fxmss_bytes = SHRINCS_WOTS_C_SIGNATURE_SIZE_BYTES + (size_t)leaf_depth * SHRINCS_HASH_SIZE_BYTES;
    if (fxmss_part_bytes != expected_fxmss_bytes) {
        detail->length_bytes = length_bytes;
        detail->expected_length_bytes = header_bytes + expected_fxmss_bytes;
        return SHRINCS_MALFORMED_STATEFUL_LENGTH_MISMATCH;
    }
    const unsigned char *fxmss_part = index_bytes + index_size_bytes;
    view->leaf.height = leaf_height;
    view->leaf.index = leaf_index;
    view->randomizer = randomizer;
    view->counter = (uint16_t)(((unsigned)fxmss_part[0] << 8) | fxmss_part[1]);
    view->chain_values = fxmss_part + SHRINCS_WOTS_C_COUNTER_SIZE_BYTES;
    view->authentication_path = view->chain_values + SHRINCS_WOTS_C_CHAINS_SIZE_BYTES;
    view->path_length = leaf_depth;
    return SHRINCS_OK;
}

/* Writes the bytes of a stateful signature, as the function above reads them. */
static void shrincs_encode_stateful(shrincs_signature_writer *writer, const shrincs_stateful_signature *signature) {
    shrincs_writer_append(writer, &signature->leaf.height, SHRINCS_INDICATOR_SIZE_BYTES);
    shrincs_writer_append(writer, signature->randomizer, SHRINCS_RANDOMIZER_SIZE_BYTES);
    unsigned char index_bytes[SHRINCS_MAX_LEAF_INDEX_SIZE_BYTES];
    size_t index_size_bytes = shrincs_encode_leaf_index(index_bytes, signature->leaf);
    shrincs_writer_append(writer, index_bytes, index_size_bytes);
    unsigned char counter_bytes[SHRINCS_WOTS_C_COUNTER_SIZE_BYTES] = {(unsigned char)(signature->counter >> 8),
                                                                      (unsigned char)signature->counter};
    shrincs_writer_append(writer, counter_bytes, SHRINCS_WOTS_C_COUNTER_SIZE_BYTES);
    shrincs_writer_append(writer, signature->chain_values, SHRINCS_WOTS_C_CHAINS_SIZE_BYTES);
    shrincs_writer_append(writer, signature->authentication_path, signature->path_length * SHRINCS_HASH_SIZE_BYTES);
}

/* Decodes `signature`, checking every length against the indicator byte. */
static shrincs_status shrincs_decode_signature(shrincs_signature_view *view, const unsigned char *signature,
                                               size_t length_bytes, shrincs_error_detail *detail) {
    if (length_bytes == 0) {
        return SHRINCS_MALFORMED_EMPTY;
    }
    uint8_t indicator = signature[0];
    if (indicator == SHRINCS_FXMSS_HEIGHT) {
        if (length_bytes != SHRINCS_SL_SIGNATURE_SIZE_BYTES) {
            detail->length_bytes = length_bytes;
            return SHRINCS_MALFORMED_STATELESS_LENGTH;
        }
        view->kind = SHRINCS_KIND_STATELESS;
        shrincs_decode_stateless(&view->stateless, &signature[SHRINCS_INDICATOR_SIZE_BYTES]);
        return SHRINCS_OK;
    }
    view->kind = SHRINCS_KIND_STATEFUL;
    return shrincs_decode_stateful(&view->stateful, indicator, signature, length_bytes, detail);
}

#endif

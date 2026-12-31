/* Copyright (c) 2026 Mounir R'Quiba. MIT license, see LICENSE. https://bitcoin2050.org */

/*
 * The FXMSS tree structure ("Tree Shapes", "FXMSS"): a shape and a depth, and which leaf a
 * state counter signs with.
 */
#ifndef SHRINCS_STRUCTURE_H
#define SHRINCS_STRUCTURE_H

#include <stdint.h>

#include "../include/shrincs.h"
#include "params.h"
#include "trees.h"

/* A supported FXMSS tree structure: unbalanced of depth 1 to 255, or balanced of depth 1 to
 * 32. Only shrincs_structure_from_bytes builds one, refusing every other pair as
 * shrincs_keygen and shrincs_sign do in the BIP. */
typedef struct shrincs_structure {
    uint8_t shape;
    uint8_t depth;
} shrincs_structure;

/* The structure of the two bytes sf_structure, or SHRINCS_INVALID_FXMSS_STRUCTURE. */
static shrincs_status shrincs_structure_from_bytes(shrincs_structure *structure, const unsigned char bytes[2],
                                                   shrincs_error_detail *detail) {
    uint8_t shape_byte = bytes[0];
    uint8_t depth = bytes[1];
    int is_known_shape = shape_byte == SHRINCS_SHAPE_UNBALANCED || shape_byte == SHRINCS_SHAPE_BALANCED;
    int is_too_deep = shape_byte == SHRINCS_SHAPE_BALANCED && depth > SHRINCS_BXMSS_MAX_DEPTH;
    if (!is_known_shape || depth == 0 || is_too_deep) {
        detail->shape_byte = shape_byte;
        detail->depth = depth;
        return SHRINCS_INVALID_FXMSS_STRUCTURE;
    }
    structure->shape = shape_byte;
    structure->depth = depth;
    return SHRINCS_OK;
}

/* How many stateful signatures the tree allows: depth + 1, or 2^depth. */
static uint64_t shrincs_signature_budget(shrincs_structure structure) {
    if (structure.shape == SHRINCS_SHAPE_UNBALANCED) {
        return (uint64_t)structure.depth + 1u;
    }
    return (uint64_t)1 << structure.depth;
}

/* shrincs_sf_leaf_select: the leaf of a state counter (returns 1), or 0 once the budget is
 * spent. In an unbalanced tree, counter c below the depth signs with the right leaf (1, height)
 * at depth c + 1, and the counter equal to the depth with the bottom-left leaf (0, height). */
static int shrincs_leaf_for_counter(shrincs_fxmss_leaf *leaf, shrincs_structure structure, uint64_t state_counter) {
    if (state_counter >= shrincs_signature_budget(structure)) {
        return 0;
    }
    if (structure.shape == SHRINCS_SHAPE_BALANCED) {
        leaf->height = (uint8_t)(SHRINCS_FXMSS_HEIGHT - structure.depth);
        leaf->index = (uint32_t)state_counter;
        return 1;
    }
    if (state_counter == structure.depth) {
        leaf->height = (uint8_t)(SHRINCS_FXMSS_HEIGHT - structure.depth);
        leaf->index = 0;
        return 1;
    }
    leaf->height = (uint8_t)(SHRINCS_FXMSS_HEIGHT - (state_counter + 1u));
    leaf->index = 1;
    return 1;
}

SHRINCS_STATIC_ASSERT(SHRINCS_BXMSS_MAX_DEPTH <= SHRINCS_FXMSS_INDEX_BITS, balanced_indexes_fit);

#endif

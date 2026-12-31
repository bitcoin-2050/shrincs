/* Copyright (c) 2026 Mounir R'Quiba. MIT license, see LICENSE. https://bitcoin2050.org */

/*
 * Climbing Merkle authentication paths: XMSS (FIPS 205, Algorithm 11), FXMSS (BIP 363,
 * fxmss_pubkey_from_sig) and FORS (FIPS 205, Algorithm 17).
 *
 * Each H call addresses the node it computes, the parent, never its children; the left
 * child comes first ("On Merkle Tree Positions").
 */
#ifndef SHRINCS_TREES_H
#define SHRINCS_TREES_H

#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include "address.h"
#include "engine.h"
#include "indexes.h"
#include "params.h"
#include "tweakable.h"

/* The position of an FXMSS leaf: its height (FXMSS_HEIGHT minus its depth) and its index
 * in its layer. */
typedef struct shrincs_fxmss_leaf {
    uint8_t height;
    uint32_t index;
} shrincs_fxmss_leaf;

/* One FORS tree of a FORS signature: the revealed preimage and its path (13 nodes). */
typedef struct shrincs_fors_tree_signature {
    const unsigned char *preimage;
    const unsigned char *authentication_path;
} shrincs_fors_tree_signature;

/* The children of a parent in the order H takes them: `node` is the left child when its
 * index is even. */
static void shrincs_ordered_children(const unsigned char **left, const unsigned char **right, const unsigned char *node,
                                     const unsigned char *sibling, uint64_t node_index) {
    int is_left_child = (node_index & 1u) == 0;
    if (is_left_child) {
        *left = node;
        *right = sibling;
        return;
    }
    *left = sibling;
    *right = node;
}

/* xmss_pubkey_from_sig after the WOTS-TW key: climbs from the leaf at `keypair_index` of
 * the XMSS tree at `tree` to the tree's root (9 levels). */
static void shrincs_xmss_root_from_leaf(shrincs_tweakable_hash *hashes, unsigned char root[SHRINCS_HASH_SIZE_BYTES],
                                        const unsigned char leaf[SHRINCS_HASH_SIZE_BYTES], uint32_t keypair_index,
                                        shrincs_address_prefix tree, const unsigned char *authentication_path) {
    unsigned char node[SHRINCS_HASH_SIZE_BYTES];
    memcpy(node, leaf, SHRINCS_HASH_SIZE_BYTES);
    for (uint32_t level = 0; level < SHRINCS_SPHX_XMSS_HEIGHT; level++) {
        uint32_t parent_height = level + 1u;
        shrincs_address parent = shrincs_address_xmss_tree(tree, parent_height, keypair_index >> parent_height);
        const unsigned char *left = NULL;
        const unsigned char *right = NULL;
        shrincs_ordered_children(&left, &right, node, &authentication_path[SHRINCS_HASH_SIZE_BYTES * level],
                                 keypair_index >> level);
        shrincs_node_hash(hashes, node, &parent, left, right);
    }
    memcpy(root, node, SHRINCS_HASH_SIZE_BYTES);
}

/* fxmss_pubkey_from_sig after the WOTS+C key: climbs one level per node of the
 * authentication path (FXMSS_HEIGHT - leaf height nodes, checked by the decoder). */
static void shrincs_fxmss_root_from_leaf(shrincs_tweakable_hash *hashes, unsigned char root[SHRINCS_HASH_SIZE_BYTES],
                                         const unsigned char leaf_public_key[SHRINCS_HASH_SIZE_BYTES],
                                         shrincs_fxmss_leaf leaf, const unsigned char *authentication_path,
                                         size_t path_length) {
    unsigned char node[SHRINCS_HASH_SIZE_BYTES];
    memcpy(node, leaf_public_key, SHRINCS_HASH_SIZE_BYTES);
    uint64_t ancestor_index = leaf.index;
    unsigned parent_height = leaf.height;
    for (size_t level = 0; level < path_length; level++) {
        parent_height++;
        shrincs_address_prefix parent_prefix = {(uint8_t)parent_height, ancestor_index >> 1};
        shrincs_address parent = shrincs_address_fxmss_tree(parent_prefix);
        const unsigned char *left = NULL;
        const unsigned char *right = NULL;
        shrincs_ordered_children(&left, &right, node, &authentication_path[SHRINCS_HASH_SIZE_BYTES * level],
                                 ancestor_index);
        shrincs_node_hash(hashes, node, &parent, left, right);
        ancestor_index >>= 1;
    }
    memcpy(root, node, SHRINCS_HASH_SIZE_BYTES);
}

/* The forest-wide index of the revealed leaf of each tree:
 * i * 2^SPHX_FORS_HEIGHT + base_2b(md, a, k)[i] (FIPS 205, Algorithm 17, line 6). */
static void shrincs_fors_leaf_indexes(uint32_t leaf_indexes[SHRINCS_SPHX_FORS_COUNT],
                                      const unsigned char message_digest[SHRINCS_FORS_DIGEST_SIZE_BYTES]) {
    uint16_t in_tree_indexes[SHRINCS_SPHX_FORS_COUNT];
    shrincs_base_2b(in_tree_indexes, SHRINCS_SPHX_FORS_COUNT, message_digest, SHRINCS_FORS_DIGEST_SIZE_BYTES,
                    SHRINCS_SPHX_FORS_HEIGHT);
    for (uint32_t tree_number = 0; tree_number < SHRINCS_SPHX_FORS_COUNT; tree_number++) {
        leaf_indexes[tree_number] = (tree_number << SHRINCS_SPHX_FORS_HEIGHT) + in_tree_indexes[tree_number];
    }
}

/* The H blocks that compute each FORS tree's node one level up. */
static void shrincs_fors_parent_blocks(shrincs_block blocks[SHRINCS_SPHX_FORS_COUNT],
                                       const shrincs_hash_value nodes[SHRINCS_SPHX_FORS_COUNT],
                                       const shrincs_fors_tree_signature trees[SHRINCS_SPHX_FORS_COUNT],
                                       const uint32_t leaf_indexes[SHRINCS_SPHX_FORS_COUNT], uint32_t level,
                                       shrincs_address_prefix tree, uint32_t keypair_index) {
    for (size_t i = 0; i < SHRINCS_SPHX_FORS_COUNT; i++) {
        shrincs_fors_node parent_node = {level + 1u, leaf_indexes[i] >> (level + 1u)};
        shrincs_address parent = shrincs_address_fors_tree(tree, keypair_index, parent_node);
        const unsigned char *left = NULL;
        const unsigned char *right = NULL;
        const unsigned char *sibling = &trees[i].authentication_path[SHRINCS_HASH_SIZE_BYTES * level];
        shrincs_ordered_children(&left, &right, nodes[i].bytes, sibling, leaf_indexes[i] >> level);
        shrincs_h_block(&blocks[i], &parent, left, right);
    }
}

/* fors_pubkey_from_sig: the FORS public key a signature on `message_digest` implies. The ten
 * trees climb in lockstep, one level at a time, their hashes side by side. */
static void shrincs_fors_public_key_from_signature(shrincs_tweakable_hash *hashes,
                                                   unsigned char public_key[SHRINCS_HASH_SIZE_BYTES],
                                                   const shrincs_fors_tree_signature trees[SHRINCS_SPHX_FORS_COUNT],
                                                   const unsigned char message_digest[SHRINCS_FORS_DIGEST_SIZE_BYTES],
                                                   shrincs_address_prefix tree, uint32_t keypair_index) {
    uint32_t leaf_indexes[SHRINCS_SPHX_FORS_COUNT];
    shrincs_fors_leaf_indexes(leaf_indexes, message_digest);
    shrincs_block blocks[SHRINCS_SPHX_FORS_COUNT];
    for (size_t i = 0; i < SHRINCS_SPHX_FORS_COUNT; i++) {
        shrincs_fors_node leaf = {0, leaf_indexes[i]};
        shrincs_address leaf_address = shrincs_address_fors_tree(tree, keypair_index, leaf);
        shrincs_f_block(&blocks[i], &leaf_address, trees[i].preimage);
    }
    shrincs_hash_value nodes[SHRINCS_SPHX_FORS_COUNT];
    shrincs_hash_blocks(hashes, blocks, SHRINCS_SPHX_FORS_COUNT, nodes);
    for (uint32_t level = 0; level < SHRINCS_SPHX_FORS_HEIGHT; level++) {
        shrincs_fors_parent_blocks(blocks, nodes, trees, leaf_indexes, level, tree, keypair_index);
        shrincs_hash_blocks(hashes, blocks, SHRINCS_SPHX_FORS_COUNT, nodes);
    }
    shrincs_address roots_address = shrincs_address_fors_roots(tree, keypair_index);
    shrincs_compress_values(hashes, public_key, &roots_address, nodes[0].bytes,
                            SHRINCS_SPHX_FORS_COUNT * SHRINCS_HASH_SIZE_BYTES);
}

SHRINCS_STATIC_ASSERT(sizeof(shrincs_hash_value) == SHRINCS_HASH_SIZE_BYTES, hash_values_are_contiguous);

#endif

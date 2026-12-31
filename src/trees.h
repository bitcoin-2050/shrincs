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

/* H of a parent from one child, `node`, of index `node_index`, and its sibling: the left child, whose index is
 * even, comes first. */
static void shrincs_parent_hash(shrincs_tweakable_hash *hashes, unsigned char parent_node[SHRINCS_HASH_SIZE_BYTES],
                                const shrincs_address *parent, const unsigned char node[SHRINCS_HASH_SIZE_BYTES],
                                const unsigned char sibling[SHRINCS_HASH_SIZE_BYTES], uint64_t node_index) {
    if ((node_index & 1u) == 0) {
        shrincs_node_hash(hashes, parent_node, parent, node, sibling);
    } else {
        shrincs_node_hash(hashes, parent_node, parent, sibling, node);
    }
}

/* xmss_pubkey_from_sig after the WOTS-TW key: climbs from the leaf at `keypair_index` of
 * the XMSS tree at `tree` to the tree's root (9 levels). */
static void shrincs_xmss_root_in_tree(shrincs_tweakable_hash *hashes, unsigned char root[SHRINCS_HASH_SIZE_BYTES],
                                      const unsigned char leaf[SHRINCS_HASH_SIZE_BYTES], uint32_t keypair_index,
                                      const shrincs_address_prefix *tree, const unsigned char *authentication_path) {
#if SHRINCS_HAS_INSTRUCTION_ENGINE
    if (shrincs_runs_on_instructions(hashes)) {
        shrincs_address nodes = shrincs_address_xmss_tree(*tree, 0, 0);
        hashes->hashing.compressions += shrincs_instruction_climb(
            &hashes->seeded_state, &nodes, keypair_index, authentication_path, SHRINCS_SPHX_XMSS_HEIGHT, leaf, root);
        return;
    }
#endif
    unsigned char node[SHRINCS_HASH_SIZE_BYTES];
    memcpy(node, leaf, SHRINCS_HASH_SIZE_BYTES);
    for (uint32_t level = 0; level < SHRINCS_SPHX_XMSS_HEIGHT; level++) {
        const unsigned char *sibling = &authentication_path[SHRINCS_HASH_SIZE_BYTES * level];
        uint32_t parent_height = level + 1u;
        shrincs_address parent;
        shrincs_address_write_xmss_tree(&parent, tree, parent_height, keypair_index >> parent_height);
        unsigned char parent_node[SHRINCS_HASH_SIZE_BYTES];
        shrincs_parent_hash(hashes, parent_node, &parent, node, sibling, keypair_index >> level);
        memcpy(node, parent_node, SHRINCS_HASH_SIZE_BYTES);
    }
    memcpy(root, node, SHRINCS_HASH_SIZE_BYTES);
}

/* The same, the tree given by value: for the signer. */
static void shrincs_xmss_root_from_leaf(shrincs_tweakable_hash *hashes, unsigned char root[SHRINCS_HASH_SIZE_BYTES],
                                        const unsigned char leaf[SHRINCS_HASH_SIZE_BYTES], uint32_t keypair_index,
                                        shrincs_address_prefix tree, const unsigned char *authentication_path) {
    shrincs_xmss_root_in_tree(hashes, root, leaf, keypair_index, &tree, authentication_path);
}

/* fxmss_pubkey_from_sig after the WOTS+C key: climbs one level per node of the
 * authentication path (FXMSS_HEIGHT - leaf height nodes, checked by the decoder). */
static void shrincs_fxmss_root_from_leaf(shrincs_tweakable_hash *hashes, unsigned char root[SHRINCS_HASH_SIZE_BYTES],
                                         const unsigned char leaf_public_key[SHRINCS_HASH_SIZE_BYTES],
                                         const shrincs_fxmss_leaf *leaf, const unsigned char *authentication_path,
                                         size_t path_length) {
#if SHRINCS_HAS_INSTRUCTION_ENGINE
    if (shrincs_runs_on_instructions(hashes)) {
        hashes->hashing.compressions += shrincs_instruction_climb_fxmss(
            &hashes->seeded_state, leaf->height, leaf->index, authentication_path, path_length, leaf_public_key, root);
        return;
    }
#endif
    unsigned char node[SHRINCS_HASH_SIZE_BYTES];
    memcpy(node, leaf_public_key, SHRINCS_HASH_SIZE_BYTES);
    uint64_t ancestor_index = leaf->index;
    unsigned parent_height = leaf->height;
    for (size_t level = 0; level < path_length; level++) {
        const unsigned char *sibling = &authentication_path[SHRINCS_HASH_SIZE_BYTES * level];
        parent_height++;
        shrincs_address_prefix parent_prefix = {(uint8_t)parent_height, ancestor_index >> 1};
        shrincs_address parent;
        shrincs_address_write_fxmss_tree(&parent, &parent_prefix);
        unsigned char parent_node[SHRINCS_HASH_SIZE_BYTES];
        shrincs_parent_hash(hashes, parent_node, &parent, node, sibling, ancestor_index);
        memcpy(node, parent_node, SHRINCS_HASH_SIZE_BYTES);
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
                                       const shrincs_address_prefix *tree, uint32_t keypair_index) {
    for (size_t i = 0; i < SHRINCS_SPHX_FORS_COUNT; i++) {
        uint32_t node_index = leaf_indexes[i] >> level;
        shrincs_address parent;
        shrincs_address_write_fors_tree(&parent, tree, keypair_index, level + 1u, node_index >> 1);
        const unsigned char *sibling = &trees[i].authentication_path[SHRINCS_HASH_SIZE_BYTES * level];
        if ((node_index & 1u) == 0) {
            shrincs_h_block(&blocks[i], &parent, nodes[i].bytes, sibling);
        } else {
            shrincs_h_block(&blocks[i], &parent, sibling, nodes[i].bytes);
        }
    }
}

#if SHRINCS_HAS_INSTRUCTION_ENGINE
/* The same climb on instructions. */
static void shrincs_climb_fors_trees_on_instructions(shrincs_tweakable_hash *hashes,
                                                     unsigned char public_key[SHRINCS_HASH_SIZE_BYTES],
                                                     const shrincs_fors_tree_signature trees[SHRINCS_SPHX_FORS_COUNT],
                                                     const uint32_t leaf_indexes[SHRINCS_SPHX_FORS_COUNT],
                                                     const shrincs_address_prefix *tree, uint32_t keypair_index) {
    const unsigned char *preimages[SHRINCS_SPHX_FORS_COUNT];
    const unsigned char *authentication_paths[SHRINCS_SPHX_FORS_COUNT];
    for (size_t i = 0; i < SHRINCS_SPHX_FORS_COUNT; i++) {
        preimages[i] = trees[i].preimage;
        authentication_paths[i] = trees[i].authentication_path;
    }
    shrincs_fors_node first_leaf = {0, 0};
    shrincs_address nodes = shrincs_address_fors_tree(*tree, keypair_index, first_leaf);
    shrincs_address roots;
    shrincs_address_write_fors_roots(&roots, tree, keypair_index);
    hashes->hashing.compressions += SHRINCS_SIDE_BY_SIDE(hashes, fors_public_key)(
        &hashes->seeded_state, &nodes, &roots, leaf_indexes, preimages, authentication_paths, public_key);
}
#endif

/* fors_pubkey_from_sig: the FORS public key a signature on `message_digest` implies. The ten
 * trees climb in lockstep, one level at a time, their hashes side by side. */
static void shrincs_fors_public_key_in_tree(shrincs_tweakable_hash *hashes,
                                            unsigned char public_key[SHRINCS_HASH_SIZE_BYTES],
                                            const shrincs_fors_tree_signature trees[SHRINCS_SPHX_FORS_COUNT],
                                            const unsigned char message_digest[SHRINCS_FORS_DIGEST_SIZE_BYTES],
                                            const shrincs_address_prefix *tree, uint32_t keypair_index) {
    uint32_t leaf_indexes[SHRINCS_SPHX_FORS_COUNT];
    shrincs_fors_leaf_indexes(leaf_indexes, message_digest);
#if SHRINCS_HAS_INSTRUCTION_ENGINE
    if (shrincs_runs_side_by_side(hashes)) {
        shrincs_climb_fors_trees_on_instructions(hashes, public_key, trees, leaf_indexes, tree, keypair_index);
        return;
    }
#endif
    shrincs_block blocks[SHRINCS_SPHX_FORS_COUNT];
    for (size_t i = 0; i < SHRINCS_SPHX_FORS_COUNT; i++) {
        shrincs_address leaf_address;
        shrincs_address_write_fors_tree(&leaf_address, tree, keypair_index, 0, leaf_indexes[i]);
        shrincs_f_block(&blocks[i], &leaf_address, trees[i].preimage);
    }
    shrincs_hash_value nodes[SHRINCS_SPHX_FORS_COUNT];
    shrincs_hash_blocks(hashes, blocks, SHRINCS_SPHX_FORS_COUNT, nodes);
    for (uint32_t level = 0; level < SHRINCS_SPHX_FORS_HEIGHT; level++) {
        shrincs_fors_parent_blocks(blocks, nodes, trees, leaf_indexes, level, tree, keypair_index);
        shrincs_hash_blocks(hashes, blocks, SHRINCS_SPHX_FORS_COUNT, nodes);
    }
    shrincs_address roots_address;
    shrincs_address_write_fors_roots(&roots_address, tree, keypair_index);
    shrincs_compress_values(hashes, public_key, &roots_address, nodes[0].bytes,
                            SHRINCS_SPHX_FORS_COUNT * SHRINCS_HASH_SIZE_BYTES);
}

/* The same, the tree given by value: for the signer. */
static void shrincs_fors_public_key_from_signature(shrincs_tweakable_hash *hashes,
                                                   unsigned char public_key[SHRINCS_HASH_SIZE_BYTES],
                                                   const shrincs_fors_tree_signature trees[SHRINCS_SPHX_FORS_COUNT],
                                                   const unsigned char message_digest[SHRINCS_FORS_DIGEST_SIZE_BYTES],
                                                   shrincs_address_prefix tree, uint32_t keypair_index) {
    shrincs_fors_public_key_in_tree(hashes, public_key, trees, message_digest, &tree, keypair_index);
}

SHRINCS_STATIC_ASSERT(sizeof(shrincs_hash_value) == SHRINCS_HASH_SIZE_BYTES, hash_values_are_contiguous);

#endif

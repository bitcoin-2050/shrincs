/* Copyright (c) 2026 Mounir R'Quiba. MIT license, see LICENSE. https://bitcoin2050.org */

/*
 * Roots of balanced subtrees, with the authentication path of one leaf, for the signer: xmss_node
 * (FIPS 205, Algorithm 9), fors_node (Algorithm 15) and the balanced case of fxmss_node, computed
 * level by level with every level's hashes side by side.
 *
 * A subtree is computed one chunk of leaves after the other in a fixed buffer, so memory stays
 * bounded by the chunk whatever the height (a balanced FXMSS tree may be 32 levels deep).
 */
#ifndef SHRINCS_TREEHASH_H
#define SHRINCS_TREEHASH_H

#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include "wipe.h"
#include "address.h"
#include "engine.h"
#include "params.h"
#include "tweakable.h"
#include "wots_keys.h"

/* The tallest subtree: a balanced FXMSS tree. */
#define SHRINCS_MAX_SUBTREE_HEIGHT SHRINCS_BXMSS_MAX_DEPTH
/* Trees of WOTS keys are computed 32 leaves at a time: nearly all the work is in the leaves. */
#define SHRINCS_WOTS_CHUNK_HEIGHT 5u
#define SHRINCS_WOTS_CHUNK_LEAVES (1u << SHRINCS_WOTS_CHUNK_HEIGHT)
/* FORS trees, 256 leaves at a time: their nodes are a third of the work, and go faster side by side. */
#define SHRINCS_FORS_CHUNK_HEIGHT 8u
#define SHRINCS_FORS_CHUNK_LEAVES (1u << SHRINCS_FORS_CHUNK_HEIGHT)
/* Blocks hashed per batch while building a level. */
#define SHRINCS_BATCH_BLOCKS 64u

/* Which leaves a balanced tree has. */
typedef enum shrincs_leaf_source_kind {
    /* An XMSS tree of the hypertree: WOTS-TW public keys. */
    SHRINCS_LEAVES_WOTS_TW,
    /* A balanced FXMSS tree: WOTS+C public keys at the full depth. */
    SHRINCS_LEAVES_WOTS_C,
    /* The FORS trees of one key: F of each secret preimage, indexed across the forest. */
    SHRINCS_LEAVES_FORS
} shrincs_leaf_source_kind;

/* The leaves of a balanced tree, and the addresses of its inner nodes. */
typedef struct shrincs_leaf_source {
    shrincs_leaf_source_kind kind;
    const unsigned char *secret_seed;
    /* The XMSS tree or the FORS key's tree (WOTS-TW and FORS). */
    shrincs_address_prefix tree;
    /* The FORS key pair (FORS only). */
    uint32_t keypair_index;
    /* The FXMSS structure bytes and FXMSS_HEIGHT minus the depth (WOTS+C only). */
    unsigned char structure[2];
    uint8_t leaf_height;
} shrincs_leaf_source;

/* WOTS public-key leaves, four keys at a time. */
static void shrincs_wots_leaves(const shrincs_leaf_source *source, shrincs_tweakable_hash *hashes,
                                uint64_t first_leaf_index, shrincs_hash_value *leaves, size_t leaf_count) {
    for (size_t group_start = 0; group_start < leaf_count; group_start += SHRINCS_MAX_LANES) {
        size_t group_size = leaf_count - group_start < SHRINCS_MAX_LANES ? leaf_count - group_start : SHRINCS_MAX_LANES;
        shrincs_wots_key keys[SHRINCS_MAX_LANES];
        for (size_t i = 0; i < group_size; i++) {
            uint64_t leaf_index = first_leaf_index + group_start + i;
            if (source->kind == SHRINCS_LEAVES_WOTS_TW) {
                keys[i] = shrincs_hypertree_leaf_key(source->tree, (uint32_t)leaf_index);
            } else {
                shrincs_address_prefix leaf = {source->leaf_height, leaf_index};
                keys[i] = shrincs_fxmss_leaf_key(leaf, source->structure);
            }
        }
        shrincs_wots_public_keys(hashes, source->secret_seed, keys, group_size, &leaves[group_start]);
    }
}

/* FORS leaves: the PRF blocks give the secret preimages, then F of each. */
static void shrincs_fors_leaves(const shrincs_leaf_source *source, shrincs_tweakable_hash *hashes,
                                uint64_t first_leaf_index, shrincs_hash_value *leaves, size_t leaf_count) {
#if SHRINCS_HAS_INSTRUCTION_ENGINE
    if (shrincs_runs_side_by_side(hashes)) {
        shrincs_fors_node first_leaf = {0, 0};
        shrincs_address secrets = shrincs_address_fors_prf(source->tree, source->keypair_index, 0);
        shrincs_address nodes = shrincs_address_fors_tree(source->tree, source->keypair_index, first_leaf);
        hashes->hashing.compressions +=
            SHRINCS_SIDE_BY_SIDE(hashes, fors_leaves)(&hashes->seeded_state, source->secret_seed, &secrets, &nodes,
                                                      (uint32_t)first_leaf_index, leaves, leaf_count);
        return;
    }
#endif
    shrincs_block blocks[SHRINCS_BATCH_BLOCKS];
    for (size_t batch_start = 0; batch_start < leaf_count; batch_start += SHRINCS_BATCH_BLOCKS) {
        size_t batch_size =
            leaf_count - batch_start < SHRINCS_BATCH_BLOCKS ? leaf_count - batch_start : SHRINCS_BATCH_BLOCKS;
        for (size_t i = 0; i < batch_size; i++) {
            uint32_t leaf_index = (uint32_t)(first_leaf_index + batch_start + i);
            shrincs_address address = shrincs_address_fors_prf(source->tree, source->keypair_index, leaf_index);
            shrincs_f_block(&blocks[i], &address, source->secret_seed);
        }
        shrincs_hash_blocks_of(hashes, blocks, batch_size, &leaves[batch_start], SHRINCS_SECRET_VALUES);
        for (size_t i = 0; i < batch_size; i++) {
            shrincs_fors_node leaf = {0, (uint32_t)(first_leaf_index + batch_start + i)};
            shrincs_address address = shrincs_address_fors_tree(source->tree, source->keypair_index, leaf);
            shrincs_f_block(&blocks[i], &address, leaves[batch_start + i].bytes);
        }
        shrincs_hash_blocks_of(hashes, blocks, batch_size, &leaves[batch_start], SHRINCS_SECRET_VALUES);
    }
    shrincs_wipe_bytes(blocks, sizeof(blocks));
}

/* The leaves first_leaf_index, first_leaf_index + 1, ... into `leaves`. */
static void shrincs_source_leaves(const shrincs_leaf_source *source, shrincs_tweakable_hash *hashes,
                                  uint64_t first_leaf_index, shrincs_hash_value *leaves, size_t leaf_count) {
    if (source->kind == SHRINCS_LEAVES_FORS) {
        shrincs_fors_leaves(source, hashes, first_leaf_index, leaves, leaf_count);
        return;
    }
    shrincs_wots_leaves(source, hashes, first_leaf_index, leaves, leaf_count);
}

/* The address of the node `height` levels above the leaves, at `index` in its level. */
static shrincs_address shrincs_source_node_address(const shrincs_leaf_source *source, uint32_t height, uint64_t index) {
    switch (source->kind) {
    case SHRINCS_LEAVES_WOTS_TW:
        return shrincs_address_xmss_tree(source->tree, height, (uint32_t)index);
    case SHRINCS_LEAVES_WOTS_C: {
        shrincs_address_prefix node = {(uint8_t)(source->leaf_height + height), index};
        return shrincs_address_fxmss_tree(node);
    }
    case SHRINCS_LEAVES_FORS:
        break;
    }
    shrincs_fors_node node = {height, (uint32_t)index};
    return shrincs_address_fors_tree(source->tree, source->keypair_index, node);
}

/* The `node_count` parents at `level`, from `first_index` on, of the nodes of `children`, two for each. `parents`
 * may be `children` itself: a parent never takes the place of a child that is still to be read. */
static void shrincs_combine_level(shrincs_tweakable_hash *hashes, const shrincs_leaf_source *source,
                                  const shrincs_hash_value *children, shrincs_hash_value *parents, uint32_t level,
                                  uint64_t first_index, size_t node_count) {
#if SHRINCS_HAS_INSTRUCTION_ENGINE
    /* The address of a node of FXMSS holds its height and its index in the first 16 bytes: no head serves two. */
    if (shrincs_runs_side_by_side(hashes) && source->kind != SHRINCS_LEAVES_WOTS_C) {
        shrincs_address first_leaf = shrincs_source_node_address(source, 0, 0);
        hashes->hashing.compressions += SHRINCS_SIDE_BY_SIDE(hashes, parents)(
            &hashes->seeded_state, &first_leaf, level, (uint32_t)first_index, children, parents, node_count);
        return;
    }
#endif
    shrincs_block blocks[SHRINCS_BATCH_BLOCKS];
    shrincs_hash_value hashed[SHRINCS_BATCH_BLOCKS];
    for (size_t batch_start = 0; batch_start < node_count; batch_start += SHRINCS_BATCH_BLOCKS) {
        size_t batch_size =
            node_count - batch_start < SHRINCS_BATCH_BLOCKS ? node_count - batch_start : SHRINCS_BATCH_BLOCKS;
        for (size_t i = 0; i < batch_size; i++) {
            size_t pair = batch_start + i;
            shrincs_address parent = shrincs_source_node_address(source, level, first_index + pair);
            shrincs_h_block(&blocks[i], &parent, children[2u * pair].bytes, children[2u * pair + 1u].bytes);
        }
        shrincs_hash_blocks(hashes, blocks, batch_size, hashed);
        memcpy(&parents[batch_start], hashed, batch_size * sizeof(shrincs_hash_value));
    }
}

/* The leaf whose authentication path is wanted on the way to a root. `path` receives, at each level from the leaves
 * up, the sibling of its ancestor: xmss_node(..., (index >> level) ^ 1, level, ...). */
typedef struct shrincs_followed_leaf {
    uint64_t index;
    shrincs_hash_value *path;
} shrincs_followed_leaf;

/* The levels of a subtree to climb, counted from the leaves, and its leftmost leaf. */
typedef struct shrincs_climbed_levels {
    uint32_t from;
    uint32_t to;
    uint64_t first_leaf_index;
} shrincs_climbed_levels;

/* Combines `nodes`, every one of the subtree at the level `from`, up to its root at the level `to`, which is left
 * in the first of them. Without a leaf to follow, `followed` is NULL. */
static void shrincs_climb_levels(shrincs_tweakable_hash *hashes, const shrincs_leaf_source *source,
                                 shrincs_hash_value *nodes, shrincs_climbed_levels levels,
                                 const shrincs_followed_leaf *followed) {
    size_t node_count = (size_t)1 << (levels.to - levels.from);
    for (uint32_t level = levels.from; level < levels.to; level++) {
        uint64_t first_index = levels.first_leaf_index >> level;
        if (followed != NULL) {
            followed->path[level] = nodes[((followed->index >> level) - first_index) ^ 1u];
        }
        node_count /= 2u;
        shrincs_combine_level(hashes, source, nodes, nodes, level + 1u, first_index >> 1, node_count);
    }
}

/* A subtree of `height` levels, and its leftmost leaf. */
typedef struct shrincs_subtree {
    uint32_t height;
    uint64_t first_leaf_index;
} shrincs_subtree;

/* The room of the caller in which a subtree is computed, a chunk of 2^height leaves after the other. */
typedef struct shrincs_chunk_room {
    shrincs_hash_value *nodes;
    uint32_t height;
} shrincs_chunk_room;

/* Whether the leaf to follow is in the subtree. */
static int shrincs_holds_the_followed_leaf(shrincs_subtree subtree, const shrincs_followed_leaf *followed) {
    return followed != NULL && followed->index >> subtree.height == subtree.first_leaf_index >> subtree.height;
}

/* Every leaf of a subtree that the room can hold, then level after level: the root is left in the first node. */
static void shrincs_chunk_root(shrincs_tweakable_hash *hashes, const shrincs_leaf_source *source,
                               shrincs_hash_value *nodes, shrincs_subtree chunk,
                               const shrincs_followed_leaf *followed) {
    shrincs_source_leaves(source, hashes, chunk.first_leaf_index, nodes, (size_t)1 << chunk.height);
    shrincs_climbed_levels levels = {0, chunk.height, chunk.first_leaf_index};
    shrincs_climb_levels(hashes, source, nodes, levels,
                         shrincs_holds_the_followed_leaf(chunk, followed) ? followed : NULL);
}

/*
 * The root of a subtree, and the path in it of the leaf to follow, when it has that leaf; `followed` may be NULL.
 * The chunks come from left to right. The root of each is the right child of the nodes that wait for it, as many
 * as its number has ones at its end, then waits in its turn for its right sibling: one node waits at each level at
 * most.
 */
static void shrincs_subtree_root(shrincs_tweakable_hash *hashes, const shrincs_leaf_source *source,
                                 unsigned char root[SHRINCS_HASH_SIZE_BYTES], shrincs_subtree subtree,
                                 const shrincs_followed_leaf *followed, shrincs_chunk_room room) {
    uint32_t chunk_height = subtree.height < room.height ? subtree.height : room.height;
    uint64_t chunk_count = (uint64_t)1 << (subtree.height - chunk_height);
    shrincs_hash_value waiting[SHRINCS_MAX_SUBTREE_HEIGHT + 1u];
    for (uint64_t number = 0; number < chunk_count; number++) {
        shrincs_subtree chunk = {chunk_height, subtree.first_leaf_index + (number << chunk_height)};
        shrincs_chunk_root(hashes, source, room.nodes, chunk, followed);
        shrincs_hash_value node = room.nodes[0];
        uint32_t level = chunk_height;
        for (uint64_t left_nodes = number; (left_nodes & 1u) != 0; left_nodes >>= 1) {
            shrincs_subtree parent = {level + 1u, chunk.first_leaf_index >> (level + 1u) << (level + 1u)};
            if (shrincs_holds_the_followed_leaf(parent, followed)) {
                int is_on_the_right = (followed->index >> level & 1u) != 0;
                followed->path[level] = is_on_the_right ? waiting[level] : node;
            }
            shrincs_address address =
                shrincs_source_node_address(source, parent.height, parent.first_leaf_index >> parent.height);
            shrincs_node_hash(hashes, node.bytes, &address, waiting[level].bytes, node.bytes);
            level = parent.height;
        }
        waiting[level] = node;
    }
    memcpy(root, waiting[subtree.height].bytes, SHRINCS_HASH_SIZE_BYTES);
}

#endif

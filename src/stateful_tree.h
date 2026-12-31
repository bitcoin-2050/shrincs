/* Copyright (c) 2026 Mounir R'Quiba. MIT license, see LICENSE. https://bitcoin2050.org */

/*
 * The tree of the stateful signatures (fxmss_node), computed in parts that do not wait for each other: its root,
 * and the authentication path of the leaf that signs.
 *
 * The leaves of an unbalanced tree stand in one row: the bottom-left one first, then the right ones from the
 * bottom up. Each node of the spine, on the left, is the parent of the one below and of the right leaf beside it.
 */
#ifndef SHRINCS_STATEFUL_TREE_H
#define SHRINCS_STATEFUL_TREE_H

#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include "address.h"
#include "engine.h"
#include "jobs.h"
#include "params.h"
#include "structure.h"
#include "treehash.h"
#include "trees.h"
#include "tweakable.h"
#include "wots_keys.h"

/* The most leaves of an unbalanced tree. */
#define SHRINCS_MAX_UNBALANCED_LEAVES (SHRINCS_FXMSS_HEIGHT + 1u)
/* The leaves of an unbalanced tree that one job computes. */
#define SHRINCS_LEAVES_PER_JOB 16u
/* A balanced tree is cut into at most 64 parts, of at least 8 leaves when it has as many. */
#define SHRINCS_BALANCED_PARTS_HEIGHT 6u
#define SHRINCS_LEAST_PART_HEIGHT 3u
#define SHRINCS_MAX_BALANCED_PARTS (1u << SHRINCS_BALANCED_PARTS_HEIGHT)
/* The most jobs of a stateful tree. */
#define SHRINCS_MAX_STATEFUL_PARTS SHRINCS_MAX_BALANCED_PARTS

SHRINCS_STATIC_ASSERT(SHRINCS_CEILDIV(SHRINCS_MAX_UNBALANCED_LEAVES, SHRINCS_LEAVES_PER_JOB) <=
                          SHRINCS_MAX_STATEFUL_PARTS,
                      an_unbalanced_tree_has_fewer_parts);
SHRINCS_STATIC_ASSERT(SHRINCS_MAX_BALANCED_PARTS + SHRINCS_BXMSS_MAX_DEPTH <= SHRINCS_MAX_UNBALANCED_LEAVES,
                      the_nodes_hold_the_parts_and_the_path_of_a_balanced_tree);

/* A stateful tree, and what its parts have computed. */
typedef struct shrincs_stateful_tree {
    const unsigned char *secret_seed;
    shrincs_structure structure;
    /* The leaf that signs, whose path is wanted and which is not computed for an unbalanced tree; NULL without
     * one. */
    const shrincs_fxmss_leaf *signing_leaf;
    /* Room for SHRINCS_MAX_UNBALANCED_LEAVES values: the row of leaves of an unbalanced tree, or the root of each
     * part of a balanced one, then its path. */
    shrincs_hash_value *nodes;
} shrincs_stateful_tree;

/* ---- Unbalanced trees. */

/* The position of the leaf at `place` in the row. */
static shrincs_address_prefix shrincs_leaf_of_row(shrincs_structure structure, size_t place) {
    unsigned bottom_height = SHRINCS_FXMSS_HEIGHT - structure.depth;
    shrincs_address_prefix leaf = {(uint8_t)bottom_height, 0};
    if (place > 0) {
        leaf.height = (uint8_t)(bottom_height + place - 1u);
        leaf.index = 1u;
    }
    return leaf;
}

/* The place of a leaf in the row. */
static size_t shrincs_place_in_row(shrincs_structure structure, shrincs_fxmss_leaf leaf) {
    unsigned bottom_height = SHRINCS_FXMSS_HEIGHT - structure.depth;
    return leaf.index == 0 ? 0 : (size_t)leaf.height - bottom_height + 1u;
}

/* The leaves to compute: all of them, or all but the one that signs. */
static size_t shrincs_row_length(const shrincs_stateful_tree *tree) {
    return tree->signing_leaf != NULL ? tree->structure.depth : (size_t)tree->structure.depth + 1u;
}

/* The public keys of `leaf_count` leaves of the row from `first` on, the one that signs being left out, four at a
 * time. */
static void shrincs_compute_row(const shrincs_stateful_tree *tree, shrincs_tweakable_hash *hashes, size_t first,
                                size_t leaf_count) {
    const unsigned char structure_bytes[2] = {tree->structure.shape, tree->structure.depth};
    size_t left_out = tree->signing_leaf != NULL ? shrincs_place_in_row(tree->structure, *tree->signing_leaf)
                                                 : SHRINCS_MAX_UNBALANCED_LEAVES;
    for (size_t done = 0; done < leaf_count; done += SHRINCS_MAX_LANES) {
        size_t group_size = leaf_count - done < SHRINCS_MAX_LANES ? leaf_count - done : SHRINCS_MAX_LANES;
        shrincs_wots_key keys[SHRINCS_MAX_LANES];
        for (size_t i = 0; i < group_size; i++) {
            size_t place = first + done + i;
            size_t place_in_row = place < left_out ? place : place + 1u;
            keys[i] = shrincs_fxmss_leaf_key(shrincs_leaf_of_row(tree->structure, place_in_row), structure_bytes);
        }
        shrincs_wots_public_keys(hashes, tree->secret_seed, keys, group_size, &tree->nodes[first + done]);
    }
}

/* The node of the spine above the first `leaf_count` leaves of the row. When `spine` is not NULL, it receives
 * every node on the way, the bottom-left leaf first. */
static void shrincs_spine_node(shrincs_tweakable_hash *hashes, unsigned char node[SHRINCS_HASH_SIZE_BYTES],
                               shrincs_structure structure, const shrincs_hash_value *row, size_t leaf_count,
                               shrincs_hash_value *spine) {
    shrincs_hash_value reached = row[0];
    if (spine != NULL) {
        spine[0] = reached;
    }
    for (size_t place = 1; place < leaf_count; place++) {
        shrincs_address_prefix parent_prefix = {(uint8_t)(SHRINCS_FXMSS_HEIGHT - structure.depth + place), 0};
        shrincs_address parent = shrincs_address_fxmss_tree(parent_prefix);
        shrincs_node_hash(hashes, reached.bytes, &parent, reached.bytes, row[place].bytes);
        if (spine != NULL) {
            spine[place] = reached;
        }
    }
    memcpy(node, reached.bytes, SHRINCS_HASH_SIZE_BYTES);
}

/* ---- Balanced trees. */

/* The leaves of a balanced FXMSS tree. */
static shrincs_leaf_source shrincs_balanced_leaves(const unsigned char *secret_seed, shrincs_structure structure) {
    shrincs_leaf_source source;
    memset(&source, 0, sizeof(source));
    source.kind = SHRINCS_LEAVES_WOTS_C;
    source.secret_seed = secret_seed;
    source.structure[0] = structure.shape;
    source.structure[1] = structure.depth;
    source.leaf_height = (uint8_t)(SHRINCS_FXMSS_HEIGHT - structure.depth);
    return source;
}

/* The height of the parts of a balanced tree. */
static uint32_t shrincs_balanced_part_height(shrincs_structure structure) {
    if (structure.depth <= SHRINCS_LEAST_PART_HEIGHT) {
        return structure.depth;
    }
    uint32_t height_of_64_parts =
        structure.depth > SHRINCS_BALANCED_PARTS_HEIGHT ? structure.depth - SHRINCS_BALANCED_PARTS_HEIGHT : 0;
    return height_of_64_parts > SHRINCS_LEAST_PART_HEIGHT ? height_of_64_parts : SHRINCS_LEAST_PART_HEIGHT;
}

/* The path of the leaf that signs, after the roots of the parts. */
static shrincs_followed_leaf shrincs_followed_balanced_leaf(const shrincs_stateful_tree *tree) {
    shrincs_followed_leaf followed = {tree->signing_leaf->index, &tree->nodes[SHRINCS_MAX_BALANCED_PARTS]};
    return followed;
}

static void shrincs_compute_balanced_part(const shrincs_stateful_tree *tree, shrincs_tweakable_hash *hashes,
                                          size_t part) {
    shrincs_leaf_source leaves = shrincs_balanced_leaves(tree->secret_seed, tree->structure);
    uint32_t part_height = shrincs_balanced_part_height(tree->structure);
    shrincs_subtree subtree = {part_height, (uint64_t)part << part_height};
    shrincs_hash_value nodes[SHRINCS_WOTS_CHUNK_LEAVES];
    shrincs_chunk_room room = {nodes, SHRINCS_WOTS_CHUNK_HEIGHT};
    if (tree->signing_leaf != NULL) {
        shrincs_followed_leaf followed = shrincs_followed_balanced_leaf(tree);
        shrincs_subtree_root(hashes, &leaves, tree->nodes[part].bytes, subtree, &followed, room);
        return;
    }
    shrincs_subtree_root(hashes, &leaves, tree->nodes[part].bytes, subtree, NULL, room);
}

/* The root, left in the first node, and the end of the path when a leaf signs. */
static void shrincs_join_balanced_parts(const shrincs_stateful_tree *tree, shrincs_tweakable_hash *hashes) {
    shrincs_leaf_source leaves = shrincs_balanced_leaves(tree->secret_seed, tree->structure);
    shrincs_climbed_levels levels = {shrincs_balanced_part_height(tree->structure), tree->structure.depth, 0};
    if (tree->signing_leaf != NULL) {
        shrincs_followed_leaf followed = shrincs_followed_balanced_leaf(tree);
        shrincs_climb_levels(hashes, &leaves, tree->nodes, levels, &followed);
        return;
    }
    shrincs_climb_levels(hashes, &leaves, tree->nodes, levels, NULL);
}

/* ---- Both shapes. */

/* How many jobs compute the tree. */
static size_t shrincs_stateful_part_count(const shrincs_stateful_tree *tree) {
    if (tree->structure.shape == SHRINCS_SHAPE_BALANCED) {
        return (size_t)1 << (tree->structure.depth - shrincs_balanced_part_height(tree->structure));
    }
    return SHRINCS_CEILDIV(shrincs_row_length(tree), SHRINCS_LEAVES_PER_JOB);
}

static void shrincs_compute_stateful_part(const shrincs_stateful_tree *tree, shrincs_tweakable_hash *hashes,
                                          size_t part) {
    if (tree->structure.shape == SHRINCS_SHAPE_BALANCED) {
        shrincs_compute_balanced_part(tree, hashes, part);
        return;
    }
    size_t first = part * SHRINCS_LEAVES_PER_JOB;
    size_t left = shrincs_row_length(tree) - first;
    shrincs_compute_row(tree, hashes, first, left < SHRINCS_LEAVES_PER_JOB ? left : SHRINCS_LEAVES_PER_JOB);
}

/* fxmss_node(sk_seed, 0, FXMSS_HEIGHT, ...): the stateful root, sf_root, once every part of a tree without a
 * signing leaf is computed. */
static void shrincs_stateful_root(const shrincs_stateful_tree *tree, shrincs_tweakable_hash *hashes,
                                  unsigned char root[SHRINCS_HASH_SIZE_BYTES]) {
    if (tree->structure.shape == SHRINCS_SHAPE_BALANCED) {
        shrincs_join_balanced_parts(tree, hashes);
        memcpy(root, tree->nodes[0].bytes, SHRINCS_HASH_SIZE_BYTES);
        return;
    }
    shrincs_spine_node(hashes, root, tree->structure, tree->nodes, shrincs_row_length(tree), NULL);
}

/* The authentication path of the leaf that signs, once every part is computed: one sibling per level of its depth,
 * somewhere in the nodes of the tree. In an unbalanced tree, the first sibling of a right leaf is the node of the
 * spine beside it, over the leaves that come before it in the row; the others are the leaves that follow it. Those
 * of the bottom-left leaf are the right leaves. */
static const shrincs_hash_value *shrincs_stateful_path(const shrincs_stateful_tree *tree,
                                                       shrincs_tweakable_hash *hashes) {
    if (tree->structure.shape == SHRINCS_SHAPE_BALANCED) {
        shrincs_join_balanced_parts(tree, hashes);
        return shrincs_followed_balanced_leaf(tree).path;
    }
    size_t place = shrincs_place_in_row(tree->structure, *tree->signing_leaf);
    if (place == 0) {
        return tree->nodes;
    }
    shrincs_hash_value *first_sibling = &tree->nodes[place - 1u];
    shrincs_spine_node(hashes, first_sibling->bytes, tree->structure, tree->nodes, place, NULL);
    return first_sibling;
}

/* What the jobs of a signature share. */
typedef struct shrincs_stateful_work {
    const shrincs_tweakable_hash *hashes;
    const shrincs_stateful_tree *tree;
} shrincs_stateful_work;

static uint64_t shrincs_stateful_job(void *work_of_the_tree, size_t number) {
    const shrincs_stateful_work *work = work_of_the_tree;
    shrincs_tweakable_hash hashes = *work->hashes;
    hashes.hashing.compressions = 0;
    shrincs_compute_stateful_part(work->tree, &hashes, number);
    return hashes.hashing.compressions;
}

/* Computes every part. Returns 0 when a job has not run. */
static int shrincs_compute_stateful_tree(const shrincs_stateful_tree *tree, shrincs_tweakable_hash *hashes,
                                         const shrincs_help *help) {
    shrincs_stateful_work work = {hashes, tree};
    shrincs_jobs jobs;
    jobs.run = shrincs_stateful_job;
    jobs.work = &work;
    jobs.count = shrincs_stateful_part_count(tree);
    uint64_t compressions = 0;
    if (!shrincs_run_jobs(&jobs, help, &compressions)) {
        return 0;
    }
    hashes->hashing.compressions += compressions;
    return 1;
}

#endif

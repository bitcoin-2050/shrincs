/* Copyright (c) 2026 Mounir R'Quiba. MIT license, see LICENSE. https://bitcoin2050.org */

/*
 * The trees of a key, kept by the caller so that a signature does not compute them again: every node of the top
 * tree of the hypertree, then those of the tree of the stateful signatures. They are public: a signature shows
 * some of them, and they say nothing of the others.
 *
 * Layout, 16 bytes for each node:
 * - a tree whose leaves are all at one depth is kept level by level, its leaves first, its root last;
 * - an unbalanced tree is kept as its row of leaves, then its spine from the bottom-left leaf to the root
 *   (stateful_tree.h).
 *
 * Whoever reads them does not trust them: both roots are compared with those of the key before anything is signed,
 * and a signature is given only after a climb from its leaf to the root of the key.
 */
#ifndef SHRINCS_KEPT_TREES_H
#define SHRINCS_KEPT_TREES_H

#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include "../include/shrincs.h"
#include "engine.h"
#include "jobs.h"
#include "keys.h"
#include "params.h"
#include "stateful_tree.h"
#include "stateless_trees.h"
#include "structure.h"
#include "treehash.h"
#include "trees.h"
#include "tweakable.h"
#include "wipe.h"

/* The deepest balanced tree that is kept: 2 MiB of nodes. */
#define SHRINCS_KEPT_BALANCED_MAX_DEPTH 16u
/* The nodes of a tree whose 2^height leaves are all at one depth. */
#define SHRINCS_WHOLE_TREE_NODES(height) (((size_t)2 << (height)) - 1u)
#define SHRINCS_TOP_TREE_NODES SHRINCS_WHOLE_TREE_NODES(SHRINCS_SPHX_XMSS_HEIGHT)

/* The nodes of the stateful tree, or 0 for a structure whose trees are not kept. */
static size_t shrincs_kept_stateful_nodes(shrincs_structure structure) {
    if (structure.shape == SHRINCS_SHAPE_UNBALANCED) {
        return 2u * ((size_t)structure.depth + 1u);
    }
    return structure.depth <= SHRINCS_KEPT_BALANCED_MAX_DEPTH ? SHRINCS_WHOLE_TREE_NODES(structure.depth) : 0;
}

/* The bytes of both trees, or 0 for a structure whose trees are not kept. */
static size_t shrincs_kept_bytes(shrincs_structure structure) {
    size_t stateful_nodes = shrincs_kept_stateful_nodes(structure);
    return stateful_nodes == 0 ? 0 : (SHRINCS_TOP_TREE_NODES + stateful_nodes) * SHRINCS_HASH_SIZE_BYTES;
}

/* The place of the first node at `level` of a tree kept level by level. */
static size_t shrincs_kept_level(uint32_t height, uint32_t level) {
    return ((size_t)2 << height) - ((size_t)2 << (height - level));
}

/* ---- Computing them. */

/* What the jobs that compute the trees share: where each tree goes. */
typedef struct shrincs_kept_work {
    const shrincs_tweakable_hash *hashes;
    const shrincs_secret_key *key;
    shrincs_hash_value *top;
    shrincs_hash_value *stateful;
} shrincs_kept_work;

/* A tree that is kept level by level. */
typedef struct shrincs_kept_tree {
    shrincs_leaf_source leaves;
    uint32_t height;
    shrincs_hash_value *nodes;
} shrincs_kept_tree;

static shrincs_kept_tree shrincs_kept_top_tree(const shrincs_kept_work *work) {
    shrincs_kept_tree tree = {shrincs_top_leaves(work->key->secret_seed), SHRINCS_SPHX_XMSS_HEIGHT, work->top};
    return tree;
}

static shrincs_kept_tree shrincs_kept_balanced_tree(const shrincs_kept_work *work) {
    shrincs_structure structure = work->key->structure;
    shrincs_kept_tree tree = {shrincs_balanced_leaves(work->key->secret_seed, structure), structure.depth,
                              work->stateful};
    return tree;
}

/* The levels of a subtree above the one that is there, each from the one below. */
static void shrincs_keep_levels(const shrincs_kept_tree *tree, shrincs_tweakable_hash *hashes,
                                shrincs_climbed_levels levels) {
    for (uint32_t level = levels.from; level < levels.to; level++) {
        uint64_t first_child = levels.first_leaf_index >> level;
        const shrincs_hash_value *children = &tree->nodes[shrincs_kept_level(tree->height, level) + first_child];
        shrincs_hash_value *parents = &tree->nodes[shrincs_kept_level(tree->height, level + 1u) + first_child / 2u];
        size_t parent_count = (size_t)1 << (levels.to - level - 1u);
        shrincs_combine_level(hashes, &tree->leaves, children, parents, level + 1u, first_child / 2u, parent_count);
    }
}

/* A part of the tree: its leaves, then its levels. */
static void shrincs_keep_part(const shrincs_kept_tree *tree, shrincs_tweakable_hash *hashes, uint32_t part_height,
                              size_t part) {
    uint64_t first_leaf_index = (uint64_t)part << part_height;
    shrincs_source_leaves(&tree->leaves, hashes, first_leaf_index, &tree->nodes[first_leaf_index],
                          (size_t)1 << part_height);
    shrincs_climbed_levels levels = {0, part_height, first_leaf_index};
    shrincs_keep_levels(tree, hashes, levels);
}

/* The stateful tree as its parts are computed: the row of an unbalanced one goes straight to its place. */
static shrincs_stateful_tree shrincs_stateful_tree_to_keep(const shrincs_kept_work *work) {
    shrincs_stateful_tree tree = {work->key->secret_seed, work->key->structure, NULL, work->stateful};
    return tree;
}

/* The parts of the top tree first, then those of the stateful one. */
static uint64_t shrincs_kept_job(void *work_of_the_trees, size_t number) {
    const shrincs_kept_work *work = work_of_the_trees;
    shrincs_tweakable_hash hashes = *work->hashes;
    hashes.hashing.compressions = 0;
    if (number < SHRINCS_LAYER_PART_COUNT) {
        shrincs_kept_tree top = shrincs_kept_top_tree(work);
        shrincs_keep_part(&top, &hashes, SHRINCS_LAYER_PART_HEIGHT, number);
        return hashes.hashing.compressions;
    }
    size_t part = number - SHRINCS_LAYER_PART_COUNT;
    if (work->key->structure.shape == SHRINCS_SHAPE_BALANCED) {
        shrincs_kept_tree balanced = shrincs_kept_balanced_tree(work);
        shrincs_keep_part(&balanced, &hashes, shrincs_balanced_part_height(work->key->structure), part);
        return hashes.hashing.compressions;
    }
    shrincs_stateful_tree unbalanced = shrincs_stateful_tree_to_keep(work);
    shrincs_compute_stateful_part(&unbalanced, &hashes, part);
    return hashes.hashing.compressions;
}

/* What the parts leave: the last levels of each tree, or the spine. */
static void shrincs_join_kept_parts(const shrincs_kept_work *work, shrincs_tweakable_hash *hashes) {
    shrincs_kept_tree top = shrincs_kept_top_tree(work);
    shrincs_climbed_levels top_levels = {SHRINCS_LAYER_PART_HEIGHT, SHRINCS_SPHX_XMSS_HEIGHT, 0};
    shrincs_keep_levels(&top, hashes, top_levels);
    shrincs_structure structure = work->key->structure;
    if (structure.shape == SHRINCS_SHAPE_BALANCED) {
        shrincs_kept_tree balanced = shrincs_kept_balanced_tree(work);
        shrincs_climbed_levels levels = {shrincs_balanced_part_height(structure), structure.depth, 0};
        shrincs_keep_levels(&balanced, hashes, levels);
        return;
    }
    size_t leaf_count = (size_t)structure.depth + 1u;
    unsigned char root[SHRINCS_HASH_SIZE_BYTES];
    shrincs_spine_node(hashes, root, structure, work->stateful, leaf_count, &work->stateful[leaf_count]);
}

/* Computes both trees into `nodes`. Returns 0 when a job has not run. */
static int shrincs_compute_kept_trees(shrincs_engine engine, const shrincs_secret_key *key, const shrincs_help *help,
                                      shrincs_hash_value *nodes) {
    shrincs_tweakable_hash hashes;
    shrincs_tweakable_init(&hashes, engine, key->public_seed);
    shrincs_kept_work work = {&hashes, key, nodes, &nodes[SHRINCS_TOP_TREE_NODES]};
    shrincs_stateful_tree stateful = shrincs_stateful_tree_to_keep(&work);
    shrincs_jobs jobs;
    jobs.run = shrincs_kept_job;
    jobs.work = &work;
    jobs.count = SHRINCS_LAYER_PART_COUNT + shrincs_stateful_part_count(&stateful);
    uint64_t compressions = 0;
    if (!shrincs_run_jobs(&jobs, help, &compressions)) {
        return 0;
    }
    shrincs_join_kept_parts(&work, &hashes);
    return 1;
}

/* ---- Reading them. */

/* Whether the last node of each tree is the root that the key holds. */
static int shrincs_kept_roots_are_those_of(const shrincs_hash_value *nodes, const shrincs_secret_key *key) {
    const shrincs_hash_value *top_root = &nodes[SHRINCS_TOP_TREE_NODES - 1u];
    const shrincs_hash_value *stateful_root = top_root + shrincs_kept_stateful_nodes(key->structure);
    return memcmp(top_root->bytes, key->stateless_root, SHRINCS_HASH_SIZE_BYTES) == 0 &&
           memcmp(stateful_root->bytes, key->stateful_root, SHRINCS_HASH_SIZE_BYTES) == 0;
}

/* The trees that the caller has kept, or NULL when it gave none. Refuses those of another length, and those of
 * another key. */
static shrincs_status shrincs_read_kept_trees(const shrincs_hash_value **nodes, const shrincs_help *help,
                                              const shrincs_secret_key *key, shrincs_error_detail *detail) {
    *nodes = NULL;
    if (help == NULL || help->kept_trees == NULL) {
        return SHRINCS_OK;
    }
    size_t expected_length = shrincs_kept_bytes(key->structure);
    if (help->kept_trees_length != expected_length || expected_length == 0) {
        detail->length_bytes = help->kept_trees_length;
        detail->expected_length_bytes = expected_length;
        return SHRINCS_KEPT_TREES_LENGTH;
    }
    const shrincs_hash_value *kept = (const shrincs_hash_value *)help->kept_trees;
    if (!shrincs_kept_roots_are_those_of(kept, key)) {
        return SHRINCS_KEPT_TREES_OF_ANOTHER_KEY;
    }
    *nodes = kept;
    return SHRINCS_OK;
}

/* The path of a leaf in a tree kept level by level. */
static void shrincs_kept_path(const shrincs_hash_value *tree, uint32_t height, uint64_t leaf_index,
                              shrincs_hash_value *path) {
    for (uint32_t level = 0; level < height; level++) {
        path[level] = tree[shrincs_kept_level(height, level) + ((leaf_index >> level) ^ 1u)];
    }
}

/* The path in the stateful tree of the leaf that signs: one sibling per level of its depth. */
static void shrincs_kept_stateful_path(const shrincs_hash_value *nodes, shrincs_structure structure,
                                       shrincs_fxmss_leaf leaf, shrincs_hash_value *path) {
    const shrincs_hash_value *tree = &nodes[SHRINCS_TOP_TREE_NODES];
    if (structure.shape == SHRINCS_SHAPE_BALANCED) {
        shrincs_kept_path(tree, structure.depth, leaf.index, path);
        return;
    }
    size_t leaf_count = (size_t)structure.depth + 1u;
    size_t place = shrincs_place_in_row(structure, leaf);
    size_t written = 0;
    if (place > 0) {
        const shrincs_hash_value *spine = &tree[leaf_count];
        path[0] = spine[place - 1u];
        written = 1u;
    }
    memcpy(&path[written], &tree[place + 1u], (leaf_count - place - 1u) * sizeof(shrincs_hash_value));
}

#endif

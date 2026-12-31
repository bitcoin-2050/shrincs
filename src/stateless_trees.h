/* Copyright (c) 2026 Mounir R'Quiba. MIT license, see LICENSE. https://bitcoin2050.org */

/*
 * The trees that a signature without state goes through: ten FORS trees, and one tree of WOTS-TW keys for each
 * layer of the hypertree. They are nearly all its work: 1.7 million compressions, against 3,000 for the rest.
 *
 * Which leaf signs in each tree follows from the message alone, so the trees do not wait for each other. They are
 * computed first, each with its root and the path of its leaf; the signature is then put together
 * (slh_dsa_sign.h).
 */
#ifndef SHRINCS_STATELESS_TREES_H
#define SHRINCS_STATELESS_TREES_H

#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include "address.h"
#include "engine.h"
#include "indexes.h"
#include "jobs.h"
#include "message_digest.h"
#include "params.h"
#include "treehash.h"
#include "tweakable.h"

/* The tree of a layer is cut into parts of 32 leaves, one job each. */
#define SHRINCS_LAYER_PART_HEIGHT 5u
#define SHRINCS_LAYER_PART_COUNT (1u << (SHRINCS_SPHX_XMSS_HEIGHT - SHRINCS_LAYER_PART_HEIGHT))
/* The only tree of the top layer: its root is in the public key. */
#define SHRINCS_TOP_LAYER (SHRINCS_SPHX_LAYER_COUNT - 1u)
/* The values that a signature shows of a FORS tree: the secret of its leaf, then one node for each level. */
#define SHRINCS_FORS_TREE_VALUES (SHRINCS_SPHX_FORS_HEIGHT + 1u)

SHRINCS_STATIC_ASSERT(SHRINCS_SPHX_FORS_COUNT + SHRINCS_SPHX_LAYER_COUNT * SHRINCS_LAYER_PART_COUNT <= SHRINCS_MAX_JOBS,
                      a_stateless_signature_fits_the_jobs);

/* The nodes of a layer that a signature shows: one for each level of its tree. */
typedef struct shrincs_layer_path {
    shrincs_hash_value nodes[SHRINCS_SPHX_XMSS_HEIGHT];
} shrincs_layer_path;

/* One FORS tree, as far as a signature needs it. */
typedef struct shrincs_fors_tree {
    shrincs_hash_value values[SHRINCS_FORS_TREE_VALUES];
    shrincs_hash_value root;
} shrincs_fors_tree;

/* The tree of one layer, as far as a signature needs it. */
typedef struct shrincs_layer_tree {
    shrincs_layer_path path;
    shrincs_hash_value root;
} shrincs_layer_tree;

/* Every tree of one signature. */
typedef struct shrincs_stateless_trees {
    shrincs_fors_tree fors[SHRINCS_SPHX_FORS_COUNT];
    shrincs_layer_tree layers[SHRINCS_SPHX_LAYER_COUNT];
} shrincs_stateless_trees;

/* The leaf that signs in the tree of a layer. */
typedef struct shrincs_layer_leaf {
    shrincs_address_prefix tree;
    uint32_t keypair_index;
} shrincs_layer_leaf;

/* The leaf of layer `layer`: the lowest bits of the index of the tree below, whose other bits are its tree. */
static shrincs_layer_leaf shrincs_leaf_of_layer(const shrincs_stateless_digest_fields *fields, unsigned layer) {
    uint64_t tree_index = fields->tree_index;
    uint32_t keypair_index = fields->leaf_index;
    for (unsigned below = 0; below < layer; below++) {
        keypair_index = (uint32_t)(tree_index % ((uint64_t)1 << SHRINCS_SPHX_XMSS_HEIGHT));
        tree_index >>= SHRINCS_SPHX_XMSS_HEIGHT;
    }
    shrincs_layer_leaf leaf = {{(uint8_t)layer, tree_index}, keypair_index};
    return leaf;
}

/* The WOTS-TW keys of a tree of the hypertree. */
static shrincs_leaf_source shrincs_layer_leaves(const unsigned char *secret_seed, shrincs_address_prefix tree) {
    shrincs_leaf_source source;
    memset(&source, 0, sizeof(source));
    source.kind = SHRINCS_LEAVES_WOTS_TW;
    source.secret_seed = secret_seed;
    source.tree = tree;
    return source;
}

/* The root of the part `part` of the tree of a layer, and the first nodes of the path when it holds the leaf to
 * follow. */
static void shrincs_layer_part_root(shrincs_tweakable_hash *hashes, const shrincs_leaf_source *leaves,
                                    unsigned char root[SHRINCS_HASH_SIZE_BYTES], size_t part,
                                    const shrincs_followed_leaf *followed) {
    shrincs_subtree subtree = {SHRINCS_LAYER_PART_HEIGHT, (uint64_t)part << SHRINCS_LAYER_PART_HEIGHT};
    shrincs_hash_value nodes[SHRINCS_WOTS_CHUNK_LEAVES];
    shrincs_chunk_room room = {nodes, SHRINCS_WOTS_CHUNK_HEIGHT};
    shrincs_subtree_root(hashes, leaves, root, subtree, followed, room);
}

/* The trees being computed: the FORS trees first, one job each, then the parts of the trees of the layers. */
typedef struct shrincs_stateless_work {
    const shrincs_tweakable_hash *hashes;
    const unsigned char *secret_seed;
    const shrincs_stateless_digest_fields *fields;
    uint16_t fors_indexes[SHRINCS_SPHX_FORS_COUNT];
    shrincs_hash_value part_roots[SHRINCS_SPHX_LAYER_COUNT][SHRINCS_LAYER_PART_COUNT];
    shrincs_stateless_trees *trees;
} shrincs_stateless_work;

/* fors_sign for one tree: the secret of the leaf that signs, its path, and the root of the tree. */
static void shrincs_compute_fors_tree(const shrincs_stateless_work *work, shrincs_tweakable_hash *hashes,
                                      uint32_t tree_number) {
    shrincs_layer_leaf bottom = shrincs_leaf_of_layer(work->fields, 0);
    shrincs_leaf_source leaves;
    memset(&leaves, 0, sizeof(leaves));
    leaves.kind = SHRINCS_LEAVES_FORS;
    leaves.secret_seed = work->secret_seed;
    leaves.tree = bottom.tree;
    leaves.keypair_index = bottom.keypair_index;
    uint32_t first_leaf_index = tree_number << SHRINCS_SPHX_FORS_HEIGHT;
    uint32_t leaf_index = first_leaf_index + work->fors_indexes[tree_number];
    shrincs_fors_tree *tree = &work->trees->fors[tree_number];
    shrincs_address secret_address = shrincs_address_fors_prf(bottom.tree, bottom.keypair_index, leaf_index);
    shrincs_chain_hash(hashes, tree->values[0].bytes, &secret_address, work->secret_seed);
    shrincs_followed_leaf followed = {leaf_index, &tree->values[1]};
    shrincs_subtree whole_tree = {SHRINCS_SPHX_FORS_HEIGHT, first_leaf_index};
    shrincs_hash_value nodes[SHRINCS_FORS_CHUNK_LEAVES];
    shrincs_chunk_room room = {nodes, SHRINCS_FORS_CHUNK_HEIGHT};
    shrincs_subtree_root(hashes, &leaves, tree->root.bytes, whole_tree, &followed, room);
}

/* One part of the tree of a layer. */
static void shrincs_compute_layer_part(shrincs_stateless_work *work, shrincs_tweakable_hash *hashes, unsigned layer,
                                       size_t part) {
    shrincs_layer_leaf leaf = shrincs_leaf_of_layer(work->fields, layer);
    shrincs_leaf_source leaves = shrincs_layer_leaves(work->secret_seed, leaf.tree);
    shrincs_followed_leaf followed = {leaf.keypair_index, work->trees->layers[layer].path.nodes};
    shrincs_layer_part_root(hashes, &leaves, work->part_roots[layer][part].bytes, part, &followed);
}

static uint64_t shrincs_stateless_job(void *work_of_the_trees, size_t number) {
    shrincs_stateless_work *work = work_of_the_trees;
    shrincs_tweakable_hash hashes = *work->hashes;
    hashes.hashing.compressions = 0;
    if (number < SHRINCS_SPHX_FORS_COUNT) {
        shrincs_compute_fors_tree(work, &hashes, (uint32_t)number);
    } else {
        size_t layer_part = number - SHRINCS_SPHX_FORS_COUNT;
        shrincs_compute_layer_part(work, &hashes, (unsigned)(layer_part / SHRINCS_LAYER_PART_COUNT),
                                   layer_part % SHRINCS_LAYER_PART_COUNT);
    }
    return hashes.hashing.compressions;
}

/* The end of the path in the tree of a layer, and its root, from the roots of its parts. */
static void shrincs_join_layer_parts(shrincs_stateless_work *work, shrincs_tweakable_hash *hashes, unsigned layer) {
    shrincs_layer_leaf leaf = shrincs_leaf_of_layer(work->fields, layer);
    shrincs_leaf_source leaves = shrincs_layer_leaves(work->secret_seed, leaf.tree);
    shrincs_layer_tree *tree = &work->trees->layers[layer];
    shrincs_followed_leaf followed = {leaf.keypair_index, tree->path.nodes};
    shrincs_climbed_levels levels = {SHRINCS_LAYER_PART_HEIGHT, SHRINCS_SPHX_XMSS_HEIGHT, 0};
    shrincs_climb_levels(hashes, &leaves, work->part_roots[layer], levels, &followed);
    tree->root = work->part_roots[layer][0];
}

/*
 * Every tree of the signature that `fields` describes. The top one is not computed when `known_top` gives the path
 * of its leaf: its root is then `stateless_root`, and the signature is held to it. Returns 0 when a job has not
 * run.
 */
static int shrincs_compute_stateless_trees(shrincs_tweakable_hash *hashes, const unsigned char *secret_seed,
                                           const shrincs_stateless_digest_fields *fields,
                                           const shrincs_layer_path *known_top,
                                           const unsigned char stateless_root[SHRINCS_HASH_SIZE_BYTES],
                                           const shrincs_help *help, shrincs_stateless_trees *trees) {
    unsigned computed_layers = known_top == NULL ? SHRINCS_SPHX_LAYER_COUNT : SHRINCS_TOP_LAYER;
    shrincs_stateless_work work;
    work.hashes = hashes;
    work.secret_seed = secret_seed;
    work.fields = fields;
    work.trees = trees;
    shrincs_base_2b(work.fors_indexes, SHRINCS_SPHX_FORS_COUNT, fields->fors_digest, SHRINCS_FORS_DIGEST_SIZE_BYTES,
                    SHRINCS_SPHX_FORS_HEIGHT);
    shrincs_jobs jobs;
    jobs.run = shrincs_stateless_job;
    jobs.work = &work;
    jobs.count = SHRINCS_SPHX_FORS_COUNT + computed_layers * SHRINCS_LAYER_PART_COUNT;
    uint64_t compressions = 0;
    if (!shrincs_run_jobs(&jobs, help, &compressions)) {
        return 0;
    }
    hashes->hashing.compressions += compressions;
    for (unsigned layer = 0; layer < computed_layers; layer++) {
        shrincs_join_layer_parts(&work, hashes, layer);
    }
    if (known_top != NULL) {
        trees->layers[SHRINCS_TOP_LAYER].path = *known_top;
        memcpy(trees->layers[SHRINCS_TOP_LAYER].root.bytes, stateless_root, SHRINCS_HASH_SIZE_BYTES);
    }
    return 1;
}

#endif

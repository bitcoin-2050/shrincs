/* Copyright (c) 2026 Mounir R'Quiba. MIT license, see LICENSE. https://bitcoin2050.org */

/*
 * SHRINCS keys (BIP 363, "SHRINCS Keys", shrincs_keygen): the secret key's fields and key
 * generation.
 */
#ifndef SHRINCS_KEYS_H
#define SHRINCS_KEYS_H

#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include "../include/shrincs.h"
#include "wipe.h"
#include "jobs.h"
#include "params.h"
#include "stateful_tree.h"
#include "stateless_trees.h"
#include "structure.h"
#include "treehash.h"
#include "tweakable.h"

/* Offsets of the secret key's fields: sk_seed || sk_prf || pk_seed || sl_root || sf_structure ||
 * sf_root. */
#define SHRINCS_SECRET_SEED_OFFSET 0u
#define SHRINCS_MESSAGE_SEED_OFFSET SHRINCS_HASH_SIZE_BYTES
#define SHRINCS_SECRET_KEY_PUBLIC_SEED_OFFSET (2u * SHRINCS_HASH_SIZE_BYTES)
#define SHRINCS_SECRET_KEY_STATELESS_ROOT_OFFSET (3u * SHRINCS_HASH_SIZE_BYTES)
#define SHRINCS_STRUCTURE_OFFSET (4u * SHRINCS_HASH_SIZE_BYTES)
#define SHRINCS_SECRET_KEY_STATEFUL_ROOT_OFFSET (4u * SHRINCS_HASH_SIZE_BYTES + 2u)

/* A secret key, read into its fields. Wipe it with shrincs_wipe_bytes when done. */
typedef struct shrincs_secret_key {
    unsigned char secret_seed[SHRINCS_HASH_SIZE_BYTES];
    unsigned char message_seed[SHRINCS_HASH_SIZE_BYTES];
    unsigned char public_seed[SHRINCS_HASH_SIZE_BYTES];
    unsigned char stateless_root[SHRINCS_HASH_SIZE_BYTES];
    shrincs_structure structure;
    unsigned char stateful_root[SHRINCS_HASH_SIZE_BYTES];
} shrincs_secret_key;

/* Reads the 82 bytes of a secret key. Refuses a wrong length, then a structure the BIP does
 * not support. `detail` is never NULL here. */
static shrincs_status shrincs_secret_key_read(shrincs_secret_key *key, const unsigned char *bytes, size_t length,
                                              shrincs_error_detail *detail) {
    if (length != SHRINCS_SECRET_KEY_SIZE_BYTES) {
        detail->length_bytes = length;
        return SHRINCS_SECRET_KEY_LENGTH;
    }
    shrincs_status structure_status =
        shrincs_structure_from_bytes(&key->structure, &bytes[SHRINCS_STRUCTURE_OFFSET], detail);
    if (structure_status != SHRINCS_OK) {
        return structure_status;
    }
    memcpy(key->secret_seed, &bytes[SHRINCS_SECRET_SEED_OFFSET], SHRINCS_HASH_SIZE_BYTES);
    memcpy(key->message_seed, &bytes[SHRINCS_MESSAGE_SEED_OFFSET], SHRINCS_HASH_SIZE_BYTES);
    memcpy(key->public_seed, &bytes[SHRINCS_SECRET_KEY_PUBLIC_SEED_OFFSET], SHRINCS_HASH_SIZE_BYTES);
    memcpy(key->stateless_root, &bytes[SHRINCS_SECRET_KEY_STATELESS_ROOT_OFFSET], SHRINCS_HASH_SIZE_BYTES);
    memcpy(key->stateful_root, &bytes[SHRINCS_SECRET_KEY_STATEFUL_ROOT_OFFSET], SHRINCS_HASH_SIZE_BYTES);
    return SHRINCS_OK;
}

/* The 82 bytes of a secret key. */
static void shrincs_secret_key_write(unsigned char bytes[SHRINCS_SECRET_KEY_SIZE_BYTES],
                                     const shrincs_secret_key *key) {
    memcpy(&bytes[SHRINCS_SECRET_SEED_OFFSET], key->secret_seed, SHRINCS_HASH_SIZE_BYTES);
    memcpy(&bytes[SHRINCS_MESSAGE_SEED_OFFSET], key->message_seed, SHRINCS_HASH_SIZE_BYTES);
    memcpy(&bytes[SHRINCS_SECRET_KEY_PUBLIC_SEED_OFFSET], key->public_seed, SHRINCS_HASH_SIZE_BYTES);
    memcpy(&bytes[SHRINCS_SECRET_KEY_STATELESS_ROOT_OFFSET], key->stateless_root, SHRINCS_HASH_SIZE_BYTES);
    bytes[SHRINCS_STRUCTURE_OFFSET] = key->structure.shape;
    bytes[SHRINCS_STRUCTURE_OFFSET + 1u] = key->structure.depth;
    memcpy(&bytes[SHRINCS_SECRET_KEY_STATEFUL_ROOT_OFFSET], key->stateful_root, SHRINCS_HASH_SIZE_BYTES);
}

/* shrincs_pubkey_from_seckey: pk_seed || sl_root || sf_root. */
static void shrincs_secret_key_public_key(unsigned char public_key[SHRINCS_PUBLIC_KEY_SIZE_BYTES],
                                          const shrincs_secret_key *key) {
    memcpy(public_key, key->public_seed, SHRINCS_HASH_SIZE_BYTES);
    memcpy(&public_key[SHRINCS_HASH_SIZE_BYTES], key->stateless_root, SHRINCS_HASH_SIZE_BYTES);
    memcpy(&public_key[2u * SHRINCS_HASH_SIZE_BYTES], key->stateful_root, SHRINCS_HASH_SIZE_BYTES);
}

/* The WOTS-TW keys of the top tree of the hypertree, whose root is the stateless root. */
static shrincs_leaf_source shrincs_top_leaves(const unsigned char *secret_seed) {
    shrincs_address_prefix top_tree = {(uint8_t)SHRINCS_TOP_LAYER, 0};
    return shrincs_layer_leaves(secret_seed, top_tree);
}

/* What the jobs of a key share: the parts of the top tree first, then those of the stateful one. */
typedef struct shrincs_key_work {
    const shrincs_tweakable_hash *hashes;
    shrincs_leaf_source top_leaves;
    shrincs_hash_value top_part_roots[SHRINCS_LAYER_PART_COUNT];
    shrincs_stateful_tree stateful;
} shrincs_key_work;

SHRINCS_STATIC_ASSERT(SHRINCS_LAYER_PART_COUNT + SHRINCS_MAX_STATEFUL_PARTS <= SHRINCS_MAX_JOBS, a_key_fits_the_jobs);

static uint64_t shrincs_key_job(void *work_of_the_key, size_t number) {
    shrincs_key_work *work = work_of_the_key;
    shrincs_tweakable_hash hashes = *work->hashes;
    hashes.hashing.compressions = 0;
    if (number < SHRINCS_LAYER_PART_COUNT) {
        shrincs_layer_part_root(&hashes, &work->top_leaves, work->top_part_roots[number].bytes, number, NULL);
    } else {
        shrincs_compute_stateful_part(&work->stateful, &hashes, number - SHRINCS_LAYER_PART_COUNT);
    }
    return hashes.hashing.compressions;
}

/* Both roots of a key whose seeds and structure are there; adds the compressions run to `compressions`. Returns 0
 * when a job has not run. */
static int shrincs_compute_roots(shrincs_engine engine, const shrincs_help *help, shrincs_secret_key *key,
                                 uint64_t *compressions) {
    shrincs_tweakable_hash hashes;
    shrincs_tweakable_init(&hashes, engine, key->public_seed);
    shrincs_hash_value stateful_nodes[SHRINCS_MAX_UNBALANCED_LEAVES];
    shrincs_key_work work;
    work.hashes = &hashes;
    work.top_leaves = shrincs_top_leaves(key->secret_seed);
    work.stateful.secret_seed = key->secret_seed;
    work.stateful.structure = key->structure;
    work.stateful.signing_leaf = NULL;
    work.stateful.nodes = stateful_nodes;
    shrincs_jobs jobs;
    jobs.run = shrincs_key_job;
    jobs.work = &work;
    jobs.count = SHRINCS_LAYER_PART_COUNT + shrincs_stateful_part_count(&work.stateful);
    if (!shrincs_run_jobs(&jobs, help, compressions)) {
        return 0;
    }
    shrincs_climbed_levels last_levels = {SHRINCS_LAYER_PART_HEIGHT, SHRINCS_SPHX_XMSS_HEIGHT, 0};
    shrincs_climb_levels(&hashes, &work.top_leaves, work.top_part_roots, last_levels, NULL);
    memcpy(key->stateless_root, work.top_part_roots[0].bytes, SHRINCS_HASH_SIZE_BYTES);
    shrincs_stateful_root(&work.stateful, &hashes, key->stateful_root);
    *compressions += hashes.hashing.compressions;
    return 1;
}

/* shrincs_keygen: the key of a 48-byte seed and a structure. `compressions` receives the compressions run (the
 * pk_seed block included), to check them against the BIP's "Key Generation" table. */
static shrincs_status shrincs_generate_key(shrincs_engine engine, const shrincs_help *help, shrincs_secret_key *key,
                                           const unsigned char seed[SHRINCS_SEED_SIZE_BYTES],
                                           shrincs_structure structure, uint64_t *compressions) {
    memcpy(key->secret_seed, &seed[0], SHRINCS_HASH_SIZE_BYTES);
    memcpy(key->message_seed, &seed[SHRINCS_HASH_SIZE_BYTES], SHRINCS_HASH_SIZE_BYTES);
    memcpy(key->public_seed, &seed[2u * SHRINCS_HASH_SIZE_BYTES], SHRINCS_HASH_SIZE_BYTES);
    key->structure = structure;
    *compressions = 0;
    return shrincs_compute_roots(engine, help, key, compressions) ? SHRINCS_OK : SHRINCS_JOB_NOT_RUN;
}

#endif

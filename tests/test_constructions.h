/* Copyright (c) 2026 Mounir R'Quiba. MIT license, see LICENSE. https://bitcoin2050.org */

/*
 * Whole constructions - the chains of a key, its public key, the leaves and the nodes of a tree, a climb to a
 * root - on the engine of this processor against the portable one: the same bytes and the same count of
 * compressions, on inputs drawn from a fixed seed.
 */
#ifndef TEST_SHRINCS_CONSTRUCTIONS_H
#define TEST_SHRINCS_CONSTRUCTIONS_H

#include <stdint.h>
#include <string.h>

#include "support/test_framework.h"
#include "test_hashing.h"
#include "test_support.h"

/* The leaves and the parents that one call computes at most here: more than one turn of every inner loop. */
#define DRAWN_NODES 40u
#define DRAWN_KEYS 24u
#define DRAWN_FORESTS 48u
/* The index whose high half is not that of the index before it. */
#define FIRST_INDEX_ON_17_BITS 65536u

/* The same hashes of one drawn key, on the portable engine and on the one of this processor. */
typedef struct engine_pair {
    shrincs_tweakable_hash portable;
    shrincs_tweakable_hash fastest;
} engine_pair;

static engine_pair drawn_engine_pair(uint64_t *random_state) {
    unsigned char public_seed[SHRINCS_HASH_SIZE_BYTES];
    shrincs_test_fill_random(public_seed, sizeof(public_seed), random_state);
    engine_pair hashes;
    shrincs_tweakable_init(&hashes.portable, SHRINCS_ENGINE_PORTABLE, public_seed);
    shrincs_tweakable_init(&hashes.fastest, shrincs_engine_fastest(), public_seed);
    return hashes;
}

/* Both engines have run as many compressions. */
static void check_same_count(test_context *context, const engine_pair *hashes) {
    CHECK_INTEGER(context, hashes->fastest.hashing.compressions, hashes->portable.hashing.compressions);
}

static shrincs_wots_key drawn_wots_key(shrincs_wots_key_kind kind, uint64_t *random_state) {
    shrincs_address_prefix prefix = {(uint8_t)shrincs_test_next_random(random_state),
                                     shrincs_test_next_random(random_state)};
    if (kind == SHRINCS_WOTS_HYPERTREE_LEAF) {
        return shrincs_hypertree_leaf_key(prefix, (uint32_t)shrincs_test_next_random(random_state));
    }
    const unsigned char structure[2] = {SHRINCS_SHAPE_BALANCED, (unsigned char)shrincs_test_next_random(random_state)};
    return shrincs_fxmss_leaf_key(prefix, structure);
}

/* One to four keys of each scheme at once. */
static void test_derived_public_keys_are_those_of_the_portable_engine(test_context *context) {
    static const shrincs_wots_key_kind kinds[2] = {SHRINCS_WOTS_HYPERTREE_LEAF, SHRINCS_WOTS_FXMSS_LEAF};
    uint64_t random_state = UINT64_C(0x5348524e43540001);
    for (size_t round = 0; round < DRAWN_KEYS; round++) {
        size_t key_count = 1u + round % SHRINCS_MAX_LANES;
        engine_pair hashes = drawn_engine_pair(&random_state);
        unsigned char secret_seed[SHRINCS_HASH_SIZE_BYTES];
        shrincs_test_fill_random(secret_seed, sizeof(secret_seed), &random_state);
        for (size_t kind = 0; kind < 2u; kind++) {
            shrincs_wots_key keys[SHRINCS_MAX_LANES];
            for (size_t key = 0; key < key_count; key++) {
                keys[key] = drawn_wots_key(kinds[kind], &random_state);
            }
            shrincs_hash_value expected[SHRINCS_MAX_LANES];
            shrincs_hash_value obtained[SHRINCS_MAX_LANES];
            shrincs_wots_public_keys(&hashes.portable, secret_seed, keys, key_count, expected);
            shrincs_wots_public_keys(&hashes.fastest, secret_seed, keys, key_count, obtained);
            CHECK_BYTES(context, obtained[0].bytes, expected[0].bytes, key_count * SHRINCS_HASH_SIZE_BYTES);
            check_same_count(context, &hashes);
        }
    }
}

/* The values of a signature at drawn indexes, then the public key that they lead to: that of the key itself. */
static void test_inverse_the_values_of_a_signature_lead_back_to_the_public_key(test_context *context) {
    uint64_t random_state = UINT64_C(0x5348524e43540002);
    for (size_t round = 0; round < DRAWN_KEYS; round++) {
        engine_pair hashes = drawn_engine_pair(&random_state);
        unsigned char secret_seed[SHRINCS_HASH_SIZE_BYTES];
        unsigned char message[SHRINCS_HASH_SIZE_BYTES];
        shrincs_test_fill_random(secret_seed, sizeof(secret_seed), &random_state);
        shrincs_test_fill_random(message, sizeof(message), &random_state);
        shrincs_wots_key key = drawn_wots_key(SHRINCS_WOTS_HYPERTREE_LEAF, &random_state);
        uint8_t indexes[SHRINCS_WOTS_TW_CHAIN_COUNT];
        shrincs_wots_tw_message_to_indexes(indexes, message);
        shrincs_hash_value expected[SHRINCS_WOTS_TW_CHAIN_COUNT];
        shrincs_hash_value obtained[SHRINCS_WOTS_TW_CHAIN_COUNT];
        shrincs_wots_sign_chains(&hashes.portable, secret_seed, &key, indexes, expected);
        shrincs_wots_sign_chains(&hashes.fastest, secret_seed, &key, indexes, obtained);
        CHECK_BYTES(context, obtained[0].bytes, expected[0].bytes, sizeof(expected));
        shrincs_hash_value public_key;
        unsigned char implied[SHRINCS_HASH_SIZE_BYTES];
        shrincs_wots_public_keys(&hashes.portable, secret_seed, &key, 1u, &public_key);
        shrincs_wots_public_keys(&hashes.fastest, secret_seed, &key, 1u, &public_key);
        shrincs_wots_tw_public_key_in_tree(&hashes.portable, implied, obtained[0].bytes, message, &key.prefix,
                                           key.keypair_index);
        CHECK_BYTES(context, implied, public_key.bytes, sizeof(implied));
        shrincs_wots_tw_public_key_in_tree(&hashes.fastest, implied, obtained[0].bytes, message, &key.prefix,
                                           key.keypair_index);
        CHECK_BYTES(context, implied, public_key.bytes, sizeof(implied));
        check_same_count(context, &hashes);
    }
}

/* One bit changed in any chain value gives another public key, the same on both engines. */
static void test_breaking_a_changed_chain_value_leads_to_another_public_key(test_context *context) {
    uint64_t random_state = UINT64_C(0x5348524e43540003);
    engine_pair hashes = drawn_engine_pair(&random_state);
    unsigned char chain_values[SHRINCS_WOTS_TW_CHAINS_SIZE_BYTES];
    unsigned char message[SHRINCS_HASH_SIZE_BYTES];
    shrincs_test_fill_random(chain_values, sizeof(chain_values), &random_state);
    shrincs_test_fill_random(message, sizeof(message), &random_state);
    shrincs_address_prefix tree = {1u, 77u};
    unsigned char unchanged[SHRINCS_HASH_SIZE_BYTES];
    shrincs_wots_tw_public_key_in_tree(&hashes.fastest, unchanged, chain_values, message, &tree, 5u);
    shrincs_wots_tw_public_key_in_tree(&hashes.portable, unchanged, chain_values, message, &tree, 5u);
    for (size_t chain = 0; chain < SHRINCS_WOTS_TW_CHAIN_COUNT; chain++) {
        unsigned char expected[SHRINCS_HASH_SIZE_BYTES];
        unsigned char obtained[SHRINCS_HASH_SIZE_BYTES];
        chain_values[SHRINCS_HASH_SIZE_BYTES * chain + chain % SHRINCS_HASH_SIZE_BYTES] ^= 1u;
        shrincs_wots_tw_public_key_in_tree(&hashes.portable, expected, chain_values, message, &tree, 5u);
        shrincs_wots_tw_public_key_in_tree(&hashes.fastest, obtained, chain_values, message, &tree, 5u);
        CHECK_BYTES(context, obtained, expected, sizeof(expected));
        CHECK(context, memcmp(obtained, unchanged, sizeof(unchanged)) != 0);
        chain_values[SHRINCS_HASH_SIZE_BYTES * chain + chain % SHRINCS_HASH_SIZE_BYTES] ^= 1u;
    }
    check_same_count(context, &hashes);
}

/* The smallest counter, its indexes and the count of hashes are those of the portable engine, whatever the digest. */
static void test_derived_the_counter_found_is_the_smallest_one(test_context *context) {
    uint64_t random_state = UINT64_C(0x5348524e4354000b);
    uint16_t largest_counter = 0;
    for (size_t round = 0; round < 4u * DRAWN_KEYS; round++) {
        engine_pair hashes = drawn_engine_pair(&random_state);
        unsigned char digest[SHRINCS_SHA256_DIGEST_SIZE_BYTES];
        shrincs_test_fill_random(digest, sizeof(digest), &random_state);
        shrincs_address_prefix leaf = {(uint8_t)round, shrincs_test_next_random(&random_state)};
        uint16_t expected = 0;
        uint16_t obtained = 0;
        uint8_t expected_indexes[SHRINCS_WOTS_C_CHAIN_COUNT];
        uint8_t indexes[SHRINCS_WOTS_C_CHAIN_COUNT];
        CHECK(context, shrincs_grind_counter(&hashes.portable, &expected, expected_indexes, digest, leaf));
        CHECK(context, shrincs_grind_counter(&hashes.fastest, &obtained, indexes, digest, leaf));
        CHECK_INTEGER(context, obtained, expected);
        CHECK_BYTES(context, indexes, expected_indexes, sizeof(indexes));
        check_same_count(context, &hashes);
        largest_counter = obtained > largest_counter ? obtained : largest_counter;
    }
    CHECK(context, largest_counter > UINT8_MAX);
}

/* The FORS trees of a drawn key. */
static shrincs_leaf_source drawn_fors_leaves(const unsigned char *secret_seed, uint64_t *random_state) {
    shrincs_leaf_source source;
    memset(&source, 0, sizeof(source));
    source.kind = SHRINCS_LEAVES_FORS;
    source.secret_seed = secret_seed;
    source.tree.index = shrincs_test_next_random(random_state);
    source.keypair_index = (uint32_t)shrincs_test_next_random(random_state);
    return source;
}

/* From one leaf to DRAWN_NODES, wherever 65,536 falls among them: the index then changes in both words that hold
 * it. The nodes after the last leaf are not touched. */
static void test_derived_fors_leaves_are_right_on_both_sides_of_65536(test_context *context) {
    uint64_t random_state = UINT64_C(0x5348524e43540004);
    engine_pair hashes = drawn_engine_pair(&random_state);
    unsigned char secret_seed[SHRINCS_HASH_SIZE_BYTES];
    shrincs_test_fill_random(secret_seed, sizeof(secret_seed), &random_state);
    shrincs_leaf_source source = drawn_fors_leaves(secret_seed, &random_state);
    for (size_t leaf_count = 1; leaf_count <= DRAWN_NODES; leaf_count++) {
        const uint64_t first_indexes[3] = {0, FIRST_INDEX_ON_17_BITS - leaf_count / 2u,
                                           FIRST_INDEX_ON_17_BITS + 8u * leaf_count + 1u};
        for (size_t i = 0; i < 3u; i++) {
            shrincs_hash_value expected[DRAWN_NODES];
            shrincs_hash_value obtained[DRAWN_NODES];
            shrincs_test_fill_random(expected[0].bytes, sizeof(expected), &random_state);
            memcpy(obtained, expected, sizeof(obtained));
            shrincs_source_leaves(&source, &hashes.portable, first_indexes[i], expected, leaf_count);
            shrincs_source_leaves(&source, &hashes.fastest, first_indexes[i], obtained, leaf_count);
            CHECK(context, memcmp(obtained, expected, sizeof(expected)) == 0);
            check_same_count(context, &hashes);
        }
    }
}

/* The parents of drawn nodes, for the three kinds of trees, at every height, and any number of them. The nodes
 * after the last parent are not touched but for the children that the call reads. */
static void test_derived_parents_are_right_at_every_height_and_count(test_context *context) {
    static const shrincs_leaf_source_kind kinds[3] = {SHRINCS_LEAVES_WOTS_TW, SHRINCS_LEAVES_WOTS_C,
                                                      SHRINCS_LEAVES_FORS};
    uint64_t random_state = UINT64_C(0x5348524e43540005);
    engine_pair hashes = drawn_engine_pair(&random_state);
    shrincs_leaf_source source = drawn_fors_leaves(NULL, &random_state);
    for (size_t parent_count = 1; parent_count <= DRAWN_NODES; parent_count++) {
        source.kind = kinds[parent_count % 3u];
        uint32_t height = 1u + (uint32_t)parent_count % SHRINCS_SPHX_FORS_HEIGHT;
        const uint64_t first_indexes[2] = {parent_count, FIRST_INDEX_ON_17_BITS - parent_count / 2u};
        for (size_t i = 0; i < 2u; i++) {
            shrincs_hash_value expected[2u * DRAWN_NODES];
            shrincs_hash_value obtained[2u * DRAWN_NODES];
            shrincs_test_fill_random(expected[0].bytes, sizeof(expected), &random_state);
            memcpy(obtained, expected, sizeof(obtained));
            shrincs_combine_level(&hashes.portable, &source, expected, expected, height, first_indexes[i],
                                  parent_count);
            shrincs_combine_level(&hashes.fastest, &source, obtained, obtained, height, first_indexes[i], parent_count);
            CHECK(context, memcmp(obtained, expected, sizeof(expected)) == 0);
            check_same_count(context, &hashes);
        }
    }
}

/* The climb from every leaf of an XMSS tree, whose index says at each level which child is the left one. */
static void test_derived_a_climb_from_each_leaf_reaches_the_root_of_the_portable_engine(test_context *context) {
    uint64_t random_state = UINT64_C(0x5348524e43540006);
    engine_pair hashes = drawn_engine_pair(&random_state);
    unsigned char path[SHRINCS_SPHX_XMSS_HEIGHT * SHRINCS_HASH_SIZE_BYTES];
    unsigned char leaf[SHRINCS_HASH_SIZE_BYTES];
    shrincs_test_fill_random(path, sizeof(path), &random_state);
    shrincs_test_fill_random(leaf, sizeof(leaf), &random_state);
    shrincs_address_prefix tree = {3u, shrincs_test_next_random(&random_state)};
    for (uint32_t index = 0; index < (UINT32_C(1) << SHRINCS_SPHX_XMSS_HEIGHT); index++) {
        unsigned char expected[SHRINCS_HASH_SIZE_BYTES];
        unsigned char obtained[SHRINCS_HASH_SIZE_BYTES];
        shrincs_xmss_root_in_tree(&hashes.portable, expected, leaf, index, &tree, path);
        shrincs_xmss_root_in_tree(&hashes.fastest, obtained, leaf, index, &tree, path);
        CHECK_BYTES(context, obtained, expected, sizeof(expected));
        check_same_count(context, &hashes);
    }
}

/* The climb in the tree of the stateful signatures, from leaves of every depth and of any index that fits it. */
static void test_derived_a_climb_from_any_depth_reaches_the_root_of_the_portable_engine(test_context *context) {
    uint64_t random_state = UINT64_C(0x5348524e4354000d);
    engine_pair hashes = drawn_engine_pair(&random_state);
    static unsigned char path[SHRINCS_FXMSS_HEIGHT * SHRINCS_HASH_SIZE_BYTES];
    unsigned char leaf_public_key[SHRINCS_HASH_SIZE_BYTES];
    shrincs_test_fill_random(path, sizeof(path), &random_state);
    shrincs_test_fill_random(leaf_public_key, sizeof(leaf_public_key), &random_state);
    for (size_t depth = 1; depth <= SHRINCS_FXMSS_HEIGHT; depth++) {
        uint32_t drawn_index = (uint32_t)shrincs_test_next_random(&random_state);
        uint32_t index = depth < SHRINCS_FXMSS_INDEX_BITS ? drawn_index % (UINT32_C(1) << depth) : drawn_index;
        shrincs_fxmss_leaf leaf = {(uint8_t)(SHRINCS_FXMSS_HEIGHT - depth), index};
        unsigned char expected[SHRINCS_HASH_SIZE_BYTES];
        unsigned char obtained[SHRINCS_HASH_SIZE_BYTES];
        shrincs_fxmss_root_from_leaf(&hashes.portable, expected, leaf_public_key, &leaf, path, depth);
        shrincs_fxmss_root_from_leaf(&hashes.fastest, obtained, leaf_public_key, &leaf, path, depth);
        CHECK_BYTES(context, obtained, expected, sizeof(expected));
        check_same_count(context, &hashes);
    }
}

/* The ten trees of drawn FORS signatures, then the same with one bit changed in one tree. */
static void test_derived_a_forest_gives_the_public_key_of_the_portable_engine(test_context *context) {
    uint64_t random_state = UINT64_C(0x5348524e43540007);
    for (size_t round = 0; round < DRAWN_FORESTS; round++) {
        engine_pair hashes = drawn_engine_pair(&random_state);
        unsigned char signature[SHRINCS_FORS_SIGNATURE_SIZE_BYTES];
        unsigned char digest[SHRINCS_FORS_DIGEST_SIZE_BYTES];
        shrincs_test_fill_random(signature, sizeof(signature), &random_state);
        shrincs_test_fill_random(digest, sizeof(digest), &random_state);
        shrincs_fors_tree_signature trees[SHRINCS_SPHX_FORS_COUNT];
        for (size_t tree = 0; tree < SHRINCS_SPHX_FORS_COUNT; tree++) {
            trees[tree].preimage = &signature[tree * SHRINCS_FORS_TREE_SIGNATURE_SIZE_BYTES];
            trees[tree].authentication_path = trees[tree].preimage + SHRINCS_HASH_SIZE_BYTES;
        }
        shrincs_address_prefix bottom_tree = {0, shrincs_test_next_random(&random_state)};
        uint32_t keypair_index = (uint32_t)shrincs_test_next_random(&random_state);
        unsigned char expected[SHRINCS_HASH_SIZE_BYTES];
        unsigned char obtained[SHRINCS_HASH_SIZE_BYTES];
        unsigned char before_the_change[SHRINCS_HASH_SIZE_BYTES];
        shrincs_fors_public_key_in_tree(&hashes.portable, expected, trees, digest, &bottom_tree, keypair_index);
        shrincs_fors_public_key_in_tree(&hashes.fastest, obtained, trees, digest, &bottom_tree, keypair_index);
        CHECK_BYTES(context, obtained, expected, sizeof(expected));
        memcpy(before_the_change, obtained, sizeof(obtained));
        size_t changed_tree = round % SHRINCS_SPHX_FORS_COUNT;
        signature[changed_tree * SHRINCS_FORS_TREE_SIGNATURE_SIZE_BYTES + round * 4u] ^= 0x10u;
        shrincs_fors_public_key_in_tree(&hashes.portable, expected, trees, digest, &bottom_tree, keypair_index);
        shrincs_fors_public_key_in_tree(&hashes.fastest, obtained, trees, digest, &bottom_tree, keypair_index);
        CHECK_BYTES(context, obtained, expected, sizeof(expected));
        CHECK(context, memcmp(obtained, before_the_change, sizeof(obtained)) != 0);
        check_same_count(context, &hashes);
    }
}

#if SHRINCS_HAS_INSTRUCTION_ENGINE

/* Whether this processor has the instructions of an engine. A test that calls one itself has nothing to run without
 * them: the library then answers the portable engine. */
static int has_the_instructions(test_context *context) {
    shrincs_engine fastest = shrincs_engine_fastest();
    CHECK(context, shrincs_engine_is_compiled(fastest));
    return fastest != SHRINCS_ENGINE_PORTABLE;
}

/* Each chain alone, by the portable engine, from its value at a start index. */
static void walk_alone(shrincs_tweakable_hash *portable, const shrincs_address *address, const uint8_t *start_indexes,
                       const uint8_t *step_counts, size_t chain_count, shrincs_hash_value *values) {
    for (size_t chain = 0; chain < chain_count; chain++) {
        shrincs_address chain_address = shrincs_address_with_chain_index(*address, (uint32_t)chain);
        one_chain_at_a_time(portable, values[chain].bytes, chain_address, start_indexes[chain], step_counts[chain]);
    }
}

/* Drawn addresses of a key, each with chain 0 and hash 0, as the library makes them. */
static shrincs_key_addresses drawn_addresses(uint64_t *random_state) {
    shrincs_wots_key key = drawn_wots_key(SHRINCS_WOTS_HYPERTREE_LEAF, random_state);
    return shrincs_wots_key_addresses(&key);
}

/* The first `chain_count` chains of a key: from their secrets, each for its number of steps, then from there to their
 * ends and to the public key. */
static void check_same_chains(test_context *context, engine_pair *hashes, const uint8_t *step_counts,
                              size_t chain_count, uint64_t *random_state) {
    static const uint8_t first_indexes[SHRINCS_WOTS_TW_CHAIN_COUNT] = {0};
    const shrincs_sha256_state *start = &hashes->fastest.seeded_state;
    shrincs_key_addresses key = drawn_addresses(random_state);
    unsigned char secret_seed[SHRINCS_HASH_SIZE_BYTES];
    shrincs_test_fill_random(secret_seed, sizeof(secret_seed), random_state);
    shrincs_hash_value expected[SHRINCS_WOTS_TW_CHAIN_COUNT];
    for (size_t chain = 0; chain < chain_count; chain++) {
        shrincs_address address = shrincs_address_with_chain_index(key.secrets, (uint32_t)chain);
        shrincs_chain_hash(&hashes->portable, expected[chain].bytes, &address, secret_seed);
    }
    walk_alone(&hashes->portable, &key.chains, first_indexes, step_counts, chain_count, expected);
    shrincs_hash_value obtained[SHRINCS_WOTS_TW_CHAIN_COUNT];
    hashes->fastest.hashing.compressions += SHRINCS_SIDE_BY_SIDE(&hashes->fastest, signature_values)(
        start, secret_seed, &key, step_counts, chain_count, obtained);
    CHECK_BYTES(context, obtained[0].bytes, expected[0].bytes, chain_count * SHRINCS_HASH_SIZE_BYTES);
    uint8_t steps_left[SHRINCS_WOTS_TW_CHAIN_COUNT];
    for (size_t chain = 0; chain < chain_count; chain++) {
        steps_left[chain] = (uint8_t)(SHRINCS_WOTS_TW_CHAIN_LAST_INDEX - step_counts[chain]);
    }
    walk_alone(&hashes->portable, &key.chains, step_counts, steps_left, chain_count, expected);
    unsigned char expected_key[SHRINCS_HASH_SIZE_BYTES];
    unsigned char obtained_key[SHRINCS_HASH_SIZE_BYTES];
    shrincs_compress_values(&hashes->portable, expected_key, &key.public_key, expected[0].bytes,
                            chain_count * SHRINCS_HASH_SIZE_BYTES);
    hashes->fastest.hashing.compressions += SHRINCS_SIDE_BY_SIDE(&hashes->fastest, public_key_from_signature)(
        start, &key.chains, &key.public_key, step_counts, obtained[0].bytes, chain_count, obtained_key);
    CHECK_BYTES(context, obtained_key, expected_key, sizeof(expected_key));
    check_same_count(context, hashes);
}

/* One to 35 chains, all of one length, from 0 to 15 steps, then each of a drawn one: every group is full, or misses
 * one, two or three chains; and lists of one to 35 values, for every place where the padding and the length can fall
 * in the last block of T. */
static void test_derived_walks_of_every_length_and_count_are_those_of_the_portable_engine(test_context *context) {
    if (!has_the_instructions(context)) {
        return;
    }
    uint64_t random_state = UINT64_C(0x5348524e43540008);
    engine_pair hashes = drawn_engine_pair(&random_state);
    for (size_t chain_count = 1; chain_count <= SHRINCS_WOTS_TW_CHAIN_COUNT; chain_count++) {
        uint8_t step_counts[SHRINCS_WOTS_TW_CHAIN_COUNT];
        for (unsigned steps = 0; steps <= SHRINCS_WOTS_TW_CHAIN_LAST_INDEX; steps++) {
            memset(step_counts, (int)steps, sizeof(step_counts));
            check_same_chains(context, &hashes, step_counts, chain_count, &random_state);
        }
        for (size_t round = 0; round < 4u; round++) {
            for (size_t chain = 0; chain < chain_count; chain++) {
                step_counts[chain] = (uint8_t)(shrincs_test_next_random(&random_state) % 16u);
            }
            check_same_chains(context, &hashes, step_counts, chain_count, &random_state);
        }
    }
}

/* No hash has digits that sum to 481: every counter is tried, none is given, and nothing is written. */
static void test_breaking_a_sum_that_no_hash_has_exhausts_the_counters(test_context *context) {
    if (!has_the_instructions(context)) {
        return;
    }
    uint64_t random_state = UINT64_C(0x5348524e4354000c);
    engine_pair hashes = drawn_engine_pair(&random_state);
    shrincs_block block;
    shrincs_test_fill_random(block.bytes, sizeof(block.bytes), &random_state);
    uint32_t counter = 7u;
    unsigned char hash[SHRINCS_HASH_SIZE_BYTES] = {0};
    static const unsigned char untouched[SHRINCS_HASH_SIZE_BYTES] = {0};
    CHECK_INTEGER(context,
                  SHRINCS_SIDE_BY_SIDE(&hashes.fastest, grind)(&hashes.fastest.seeded_state, &block, 481u, 65536u,
                                                               &counter, hash),
                  65536);
    CHECK_INTEGER(context, counter, 65536);
    CHECK_BYTES(context, hash, untouched, sizeof(hash));
}

/* Parents written elsewhere leave their children as they were, and are those that take their place. */
static void test_neutral_parents_written_apart_leave_their_children(test_context *context) {
    uint64_t random_state = UINT64_C(0x5348524e4354000a);
    engine_pair hashes = drawn_engine_pair(&random_state);
    shrincs_leaf_source source = drawn_fors_leaves(NULL, &random_state);
    shrincs_hash_value children[2u * DRAWN_NODES];
    shrincs_test_fill_random(children[0].bytes, sizeof(children), &random_state);
    shrincs_hash_value before[2u * DRAWN_NODES];
    memcpy(before, children, sizeof(before));
    shrincs_hash_value parents[DRAWN_NODES];
    shrincs_combine_level(&hashes.fastest, &source, children, parents, 1u, 0, DRAWN_NODES - 1u);
    CHECK(context, memcmp(children, before, sizeof(before)) == 0);
    shrincs_combine_level(&hashes.fastest, &source, children, children, 1u, 0, DRAWN_NODES - 1u);
    CHECK_BYTES(context, children[0].bytes, parents[0].bytes, (DRAWN_NODES - 1u) * SHRINCS_HASH_SIZE_BYTES);
}

#endif

#endif

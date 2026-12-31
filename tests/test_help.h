/* Copyright (c) 2026 Mounir R'Quiba. MIT license, see LICENSE. https://bitcoin2050.org */

/*
 * The help that a caller may give (shrincs_help): jobs run in another order, or not run, and trees kept from one
 * signature to the next, then changed. Help changes the time and never the bytes; help that is wrong gives a
 * refusal and never a wrong signature.
 */
#ifndef TEST_SHRINCS_HELP_H
#define TEST_SHRINCS_HELP_H

#include <stdint.h>
#include <string.h>

#include "support/test_framework.h"
#include "test_reservation.h"
#include "test_support.h"

/* Room for the kept trees of the structures below: a balanced tree of depth 10 at most. */
#define KEPT_CAPACITY 65536u
/* A job number that no call reaches. */
#define NO_JOB SIZE_MAX

/* A runner of jobs on one thread, that starts with the last one, may leave one out, and notes what it was given. */
typedef struct job_runner {
    size_t left_out;
    /* The batch that misses a job: a signature without state gives two. */
    size_t faulty_batch;
    size_t batches;
    size_t jobs;
} job_runner;

static void run_backwards(void *run_context, size_t job_count, void (*job)(void *job_context, size_t number),
                          void *job_context) {
    job_runner *runner = run_context;
    for (size_t number = job_count; number > 0; number--) {
        if (number - 1u != runner->left_out || runner->batches != runner->faulty_batch) {
            job(job_context, number - 1u);
        }
    }
    /* A number past the last one is no job. */
    job(job_context, job_count);
    runner->batches++;
    runner->jobs += job_count;
}

static job_runner runner_without(size_t left_out, size_t faulty_batch) {
    job_runner runner = {left_out, faulty_batch, 0, 0};
    return runner;
}

static shrincs_help help_of(job_runner *runner, const unsigned char *kept_trees, size_t kept_trees_length) {
    shrincs_help help = {kept_trees, kept_trees_length, runner != NULL ? run_backwards : NULL, runner};
    return help;
}

/* A key and its trees, kept. */
typedef struct kept_signer {
    unsigned char structure[SHRINCS_STRUCTURE_BYTES];
    unsigned char secret_key[SHRINCS_SECRET_KEY_BYTES];
    unsigned char public_key[SHRINCS_PUBLIC_KEY_BYTES];
    unsigned char trees[KEPT_CAPACITY];
    size_t trees_length;
} kept_signer;

static void make_kept_signer(test_context *context, kept_signer *signer, unsigned char shape, unsigned char depth) {
    unsigned char seed[SHRINCS_SEED_BYTES];
    memset(seed, 0x33, sizeof(seed));
    signer->structure[0] = shape;
    signer->structure[1] = depth;
    CHECK_INTEGER(context,
                  shrincs_generate_keys(shrincs_engine_fastest(), seed, signer->structure, signer->secret_key,
                                        signer->public_key, NULL, NULL),
                  SHRINCS_OK);
    signer->trees_length = shrincs_kept_trees_bytes(signer->structure);
    CHECK(context, signer->trees_length > 0 && signer->trees_length <= sizeof(signer->trees));
    CHECK_INTEGER(context,
                  shrincs_keep_trees(shrincs_engine_fastest(), signer->secret_key, SHRINCS_SECRET_KEY_BYTES, NULL,
                                     signer->trees, signer->trees_length, NULL),
                  SHRINCS_OK);
}

/* A signature with help, of the leaf of `counter`, or without state when there is none. */
#define WITHOUT_STATE UINT64_MAX
static shrincs_status sign_with(const kept_signer *signer, uint64_t counter, const shrincs_help *help,
                                unsigned char signature[SHRINCS_SIGNATURE_MAX_BYTES], size_t *signature_length) {
    static const unsigned char message[] = "a message";
    if (counter == WITHOUT_STATE) {
        return shrincs_sign_stateless_with_help(shrincs_engine_fastest(), message, sizeof(message), NULL, 0,
                                                signer->secret_key, SHRINCS_SECRET_KEY_BYTES, NULL, help, signature,
                                                SHRINCS_SIGNATURE_MAX_BYTES, signature_length, NULL);
    }
    shrincs_reservation reservation = reservation_at(counter, signer->public_key);
    return shrincs_sign_stateful_with_help(shrincs_engine_fastest(), message, sizeof(message), NULL, 0,
                                           signer->secret_key, SHRINCS_SECRET_KEY_BYTES, &reservation, help, signature,
                                           SHRINCS_SIGNATURE_MAX_BYTES, signature_length, NULL);
}

/* The signature with every kind of help is the one without any. */
static void check_same_signature(test_context *context, const kept_signer *signer, uint64_t counter) {
    unsigned char expected[SHRINCS_SIGNATURE_MAX_BYTES];
    size_t expected_length = 0;
    CHECK_INTEGER(context, sign_with(signer, counter, NULL, expected, &expected_length), SHRINCS_OK);
    CHECK_INTEGER(context,
                  shrincs_verify(shrincs_engine_fastest(), (const unsigned char *)"a message", 10u, expected,
                                 expected_length, NULL, 0, signer->public_key, SHRINCS_PUBLIC_KEY_BYTES, NULL, NULL),
                  SHRINCS_OK);
    job_runner runner = runner_without(NO_JOB, 0);
    const shrincs_help helps[4] = {help_of(NULL, NULL, 0), help_of(&runner, NULL, 0),
                                   help_of(NULL, signer->trees, signer->trees_length),
                                   help_of(&runner, signer->trees, signer->trees_length)};
    for (size_t i = 0; i < 4u; i++) {
        unsigned char signature[SHRINCS_SIGNATURE_MAX_BYTES];
        size_t signature_length = 0;
        CHECK_INTEGER(context, sign_with(signer, counter, &helps[i], signature, &signature_length), SHRINCS_OK);
        CHECK_INTEGER(context, signature_length, expected_length);
        CHECK_BYTES(context, signature, expected, expected_length);
    }
}

/* Trees of every number of parts, full or not: the first leaf, the last ones, and some between them. */
static void test_passing_help_changes_no_byte_of_a_signature(test_context *context) {
    static const unsigned char structures[9][2] = {{0, 1}, {0, 3}, {0, 15}, {0, 16}, {0, 255},
                                                   {1, 1}, {1, 3}, {1, 5},  {1, 10}};
    static kept_signer signer;
    for (size_t i = 0; i < 9u; i++) {
        make_kept_signer(context, &signer, structures[i][0], structures[i][1]);
        uint64_t last = structures[i][0] == SHRINCS_SHAPE_BALANCED ? ((uint64_t)1 << structures[i][1]) - 1u
                                                                   : (uint64_t)structures[i][1];
        const uint64_t counters[5] = {0, 1u, last / 2u, last - 1u, last};
        for (size_t counter = 0; counter < 5u; counter++) {
            check_same_signature(context, &signer, counters[counter]);
        }
    }
    check_same_signature(context, &signer, WITHOUT_STATE);
}

/* A key made by jobs is the same key, at the same count of compressions. */
static void test_neutral_a_key_made_by_jobs_is_the_same_key(test_context *context) {
    static const unsigned char structures[6][2] = {{0, 1}, {0, 40}, {0, 255}, {1, 2}, {1, 4}, {1, 9}};
    unsigned char seed[SHRINCS_SEED_BYTES];
    memset(seed, 0x51, sizeof(seed));
    for (size_t i = 0; i < 6u; i++) {
        unsigned char expected_secret[SHRINCS_SECRET_KEY_BYTES], expected_public[SHRINCS_PUBLIC_KEY_BYTES];
        unsigned char secret_key[SHRINCS_SECRET_KEY_BYTES], public_key[SHRINCS_PUBLIC_KEY_BYTES];
        uint64_t expected_compressions = 0;
        uint64_t compressions = 0;
        CHECK_INTEGER(context,
                      shrincs_generate_keys(shrincs_engine_fastest(), seed, structures[i], expected_secret,
                                            expected_public, &expected_compressions, NULL),
                      SHRINCS_OK);
        job_runner runner = runner_without(NO_JOB, 0);
        shrincs_help help = help_of(&runner, NULL, 0);
        CHECK_INTEGER(context,
                      shrincs_generate_keys_with_help(shrincs_engine_fastest(), seed, structures[i], &help, secret_key,
                                                      public_key, &compressions, NULL),
                      SHRINCS_OK);
        CHECK_BYTES(context, secret_key, expected_secret, sizeof(secret_key));
        CHECK_BYTES(context, public_key, expected_public, sizeof(public_key));
        CHECK_INTEGER(context, compressions, expected_compressions);
        CHECK_INTEGER(context, runner.batches, 1);
        CHECK(context, runner.jobs > 16u && runner.jobs <= SHRINCS_MAX_JOBS);
    }
}

/* Without one of its jobs, no call gives anything: neither a key, nor trees, nor a signature. */
static void test_breaking_a_job_that_has_not_run_is_seen(test_context *context) {
    static kept_signer signer;
    make_kept_signer(context, &signer, SHRINCS_SHAPE_BALANCED, 5u);
    job_runner counted = runner_without(NO_JOB, 0);
    shrincs_help counting = help_of(&counted, NULL, 0);
    unsigned char signature[SHRINCS_SIGNATURE_MAX_BYTES];
    size_t signature_length = 0;
    CHECK_INTEGER(context, sign_with(&signer, 3u, &counting, signature, &signature_length), SHRINCS_OK);
    for (size_t left_out = 0; left_out < counted.jobs; left_out++) {
        job_runner runner = runner_without(left_out, 0);
        shrincs_help help = help_of(&runner, NULL, 0);
        memset(signature, (int)UNTOUCHED_BYTE, sizeof(signature));
        signature_length = 1u;
        CHECK_INTEGER(context, sign_with(&signer, 3u, &help, signature, &signature_length), SHRINCS_JOB_NOT_RUN);
        CHECK_INTEGER(context, signature_length, 0);
        CHECK(context, every_byte_is(signature, sizeof(signature), UNTOUCHED_BYTE));
    }
    unsigned char seed[SHRINCS_SEED_BYTES] = {0};
    unsigned char secret_key[SHRINCS_SECRET_KEY_BYTES], public_key[SHRINCS_PUBLIC_KEY_BYTES];
    memset(secret_key, (int)UNTOUCHED_BYTE, sizeof(secret_key));
    for (size_t left_out = 0; left_out < 20u; left_out++) {
        job_runner runner = runner_without(left_out, 0);
        shrincs_help help = help_of(&runner, NULL, 0);
        CHECK_INTEGER(context,
                      shrincs_generate_keys_with_help(shrincs_engine_fastest(), seed, signer.structure, &help,
                                                      secret_key, public_key, NULL, NULL),
                      SHRINCS_JOB_NOT_RUN);
        CHECK(context, every_byte_is(secret_key, sizeof(secret_key), UNTOUCHED_BYTE));
        runner = runner_without(left_out, 0);
        CHECK_INTEGER(context,
                      shrincs_keep_trees(shrincs_engine_fastest(), signer.secret_key, SHRINCS_SECRET_KEY_BYTES, &help,
                                         signer.trees, signer.trees_length, NULL),
                      SHRINCS_JOB_NOT_RUN);
        CHECK(context, every_byte_is(signer.trees, signer.trees_length, 0));
    }
}

/* With a state, a job that has not run spends the reservation, as every failure that comes after the first job: the
 * same one never signs again. */
static void test_breaking_a_job_that_has_not_run_spends_the_reservation(test_context *context) {
    static kept_signer signer;
    make_kept_signer(context, &signer, SHRINCS_SHAPE_UNBALANCED, 3u);
    shrincs_reservation reservation = reservation_at(1u, signer.public_key);
    job_runner runner = runner_without(0, 0);
    const shrincs_help without_a_job = help_of(&runner, NULL, 0);
    const shrincs_help *const helps[2] = {&without_a_job, NULL};
    static const shrincs_status expected[2] = {SHRINCS_JOB_NOT_RUN, SHRINCS_RESERVATION_ALREADY_USED};
    for (size_t i = 0; i < 2u; i++) {
        unsigned char signature[SHRINCS_SIGNATURE_MAX_BYTES];
        size_t signature_length = 1u;
        CHECK_INTEGER(context,
                      shrincs_sign_stateful_with_help(shrincs_engine_fastest(), NULL, 0, NULL, 0, signer.secret_key,
                                                      SHRINCS_SECRET_KEY_BYTES, &reservation, helps[i], signature,
                                                      sizeof(signature), &signature_length, NULL),
                      expected[i]);
        CHECK_INTEGER(context, signature_length, 0);
    }
}

/* The same for a signature without state, whose trees are computed twice: in the first computation nothing is
 * written, and after the second what the first one wrote is erased. */
static void test_breaking_a_job_that_misses_from_either_computation_is_seen(test_context *context) {
    static kept_signer signer;
    make_kept_signer(context, &signer, SHRINCS_SHAPE_UNBALANCED, 1u);
    static const size_t left_out[4] = {0, 9u, 10u, 73u};
    for (size_t batch = 0; batch < 2u; batch++) {
        for (size_t i = 0; i < 4u; i++) {
            job_runner runner = runner_without(left_out[i], batch);
            shrincs_help help = help_of(&runner, NULL, 0);
            unsigned char signature[SHRINCS_SIGNATURE_MAX_BYTES];
            memset(signature, (int)UNTOUCHED_BYTE, sizeof(signature));
            size_t signature_length = 1u;
            CHECK_INTEGER(context, sign_with(&signer, WITHOUT_STATE, &help, signature, &signature_length),
                          SHRINCS_JOB_NOT_RUN);
            CHECK_INTEGER(context, signature_length, 0);
            CHECK_INTEGER(context, runner.batches, batch + 1u);
            CHECK(context, every_byte_is(signature, sizeof(signature), batch == 0 ? UNTOUCHED_BYTE : 0));
        }
    }
}

/* A bit changed in any node of the stateful tree: a leaf that does not read it signs as before, and one that does
 * gives nothing. */
static void check_changed_stateful_nodes(test_context *context, kept_signer *signer, uint64_t leaf_count) {
    size_t first_byte = SHRINCS_TOP_TREE_NODES * SHRINCS_HASH_SIZE_BYTES;
    size_t refusals = 0;
    for (uint64_t counter = 0; counter < leaf_count; counter++) {
        unsigned char expected[SHRINCS_SIGNATURE_MAX_BYTES];
        size_t expected_length = 0;
        CHECK_INTEGER(context, sign_with(signer, counter, NULL, expected, &expected_length), SHRINCS_OK);
        for (size_t node = first_byte; node < signer->trees_length; node += SHRINCS_HASH_SIZE_BYTES) {
            size_t changed_byte = node + node / SHRINCS_HASH_SIZE_BYTES % SHRINCS_HASH_SIZE_BYTES;
            signer->trees[changed_byte] ^= 4u;
            shrincs_help help = help_of(NULL, signer->trees, signer->trees_length);
            unsigned char signature[SHRINCS_SIGNATURE_MAX_BYTES];
            size_t signature_length = 0;
            shrincs_status status = sign_with(signer, counter, &help, signature, &signature_length);
            signer->trees[changed_byte] ^= 4u;
            if (status == SHRINCS_OK) {
                CHECK_INTEGER(context, signature_length, expected_length);
                CHECK_BYTES(context, signature, expected, expected_length);
                continue;
            }
            refusals++;
            int is_the_root = node + SHRINCS_HASH_SIZE_BYTES == signer->trees_length;
            CHECK_INTEGER(context, status,
                          is_the_root ? SHRINCS_KEPT_TREES_OF_ANOTHER_KEY : SHRINCS_INCONSISTENT_SECRET_KEY);
            CHECK_INTEGER(context, signature_length, 0);
        }
    }
    CHECK(context, refusals > leaf_count);
}

static void test_breaking_a_changed_node_of_the_stateful_tree_never_gives_a_signature(test_context *context) {
    static kept_signer signer;
    make_kept_signer(context, &signer, SHRINCS_SHAPE_UNBALANCED, 4u);
    check_changed_stateful_nodes(context, &signer, 5u);
    make_kept_signer(context, &signer, SHRINCS_SHAPE_BALANCED, 3u);
    check_changed_stateful_nodes(context, &signer, 8u);
}

/* The same for the top tree, on the way of one signature without state. The nodes that it reads are found by what a
 * change does: there is one at each of the nine levels. */
static void test_breaking_a_changed_node_of_the_top_tree_never_gives_a_signature(test_context *context) {
    static kept_signer signer;
    make_kept_signer(context, &signer, SHRINCS_SHAPE_UNBALANCED, 1u);
    unsigned char expected[SHRINCS_SIGNATURE_MAX_BYTES];
    size_t expected_length = 0;
    CHECK_INTEGER(context, sign_with(&signer, WITHOUT_STATE, NULL, expected, &expected_length), SHRINCS_OK);
    const unsigned char *path = &expected[SHRINCS_SL_SIGNATURE_SIZE_BYTES - 9u * SHRINCS_HASH_SIZE_BYTES];
    size_t changed_nodes = 0;
    for (size_t node = 0; node < SHRINCS_TOP_TREE_NODES && changed_nodes < 9u; node++) {
        unsigned char *kept = &signer.trees[node * SHRINCS_HASH_SIZE_BYTES];
        if (memcmp(kept, &path[changed_nodes * SHRINCS_HASH_SIZE_BYTES], SHRINCS_HASH_SIZE_BYTES) != 0) {
            continue;
        }
        kept[changed_nodes] ^= 0x80u;
        shrincs_help help = help_of(NULL, signer.trees, signer.trees_length);
        unsigned char signature[SHRINCS_SIGNATURE_MAX_BYTES];
        memset(signature, (int)UNTOUCHED_BYTE, sizeof(signature));
        size_t signature_length = 1u;
        CHECK_INTEGER(context, sign_with(&signer, WITHOUT_STATE, &help, signature, &signature_length),
                      SHRINCS_COMPUTATION_FAULT);
        CHECK_INTEGER(context, signature_length, 0);
        CHECK(context, every_byte_is(signature, sizeof(signature), 0));
        kept[changed_nodes] ^= 0x80u;
        changed_nodes++;
    }
    CHECK_INTEGER(context, changed_nodes, 9);
}

/* Trees of another length, of another key, or with a changed root are refused before anything is signed: the
 * reservation signs afterwards. */
static void test_breaking_kept_trees_that_are_not_those_of_the_key_are_refused(test_context *context) {
    static kept_signer signer;
    make_kept_signer(context, &signer, SHRINCS_SHAPE_UNBALANCED, 2u);
    shrincs_reservation reservation = reservation_at(1u, signer.public_key);
    unsigned char signature[SHRINCS_SIGNATURE_MAX_BYTES];
    size_t signature_length = 0;
    shrincs_error_detail detail;
    const size_t wrong_lengths[3] = {0, signer.trees_length - SHRINCS_HASH_SIZE_BYTES, signer.trees_length + 1u};
    for (size_t i = 0; i < 3u; i++) {
        shrincs_help help = help_of(NULL, signer.trees, wrong_lengths[i]);
        CHECK_INTEGER(context,
                      shrincs_sign_stateful_with_help(shrincs_engine_fastest(), NULL, 0, NULL, 0, signer.secret_key,
                                                      SHRINCS_SECRET_KEY_BYTES, &reservation, &help, signature,
                                                      sizeof(signature), &signature_length, &detail),
                      SHRINCS_KEPT_TREES_LENGTH);
        CHECK_INTEGER(context, detail.length_bytes, wrong_lengths[i]);
        CHECK_INTEGER(context, detail.expected_length_bytes, signer.trees_length);
    }
    shrincs_help help = help_of(NULL, signer.trees, signer.trees_length);
    const size_t roots[2] = {(SHRINCS_TOP_TREE_NODES - 1u) * SHRINCS_HASH_SIZE_BYTES,
                             signer.trees_length - SHRINCS_HASH_SIZE_BYTES};
    for (size_t root = 0; root < 2u; root++) {
        for (size_t byte = 0; byte < SHRINCS_HASH_SIZE_BYTES; byte++) {
            signer.trees[roots[root] + byte] ^= 1u;
            CHECK_INTEGER(context,
                          shrincs_sign_stateful_with_help(shrincs_engine_fastest(), NULL, 0, NULL, 0, signer.secret_key,
                                                          SHRINCS_SECRET_KEY_BYTES, &reservation, &help, signature,
                                                          sizeof(signature), &signature_length, NULL),
                          SHRINCS_KEPT_TREES_OF_ANOTHER_KEY);
            CHECK_INTEGER(context, sign_with(&signer, WITHOUT_STATE, &help, signature, &signature_length),
                          SHRINCS_KEPT_TREES_OF_ANOTHER_KEY);
            signer.trees[roots[root] + byte] ^= 1u;
        }
    }
    CHECK_INTEGER(context,
                  shrincs_sign_stateful_with_help(shrincs_engine_fastest(), NULL, 0, NULL, 0, signer.secret_key,
                                                  SHRINCS_SECRET_KEY_BYTES, &reservation, &help, signature,
                                                  sizeof(signature), &signature_length, NULL),
                  SHRINCS_OK);
}

/* Keeping the trees checks the key, as shrincs_secret_key_is_consistent does. */
static void test_breaking_trees_are_not_kept_for_a_key_that_is_not_its_own(test_context *context) {
    static kept_signer signer;
    make_kept_signer(context, &signer, SHRINCS_SHAPE_BALANCED, 2u);
    static const size_t offsets[4] = {SHRINCS_SECRET_SEED_OFFSET, SHRINCS_SECRET_KEY_PUBLIC_SEED_OFFSET,
                                      SHRINCS_SECRET_KEY_STATELESS_ROOT_OFFSET,
                                      SHRINCS_SECRET_KEY_STATEFUL_ROOT_OFFSET + SHRINCS_HASH_SIZE_BYTES - 1u};
    const shrincs_engine engine = shrincs_engine_fastest();
    for (size_t i = 0; i < 4u; i++) {
        signer.secret_key[offsets[i]] ^= 1u;
        memset(signer.trees, (int)UNTOUCHED_BYTE, sizeof(signer.trees));
        CHECK_INTEGER(context,
                      shrincs_keep_trees(engine, signer.secret_key, SHRINCS_SECRET_KEY_BYTES, NULL, signer.trees,
                                         signer.trees_length, NULL),
                      SHRINCS_INCONSISTENT_SECRET_KEY);
        CHECK(context, every_byte_is(signer.trees, signer.trees_length, 0));
        CHECK(context, every_byte_is(&signer.trees[signer.trees_length], 64u, UNTOUCHED_BYTE));
        signer.secret_key[offsets[i]] ^= 1u;
    }
    shrincs_error_detail detail;
    CHECK_INTEGER(context,
                  shrincs_keep_trees(engine, signer.secret_key, SHRINCS_SECRET_KEY_BYTES, NULL, signer.trees,
                                     signer.trees_length - 1u, &detail),
                  SHRINCS_KEPT_TREES_LENGTH);
    CHECK_INTEGER(context, detail.length_bytes, signer.trees_length - 1u);
    CHECK_INTEGER(context, detail.expected_length_bytes, signer.trees_length);
    CHECK_INTEGER(context,
                  shrincs_keep_trees(engine, signer.secret_key, 81u, NULL, signer.trees, signer.trees_length, NULL),
                  SHRINCS_SECRET_KEY_LENGTH);
    CHECK_INTEGER(context,
                  shrincs_keep_trees((shrincs_engine)7, signer.secret_key, SHRINCS_SECRET_KEY_BYTES, NULL, signer.trees,
                                     signer.trees_length, NULL),
                  SHRINCS_ENGINE_UNAVAILABLE);
}

/* A balanced tree deeper than 16 is not kept: it has no length, and no length is accepted for it. */
static void test_derived_the_length_of_kept_trees_follows_the_structure(test_context *context) {
    static const unsigned char structures[8][2] = {{0, 1}, {0, 255}, {1, 1}, {1, 16}, {1, 17}, {1, 33}, {0, 0}, {2, 5}};
    static const size_t node_counts[8] = {1023u + 4u, 1023u + 512u, 1023u + 3u, 1023u + 131071u, 0, 0, 0, 0};
    for (size_t i = 0; i < 8u; i++) {
        CHECK_INTEGER(context, shrincs_kept_trees_bytes(structures[i]), 16u * node_counts[i]);
    }
    static kept_signer signer;
    make_kept_signer(context, &signer, SHRINCS_SHAPE_BALANCED, 1u);
    signer.secret_key[SHRINCS_STRUCTURE_OFFSET + 1u] = 17u;
    CHECK_INTEGER(context,
                  shrincs_keep_trees(shrincs_engine_fastest(), signer.secret_key, SHRINCS_SECRET_KEY_BYTES, NULL,
                                     signer.trees, 0, NULL),
                  SHRINCS_KEPT_TREES_LENGTH);
}

/* Each kept node above the leaves is H of the two below it, at the address of its place: what the layout says. */
static void test_inverse_each_kept_node_is_the_parent_of_two_others(test_context *context) {
    static kept_signer signer;
    make_kept_signer(context, &signer, SHRINCS_SHAPE_UNBALANCED, 9u);
    shrincs_tweakable_hash hashes;
    shrincs_tweakable_init(&hashes, SHRINCS_ENGINE_PORTABLE, signer.public_key);
    const shrincs_hash_value *top = (const shrincs_hash_value *)signer.trees;
    shrincs_address_prefix top_tree = {4u, 0};
    size_t children = 0;
    for (uint32_t height = 1; height <= 9u; height++) {
        uint32_t parent_count = UINT32_C(512) >> height;
        for (uint32_t index = 0; index < parent_count; index++) {
            shrincs_address address = shrincs_address_xmss_tree(top_tree, height, index);
            unsigned char parent[SHRINCS_HASH_SIZE_BYTES];
            const shrincs_hash_value *pair = &top[children + 2u * index];
            shrincs_node_hash(&hashes, parent, &address, pair[0].bytes, pair[1].bytes);
            CHECK_BYTES(context, top[children + 2u * parent_count + index].bytes, parent, sizeof(parent));
        }
        children += 2u * parent_count;
    }
    const shrincs_hash_value *row = &top[1023];
    const shrincs_hash_value *spine = &row[10];
    CHECK_BYTES(context, spine[0].bytes, row[0].bytes, SHRINCS_HASH_SIZE_BYTES);
    for (size_t place = 1; place < 10u; place++) {
        shrincs_address_prefix prefix = {(uint8_t)(255u - 9u + place), 0};
        shrincs_address address = shrincs_address_fxmss_tree(prefix);
        unsigned char parent[SHRINCS_HASH_SIZE_BYTES];
        shrincs_node_hash(&hashes, parent, &address, spine[place - 1u].bytes, row[place].bytes);
        CHECK_BYTES(context, spine[place].bytes, parent, sizeof(parent));
    }
}

/* What a signature without state is put together from: a wrong value, node or root in any of its trees is seen, one
 * at a time. */
static void test_breaking_a_wrong_part_of_any_tree_is_seen_when_the_signature_is_put_together(test_context *context) {
    static kept_signer signer;
    make_kept_signer(context, &signer, SHRINCS_SHAPE_UNBALANCED, 1u);
    shrincs_tweakable_hash hashes;
    shrincs_tweakable_init(&hashes, shrincs_engine_fastest(), &signer.secret_key[32]);
    unsigned char digest[SHRINCS_SHA256_DIGEST_SIZE_BYTES];
    uint64_t random_state = UINT64_C(0x5348524e43540010);
    shrincs_test_fill_random(digest, sizeof(digest), &random_state);
    shrincs_stateless_digest_fields fields;
    shrincs_split_stateless_digest(&fields, digest);
    shrincs_stateless_trees trees;
    CHECK(context, shrincs_compute_stateless_trees(&hashes, signer.secret_key, &fields, NULL, &signer.secret_key[48],
                                                   NULL, &trees));
    unsigned char signature[SHRINCS_SIGNATURE_MAX_BYTES];
    shrincs_signature_writer writer = shrincs_writer_on(signature, SHRINCS_WRITES_FIELDS);
    CHECK(context, shrincs_write_from_trees(&hashes, signer.secret_key, &fields, &trees, &writer));
    CHECK_BYTES(context, trees.layers[SHRINCS_TOP_LAYER].root.bytes, &signer.secret_key[48], SHRINCS_HASH_SIZE_BYTES);
    unsigned char *bytes = (unsigned char *)&trees;
    for (size_t node = 0; node < sizeof(trees); node += SHRINCS_HASH_SIZE_BYTES) {
        bytes[node + 5u] ^= 0x20u;
        writer = shrincs_writer_on(signature, SHRINCS_WRITES_FIELDS);
        CHECK(context, !shrincs_write_from_trees(&hashes, signer.secret_key, &fields, &trees, &writer));
        bytes[node + 5u] ^= 0x20u;
    }
}

/* A changed key gives no signature without state either when it is helped. With threads it is refused as without
 * them. The trees kept from the true key do not have the roots of a changed one, or do not lead there from a changed
 * seed. */
static void test_breaking_no_help_makes_a_changed_key_sign_without_a_state(test_context *context) {
    static kept_signer signer;
    make_kept_signer(context, &signer, SHRINCS_SHAPE_UNBALANCED, 2u);
    static const struct {
        size_t offset;
        shrincs_status status_with_jobs;
        shrincs_status status_with_trees;
    } changes[3] = {
        {SHRINCS_SECRET_SEED_OFFSET, SHRINCS_INCONSISTENT_SECRET_KEY, SHRINCS_COMPUTATION_FAULT},
        {SHRINCS_SECRET_KEY_PUBLIC_SEED_OFFSET, SHRINCS_INCONSISTENT_SECRET_KEY, SHRINCS_COMPUTATION_FAULT},
        {SHRINCS_SECRET_KEY_STATELESS_ROOT_OFFSET, SHRINCS_INCONSISTENT_SECRET_KEY, SHRINCS_KEPT_TREES_OF_ANOTHER_KEY},
    };
    job_runner runner = runner_without(NO_JOB, 0);
    const shrincs_help jobs = help_of(&runner, NULL, 0);
    const shrincs_help kept_trees = help_of(NULL, signer.trees, signer.trees_length);
    for (size_t i = 0; i < 3u; i++) {
        unsigned char signature[SHRINCS_SIGNATURE_MAX_BYTES];
        size_t signature_length = 1u;
        signer.secret_key[changes[i].offset] ^= 1u;
        CHECK_INTEGER(context, sign_with(&signer, WITHOUT_STATE, &jobs, signature, &signature_length),
                      changes[i].status_with_jobs);
        CHECK_INTEGER(context, signature_length, 0);
        signature_length = 1u;
        CHECK_INTEGER(context, sign_with(&signer, WITHOUT_STATE, &kept_trees, signature, &signature_length),
                      changes[i].status_with_trees);
        CHECK_INTEGER(context, signature_length, 0);
        signer.secret_key[changes[i].offset] ^= 1u;
    }
}

/* A runner that changes one bit of the root of a part, once every job of one of the two computations has run: what a
 * fault in any leaf of this part would leave. */
typedef struct disturbing_runner {
    size_t disturbed_batch;
    unsigned layer;
    size_t part;
    size_t batches;
} disturbing_runner;

static void run_then_disturb(void *run_context, size_t job_count, void (*job)(void *job_context, size_t number),
                             void *job_context) {
    disturbing_runner *runner = run_context;
    for (size_t number = 0; number < job_count; number++) {
        job(job_context, number);
    }
    if (runner->batches == runner->disturbed_batch) {
        const shrincs_jobs *jobs = job_context;
        shrincs_stateless_work *work = jobs->work;
        work->part_roots[runner->layer][runner->part].bytes[3] ^= 1u;
    }
    runner->batches++;
}

/* A fault in either computation of the tree of any layer gives no signature. In a part that does not hold the leaf
 * that signs, the signature of the disturbed computation holds together, and still verifies: only the other
 * computation says that it is wrong. */
static void test_breaking_a_fault_in_either_computation_gives_no_signature(test_context *context) {
    static kept_signer signer;
    make_kept_signer(context, &signer, SHRINCS_SHAPE_UNBALANCED, 1u);
    for (unsigned layer = 0; layer < SHRINCS_SPHX_LAYER_COUNT; layer++) {
        /* Two parts: one of them at least does not hold the leaf. */
        static const size_t parts[2] = {1u, 14u};
        for (size_t i = 0; i < 2u; i++) {
            for (size_t batch = 0; batch < 2u; batch++) {
                disturbing_runner runner = {batch, layer, parts[i], 0};
                shrincs_help help = {.run_jobs = run_then_disturb, .run_context = &runner};
                unsigned char signature[SHRINCS_SIGNATURE_MAX_BYTES];
                size_t signature_length = 1u;
                shrincs_status status = sign_with(&signer, WITHOUT_STATE, &help, signature, &signature_length);
                int is_undisturbed = layer == SHRINCS_TOP_LAYER && batch == 1u;
                if (is_undisturbed) {
                    /* The second computation does not read the top tree again. */
                    CHECK_INTEGER(context, status, SHRINCS_OK);
                    continue;
                }
                CHECK_INTEGER(context, status, SHRINCS_COMPUTATION_FAULT);
                CHECK_INTEGER(context, signature_length, 0);
                CHECK(context, every_byte_is(signature, sizeof(signature), 0));
            }
        }
    }
}

/* The path and the root of a leaf are the same whatever the room: a whole tree in one chunk, or one leaf at a time,
 * and a leaf that is elsewhere leaves its path as it was. */
static void test_neutral_the_room_of_a_subtree_changes_nothing(test_context *context) {
    uint64_t random_state = UINT64_C(0x5348524e43540011);
    unsigned char seeds[2u * SHRINCS_HASH_SIZE_BYTES];
    shrincs_test_fill_random(seeds, sizeof(seeds), &random_state);
    shrincs_tweakable_hash hashes;
    shrincs_tweakable_init(&hashes, shrincs_engine_fastest(), seeds);
    shrincs_leaf_source source;
    memset(&source, 0, sizeof(source));
    source.kind = SHRINCS_LEAVES_FORS;
    source.secret_seed = &seeds[SHRINCS_HASH_SIZE_BYTES];
    shrincs_subtree subtree = {6u, 128u};
    for (uint64_t leaf = 128u; leaf < 192u; leaf += 7u) {
        shrincs_hash_value nodes[64], expected_path[6], expected_root;
        shrincs_followed_leaf expected = {leaf, expected_path};
        shrincs_chunk_room whole = {nodes, 6u};
        shrincs_subtree_root(&hashes, &source, expected_root.bytes, subtree, &expected, whole);
        for (uint32_t room_height = 0; room_height < 8u; room_height++) {
            shrincs_hash_value path[6], root;
            shrincs_followed_leaf followed = {leaf, path};
            shrincs_chunk_room room = {nodes, room_height};
            shrincs_subtree_root(&hashes, &source, root.bytes, subtree, &followed, room);
            CHECK_BYTES(context, root.bytes, expected_root.bytes, SHRINCS_HASH_SIZE_BYTES);
            CHECK_BYTES(context, path[0].bytes, expected_path[0].bytes, sizeof(path));
            memset(path, (int)UNTOUCHED_BYTE, sizeof(path));
            followed.index = leaf + 64u;
            shrincs_subtree_root(&hashes, &source, root.bytes, subtree, &followed, room);
            CHECK(context, every_byte_is(path[0].bytes, sizeof(path), UNTOUCHED_BYTE));
        }
    }
}

#endif

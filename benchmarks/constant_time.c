/* Copyright (c) 2026 Mounir R'Quiba. MIT license, see LICENSE. https://bitcoin2050.org */

/*
 * The timing test of the paths of the signer that touch a secret: the digest of a secret
 * message, the chains of a WOTS+C signature under a secret seed, sixty-four FORS leaves under a
 * secret seed, PRF_msg_sf (HMAC keyed by sk_prf), and a leaf of each tree that the creation of a
 * key computes, on every engine of the build. The control is the WOTS+C grinding, whose number of
 * attempts follows the digest: a timing that depends on its input by design, which the test must
 * catch.
 *
 * Usage: constant_time [measurements per operation] [seed]
 */
#include "../src/shrincs.c"

#include <stdio.h>
#include <stdlib.h>

#include "dudect.h"

/* Measurements per operation when no count is given. */
#define DUDECT_DEFAULT_MEASUREMENTS 100000u
/* Seed of the class draws and of the inputs when none is given, so that a run can be
 * repeated. */
#define DUDECT_SEED UINT64_C(0x2026121800290028)
/* The FORS leaves computed per call. */
#define DUDECT_FORS_LEAVES 64u
/* The message of the secret-message digest: one block and a half. */
#define DUDECT_SECRET_MESSAGE_BYTES 96u
/* The stateful leaf that the operations use: its height and index in the tree, and the tree's height. */
#define TIMING_LEAF_HEIGHT 250u
#define TIMING_LEAF_INDEX 1u
#define TIMING_STATEFUL_TREE_HEIGHT 5u
/* The portable engine, and the one on instructions where the processor has it. */
#define TIMING_MAX_ENGINES 2u

/* One secret, whatever the operation takes it for: a message, a seed or a digest. */
typedef struct shrincs_timing_secret {
    unsigned char bytes[DUDECT_SECRET_MESSAGE_BYTES];
} shrincs_timing_secret;

/* The inputs of the operations on one engine. An operation reads its secret in `secrets`, at the place it is given. */
typedef struct shrincs_timing_inputs {
    shrincs_engine engine;
    shrincs_timing_secret secrets[DUDECT_PLACE_COUNT];
    shrincs_timing_secret fixed_secret;
    shrincs_timing_secret random_secrets[DUDECT_RANDOM_SECRET_COUNT];
    unsigned char public_seed[SHRINCS_HASH_SIZE_BYTES];
    uint8_t wots_indexes[SHRINCS_WOTS_C_CHAIN_COUNT];
} shrincs_timing_inputs;

/* Keeps a result alive, so that the compiler cannot drop the measured call. */
static volatile unsigned char timing_sink;

static void timing_secret_message_digest(void *operation_context, size_t place) {
    const shrincs_timing_inputs *inputs = (const shrincs_timing_inputs *)operation_context;
    shrincs_hash_engine hashing;
    shrincs_hash_engine_init(&hashing, inputs->engine);
    unsigned char digest[SHRINCS_SHA256_DIGEST_SIZE_BYTES];
    shrincs_byte_span secret_message = {inputs->secrets[place].bytes, DUDECT_SECRET_MESSAGE_BYTES};
    shrincs_sha256_of_parts(&hashing, &secret_message, 1u, digest);
    timing_sink = digest[0];
}

static void timing_wots_c_signature(void *operation_context, size_t place) {
    const shrincs_timing_inputs *inputs = (const shrincs_timing_inputs *)operation_context;
    shrincs_tweakable_hash hashes;
    shrincs_tweakable_init(&hashes, inputs->engine, inputs->public_seed);
    static const unsigned char structure[2] = {0, TIMING_STATEFUL_TREE_HEIGHT};
    shrincs_address_prefix leaf = {TIMING_LEAF_HEIGHT, TIMING_LEAF_INDEX};
    shrincs_wots_key key = shrincs_fxmss_leaf_key(leaf, structure);
    shrincs_hash_value values[SHRINCS_WOTS_C_CHAIN_COUNT];
    shrincs_wots_sign_chains(&hashes, inputs->secrets[place].bytes, &key, inputs->wots_indexes, values);
    timing_sink = values[0].bytes[0];
}

static void timing_fors_leaves(void *operation_context, size_t place) {
    const shrincs_timing_inputs *inputs = (const shrincs_timing_inputs *)operation_context;
    shrincs_tweakable_hash hashes;
    shrincs_tweakable_init(&hashes, inputs->engine, inputs->public_seed);
    shrincs_leaf_source source;
    memset(&source, 0, sizeof(source));
    source.kind = SHRINCS_LEAVES_FORS;
    source.secret_seed = inputs->secrets[place].bytes;
    source.tree.height = 0;
    source.tree.index = 7u;
    source.keypair_index = 3u;
    shrincs_hash_value leaves[DUDECT_FORS_LEAVES];
    shrincs_source_leaves(&source, &hashes, 0, leaves, DUDECT_FORS_LEAVES);
    timing_sink = leaves[0].bytes[0];
}

static void timing_stateful_randomizer(void *operation_context, size_t place) {
    const shrincs_timing_inputs *inputs = (const shrincs_timing_inputs *)operation_context;
    shrincs_hash_engine hashing;
    shrincs_hash_engine_init(&hashing, inputs->engine);
    static const unsigned char message[] = "a fixed message of the timing test";
    static const unsigned char leaf_position[SHRINCS_LEAF_POSITION_SIZE_BYTES] = {0};
    shrincs_bound_message bound;
    shrincs_bound_message_init(&bound, NULL, 0, inputs->public_seed, message, sizeof(message) - 1u);
    unsigned char randomizer[SHRINCS_HASH_SIZE_BYTES];
    shrincs_stateful_randomizer(&hashing, randomizer, inputs->secrets[place].bytes, inputs->public_seed, leaf_position,
                                &bound);
    timing_sink = randomizer[0];
}

/* One leaf of a tree of the key: every chain, from its secret start to its end. */
static void timing_leaf_of_a_key(const shrincs_timing_inputs *inputs, const shrincs_leaf_source *source) {
    shrincs_tweakable_hash hashes;
    shrincs_tweakable_init(&hashes, inputs->engine, inputs->public_seed);
    shrincs_hash_value leaf;
    shrincs_source_leaves(source, &hashes, TIMING_LEAF_INDEX, &leaf, 1u);
    timing_sink = leaf.bytes[0];
}

static void timing_stateful_leaf(void *operation_context, size_t place) {
    const shrincs_timing_inputs *inputs = (const shrincs_timing_inputs *)operation_context;
    shrincs_leaf_source source;
    memset(&source, 0, sizeof(source));
    source.kind = SHRINCS_LEAVES_WOTS_C;
    source.secret_seed = inputs->secrets[place].bytes;
    source.structure[1] = TIMING_STATEFUL_TREE_HEIGHT;
    source.leaf_height = TIMING_LEAF_HEIGHT;
    timing_leaf_of_a_key(inputs, &source);
}

static void timing_stateless_leaf(void *operation_context, size_t place) {
    const shrincs_timing_inputs *inputs = (const shrincs_timing_inputs *)operation_context;
    shrincs_leaf_source source;
    memset(&source, 0, sizeof(source));
    source.kind = SHRINCS_LEAVES_WOTS_TW;
    source.secret_seed = inputs->secrets[place].bytes;
    source.tree.height = (uint8_t)(SHRINCS_SPHX_LAYER_COUNT - 1u);
    timing_leaf_of_a_key(inputs, &source);
}

/* The control: grinding a digest made of the input; the number of attempts follows it. */
static void timing_grinding_control(void *operation_context, size_t place) {
    const shrincs_timing_inputs *inputs = (const shrincs_timing_inputs *)operation_context;
    shrincs_tweakable_hash hashes;
    shrincs_tweakable_init(&hashes, inputs->engine, inputs->public_seed);
    shrincs_address_prefix leaf = {TIMING_LEAF_HEIGHT, TIMING_LEAF_INDEX};
    uint16_t counter = 0;
    uint8_t indexes[SHRINCS_WOTS_C_CHAIN_COUNT];
    (void)shrincs_grind_counter(&hashes, &counter, indexes, inputs->secrets[place].bytes, leaf);
    timing_sink = (unsigned char)counter;
}

static void timing_put_secret(void *operation_context, size_t place, const dudect_content *content) {
    shrincs_timing_inputs *inputs = (shrincs_timing_inputs *)operation_context;
    const shrincs_timing_secret *secret = content->secret_class == DUDECT_FIXED_CLASS
                                              ? &inputs->fixed_secret
                                              : &inputs->random_secrets[content->random_secret];
    memcpy(&inputs->secrets[place], secret, sizeof(*secret));
}

/* Puts a random secret whatever the class: nothing but the trial can tell the classes apart. */
static void timing_put_same_values(void *operation_context, size_t place, const dudect_content *content) {
    shrincs_timing_inputs *inputs = (shrincs_timing_inputs *)operation_context;
    memcpy(&inputs->secrets[place], &inputs->random_secrets[content->random_secret], sizeof(shrincs_timing_secret));
}

static void timing_draw_bytes(unsigned char *bytes, size_t length, uint64_t *random_state) {
    for (size_t i = 0; i < length; i++) {
        bytes[i] = (unsigned char)dudect_next_random(random_state);
    }
}

/* Draws what every operation of an engine reads: one fixed secret, random ones, and the public values. */
static void timing_prepare(shrincs_timing_inputs *inputs, shrincs_engine engine, uint64_t *random_state) {
    inputs->engine = engine;
    timing_draw_bytes(inputs->fixed_secret.bytes, DUDECT_SECRET_MESSAGE_BYTES, random_state);
    for (size_t secret = 0; secret < DUDECT_RANDOM_SECRET_COUNT; secret++) {
        timing_draw_bytes(inputs->random_secrets[secret].bytes, DUDECT_SECRET_MESSAGE_BYTES, random_state);
    }
    timing_draw_bytes(inputs->public_seed, SHRINCS_HASH_SIZE_BYTES, random_state);
    for (size_t chain = 0; chain < SHRINCS_WOTS_C_CHAIN_COUNT; chain++) {
        inputs->wots_indexes[chain] = (uint8_t)(chain % 16u);
    }
}

/* An operation, and its name on each engine. */
typedef struct shrincs_timing_operation {
    dudect_operation run;
    const char *names[TIMING_MAX_ENGINES];
    int is_control;
} shrincs_timing_operation;

static const shrincs_timing_operation timing_operations[] = {
    {timing_secret_message_digest,
     {"portable: digest of a secret message", "instructions: digest of a secret message"},
     0},
    {timing_wots_c_signature, {"portable: WOTS+C signature chains", "instructions: WOTS+C signature chains"}, 0},
    {timing_fors_leaves, {"portable: 64 FORS leaves", "instructions: 64 FORS leaves"}, 0},
    {timing_stateful_randomizer, {"portable: PRF_msg_sf", "instructions: PRF_msg_sf"}, 0},
    {timing_stateful_leaf,
     {"portable: making a key, a stateful leaf", "instructions: making a key, a stateful leaf"},
     0},
    {timing_stateless_leaf,
     {"portable: making a key, a stateless leaf", "instructions: making a key, a stateless leaf"},
     0},
    {timing_grinding_control, {"portable: control, WOTS+C grinding", "instructions: control, WOTS+C grinding"}, 1},
};
#define TIMING_OPERATION_COUNT (sizeof(timing_operations) / sizeof(timing_operations[0]))

/* The engines that this processor can run, the portable one first. */
static size_t timing_list_engines(shrincs_engine engines[TIMING_MAX_ENGINES]) {
    engines[0] = SHRINCS_ENGINE_PORTABLE;
    engines[1] = shrincs_engine_fastest();
    return engines[1] == SHRINCS_ENGINE_PORTABLE ? 1u : TIMING_MAX_ENGINES;
}

int main(int argument_count, char **arguments) {
    size_t measurement_count = DUDECT_DEFAULT_MEASUREMENTS;
    uint64_t seed = DUDECT_SEED;
    if (!dudect_parse_arguments(argument_count, arguments, "constant_time", &measurement_count, &seed)) {
        return EXIT_FAILURE;
    }
    shrincs_engine engines[TIMING_MAX_ENGINES];
    size_t engine_count = timing_list_engines(engines);
    static shrincs_timing_inputs inputs[TIMING_MAX_ENGINES];
    dudect_case cases[TIMING_MAX_ENGINES * TIMING_OPERATION_COUNT];
    size_t case_count = 0;
    uint64_t random_state = seed;
    for (size_t engine = 0; engine < engine_count; engine++) {
        timing_prepare(&inputs[engine], engines[engine], &random_state);
        for (size_t i = 0; i < TIMING_OPERATION_COUNT; i++) {
            const shrincs_timing_operation *operation = &timing_operations[i];
            const dudect_case timed = {operation->names[engine], operation->is_control, timing_put_secret,
                                       operation->run, &inputs[engine]};
            cases[case_count] = timed;
            case_count++;
        }
    }
    /* The shortest operation, on the fastest engine: what disturbs a time by little shows most there. */
    const dudect_case same_values = {"", 0, timing_put_same_values, timing_secret_message_digest,
                                     &inputs[engine_count - 1u]};
    int is_sound = dudect_trial_is_sound(&same_values, measurement_count, seed);
    int has_failed = dudect_run_cases(cases, case_count, measurement_count, seed);
    return is_sound && !has_failed ? EXIT_SUCCESS : EXIT_FAILURE;
}

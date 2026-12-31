/* Copyright (c) 2026 Mounir R'Quiba. MIT license, see LICENSE. https://bitcoin2050.org */

/*
 * The public functions (include/shrincs.h), and the whole library.
 *
 * This is the only file to compile. The headers beside it hold `static` functions, all included
 * here: the compiler inlines the SHA-256 kernels into the chains and the trees without link-time
 * optimisation, and no name but the public ones reaches the linker.
 */
#include "../include/shrincs.h"

#include <stddef.h>
#include <string.h>

#include "engine.h"
#include "kept_trees.h"
#include "keys.h"
#include "message_digest.h"
#include "params.h"
#include "sign.h"
#include "state.h"
#include "structure.h"
#include "verify.h"
#include "wipe.h"

/* The sizes the public header writes as numbers are those the parameters of the BIP give. */
SHRINCS_STATIC_ASSERT(SHRINCS_PUBLIC_KEY_BYTES == SHRINCS_PUBLIC_KEY_SIZE_BYTES, public_key_size_in_header);
SHRINCS_STATIC_ASSERT(SHRINCS_SECRET_KEY_BYTES == SHRINCS_SECRET_KEY_SIZE_BYTES, secret_key_size_in_header);
SHRINCS_STATIC_ASSERT(SHRINCS_SEED_BYTES == SHRINCS_SEED_SIZE_BYTES, seed_size_in_header);
SHRINCS_STATIC_ASSERT(SHRINCS_OPTIONAL_RANDOMNESS_BYTES == SHRINCS_HASH_SIZE_BYTES, randomness_size_in_header);
SHRINCS_STATIC_ASSERT(SHRINCS_SIGNATURE_MAX_BYTES == SHRINCS_SL_SIGNATURE_SIZE_BYTES, signature_size_in_header);
SHRINCS_STATIC_ASSERT(SHRINCS_RESERVATION_BYTES == sizeof(shrincs_reservation), reservation_size_in_header);

/* The counter of a reservation that has signed. No tree reaches it: the largest has 2^32
 * leaves. */
#define SHRINCS_SPENT_COUNTER UINT64_MAX

/* Zeroes the caller's detail, or `unused` when the caller gave none, and returns the one to fill:
 * the internal functions always have somewhere to write. */
static shrincs_error_detail *shrincs_detail_to_fill(shrincs_error_detail *detail, shrincs_error_detail *unused) {
    shrincs_error_detail *target = detail != NULL ? detail : unused;
    memset(target, 0, sizeof(*target));
    return target;
}

shrincs_engine shrincs_engine_fastest(void) {
#if SHRINCS_HAS_INSTRUCTION_ENGINE
    if (shrincs_instruction_engine_detected()) {
        return SHRINCS_INSTRUCTION_ENGINE;
    }
#endif
#if SHRINCS_HAS_AVX2_LANES
    if (shrincs_avx2_lanes_detected()) {
        return SHRINCS_ENGINE_X86_AVX2;
    }
#endif
    return SHRINCS_ENGINE_PORTABLE;
}

shrincs_status shrincs_verify(shrincs_engine engine, const unsigned char *message, size_t message_length,
                              const unsigned char *signature, size_t signature_length, const unsigned char *context,
                              size_t context_length, const unsigned char *public_key, size_t public_key_length,
                              shrincs_verified *verified, shrincs_error_detail *detail) {
    shrincs_error_detail unused_detail;
    shrincs_error_detail *target = shrincs_detail_to_fill(detail, &unused_detail);
    if (!shrincs_engine_is_compiled(engine)) {
        return SHRINCS_ENGINE_UNAVAILABLE;
    }
    shrincs_verified unused_verified;
    shrincs_verified *verified_target = verified != NULL ? verified : &unused_verified;
    return shrincs_verify_internal(engine, message, message_length, signature, signature_length, context,
                                   context_length, public_key, public_key_length, verified_target, target);
}

/* What shrincs_generate_keys_with_help received, its structure read. */
typedef struct shrincs_key_generation {
    shrincs_engine engine;
    const unsigned char *seed;
    shrincs_structure structure;
    const shrincs_help *help;
    unsigned char *secret_key;
    unsigned char *public_key;
    uint64_t compressions;
} shrincs_key_generation;

static shrincs_status shrincs_generate_keys_apart(void *call) {
    shrincs_key_generation *generation = call;
    shrincs_secret_key key;
    shrincs_status status = shrincs_generate_key(generation->engine, generation->help, &key, generation->seed,
                                                 generation->structure, &generation->compressions);
    if (status == SHRINCS_OK) {
        shrincs_secret_key_write(generation->secret_key, &key);
        shrincs_secret_key_public_key(generation->public_key, &key);
    }
    shrincs_wipe_bytes(&key, sizeof(key));
    return status;
}

shrincs_status shrincs_generate_keys(shrincs_engine engine, const unsigned char seed[SHRINCS_SEED_BYTES],
                                     const unsigned char structure[SHRINCS_STRUCTURE_BYTES],
                                     unsigned char secret_key[SHRINCS_SECRET_KEY_BYTES],
                                     unsigned char public_key[SHRINCS_PUBLIC_KEY_BYTES], uint64_t *compressions,
                                     shrincs_error_detail *detail) {
    return shrincs_generate_keys_with_help(engine, seed, structure, NULL, secret_key, public_key, compressions, detail);
}

shrincs_status shrincs_generate_keys_with_help(shrincs_engine engine, const unsigned char seed[SHRINCS_SEED_BYTES],
                                               const unsigned char structure[SHRINCS_STRUCTURE_BYTES],
                                               const shrincs_help *help,
                                               unsigned char secret_key[SHRINCS_SECRET_KEY_BYTES],
                                               unsigned char public_key[SHRINCS_PUBLIC_KEY_BYTES],
                                               uint64_t *compressions, shrincs_error_detail *detail) {
    shrincs_error_detail unused_detail;
    shrincs_error_detail *target = shrincs_detail_to_fill(detail, &unused_detail);
    if (!shrincs_engine_is_compiled(engine)) {
        return SHRINCS_ENGINE_UNAVAILABLE;
    }
    shrincs_structure tree_structure;
    shrincs_status structure_status = shrincs_structure_from_bytes(&tree_structure, structure, target);
    if (structure_status != SHRINCS_OK) {
        return structure_status;
    }
    shrincs_key_generation generation = {
        .engine = engine,
        .seed = seed,
        .structure = tree_structure,
        .help = help,
        .secret_key = secret_key,
        .public_key = public_key,
    };
    shrincs_status status = shrincs_run_and_scrub(shrincs_generate_keys_apart, &generation);
    if (status == SHRINCS_OK && compressions != NULL) {
        *compressions = generation.compressions;
    }
    return status;
}

/* A secret key to read, and what its reader wants to know of it. */
typedef struct shrincs_key_reading {
    const unsigned char *secret_key;
    size_t secret_key_length;
    unsigned char *public_key;
    uint64_t budget;
    shrincs_error_detail *detail;
} shrincs_key_reading;

/* The public key and the signature budget of a secret key. */
static shrincs_status shrincs_read_key_apart(void *call) {
    shrincs_key_reading *reading = call;
    shrincs_secret_key key;
    shrincs_status read_status =
        shrincs_secret_key_read(&key, reading->secret_key, reading->secret_key_length, reading->detail);
    if (read_status == SHRINCS_OK) {
        shrincs_secret_key_public_key(reading->public_key, &key);
        reading->budget = shrincs_signature_budget(key.structure);
    }
    shrincs_wipe_bytes(&key, sizeof(key));
    return read_status;
}

shrincs_status shrincs_public_key_from_secret_key(const unsigned char *secret_key, size_t secret_key_length,
                                                  unsigned char public_key[SHRINCS_PUBLIC_KEY_BYTES],
                                                  shrincs_error_detail *detail) {
    shrincs_error_detail unused_detail;
    shrincs_error_detail *target = shrincs_detail_to_fill(detail, &unused_detail);
    shrincs_key_reading reading = {
        .secret_key = secret_key,
        .secret_key_length = secret_key_length,
        .public_key = public_key,
        .detail = target,
    };
    return shrincs_run_and_scrub(shrincs_read_key_apart, &reading);
}

/* Whether a key is what its own seed and structure give. The new key has the same ones, copied: only
 * the roots can differ, and comparing the public keys sees them without reading a secret. */
static int shrincs_equals_its_regeneration(shrincs_engine engine, const unsigned char *secret_key,
                                           const shrincs_secret_key *key) {
    shrincs_secret_key regenerated;
    uint64_t compressions = 0;
    shrincs_status status = shrincs_generate_key(engine, NULL, &regenerated, secret_key, key->structure, &compressions);
    unsigned char regenerated_public_key[SHRINCS_PUBLIC_KEY_SIZE_BYTES];
    unsigned char public_key[SHRINCS_PUBLIC_KEY_SIZE_BYTES];
    shrincs_secret_key_public_key(regenerated_public_key, &regenerated);
    shrincs_secret_key_public_key(public_key, key);
    shrincs_wipe_bytes(&regenerated, sizeof(regenerated));
    return status == SHRINCS_OK && memcmp(regenerated_public_key, public_key, SHRINCS_PUBLIC_KEY_SIZE_BYTES) == 0;
}

/* What a check of a key received. Without a structure, any will do. */
typedef struct shrincs_key_check {
    shrincs_engine engine;
    const unsigned char *structure;
    const unsigned char *secret_key;
    size_t secret_key_length;
    int *is_consistent;
    shrincs_error_detail *detail;
} shrincs_key_check;

static shrincs_status shrincs_check_key_apart(void *call) {
    const shrincs_key_check *check = call;
    shrincs_secret_key key;
    shrincs_status read_status =
        shrincs_secret_key_read(&key, check->secret_key, check->secret_key_length, check->detail);
    if (read_status == SHRINCS_OK) {
        const int is_expected =
            check->structure == NULL ||
            memcmp(check->structure, check->secret_key + SHRINCS_STRUCTURE_OFFSET, SHRINCS_STRUCTURE_BYTES) == 0;
        *check->is_consistent = is_expected && shrincs_equals_its_regeneration(check->engine, check->secret_key, &key);
    }
    shrincs_wipe_bytes(&key, sizeof(key));
    return read_status;
}

shrincs_status shrincs_secret_key_is_consistent(shrincs_engine engine, const unsigned char *secret_key,
                                                size_t secret_key_length, int *is_consistent,
                                                shrincs_error_detail *detail) {
    return shrincs_secret_key_is_consistent_with(engine, NULL, secret_key, secret_key_length, is_consistent, detail);
}

shrincs_status shrincs_secret_key_is_consistent_with(shrincs_engine engine,
                                                     const unsigned char structure[SHRINCS_STRUCTURE_BYTES],
                                                     const unsigned char *secret_key, size_t secret_key_length,
                                                     int *is_consistent, shrincs_error_detail *detail) {
    shrincs_error_detail unused_detail;
    shrincs_error_detail *target = shrincs_detail_to_fill(detail, &unused_detail);
    if (!shrincs_engine_is_compiled(engine)) {
        return SHRINCS_ENGINE_UNAVAILABLE;
    }
    shrincs_key_check check = {
        .engine = engine,
        .structure = structure,
        .secret_key = secret_key,
        .secret_key_length = secret_key_length,
        .is_consistent = is_consistent,
        .detail = target,
    };
    return shrincs_run_and_scrub(shrincs_check_key_apart, &check);
}

size_t shrincs_kept_trees_bytes(const unsigned char structure[SHRINCS_STRUCTURE_BYTES]) {
    shrincs_structure tree_structure;
    shrincs_error_detail unused_detail;
    if (shrincs_structure_from_bytes(&tree_structure, structure, &unused_detail) != SHRINCS_OK) {
        return 0;
    }
    return shrincs_kept_bytes(tree_structure);
}

/* What shrincs_keep_trees received. */
typedef struct shrincs_keeping {
    shrincs_engine engine;
    const unsigned char *secret_key;
    size_t secret_key_length;
    const shrincs_help *help;
    unsigned char *trees;
    size_t trees_length;
    shrincs_error_detail *detail;
} shrincs_keeping;

/* The trees of a key that is read. They are erased when they are not those of its roots. */
static shrincs_status shrincs_keep_trees_of(const shrincs_keeping *keeping, const shrincs_secret_key *key) {
    size_t expected_length = shrincs_kept_bytes(key->structure);
    if (keeping->trees_length != expected_length || expected_length == 0) {
        keeping->detail->length_bytes = keeping->trees_length;
        keeping->detail->expected_length_bytes = expected_length;
        return SHRINCS_KEPT_TREES_LENGTH;
    }
    shrincs_hash_value *nodes = (shrincs_hash_value *)keeping->trees;
    shrincs_status status = SHRINCS_OK;
    if (!shrincs_compute_kept_trees(keeping->engine, key, keeping->help, nodes)) {
        status = SHRINCS_JOB_NOT_RUN;
    } else if (!shrincs_kept_roots_are_those_of(nodes, key)) {
        status = SHRINCS_INCONSISTENT_SECRET_KEY;
    }
    if (status != SHRINCS_OK) {
        memset(keeping->trees, 0, keeping->trees_length);
    }
    return status;
}

static shrincs_status shrincs_keep_trees_apart(void *call) {
    const shrincs_keeping *keeping = call;
    shrincs_secret_key key;
    shrincs_status status =
        shrincs_secret_key_read(&key, keeping->secret_key, keeping->secret_key_length, keeping->detail);
    if (status == SHRINCS_OK) {
        status = shrincs_keep_trees_of(keeping, &key);
    }
    shrincs_wipe_bytes(&key, sizeof(key));
    return status;
}

shrincs_status shrincs_keep_trees(shrincs_engine engine, const unsigned char *secret_key, size_t secret_key_length,
                                  const shrincs_help *help, unsigned char *trees, size_t trees_length,
                                  shrincs_error_detail *detail) {
    shrincs_error_detail unused_detail;
    shrincs_error_detail *target = shrincs_detail_to_fill(detail, &unused_detail);
    if (!shrincs_engine_is_compiled(engine)) {
        return SHRINCS_ENGINE_UNAVAILABLE;
    }
    shrincs_keeping keeping = {
        .engine = engine,
        .secret_key = secret_key,
        .secret_key_length = secret_key_length,
        .help = help,
        .trees = trees,
        .trees_length = trees_length,
        .detail = target,
    };
    return shrincs_run_and_scrub(shrincs_keep_trees_apart, &keeping);
}

/* What a way of signing received. The stateless one has no reservation, the stateful one no
 * randomness. */
typedef struct shrincs_signing {
    shrincs_engine engine;
    const unsigned char *message;
    size_t message_length;
    const unsigned char *context;
    size_t context_length;
    const unsigned char *secret_key;
    size_t secret_key_length;
    const unsigned char *optional_randomness;
    shrincs_reservation *reservation;
    const shrincs_help *help;
    /* What a second computation without state takes from the first one; NULL when there is only one. */
    shrincs_known_top *top;
    unsigned char *signature;
    size_t signature_capacity;
    size_t *signature_length;
    shrincs_error_detail *detail;
} shrincs_signing;

/* The checks both ways of signing make first: the engine, the inputs, the key, the buffer, the kept trees. */
static shrincs_status shrincs_sign_preamble(shrincs_secret_key *key, const shrincs_hash_value **kept_trees,
                                            const shrincs_signing *signing) {
    if (!shrincs_engine_is_compiled(signing->engine)) {
        return SHRINCS_ENGINE_UNAVAILABLE;
    }
    shrincs_status input_status =
        shrincs_checked_sign_inputs(signing->message_length, signing->context_length, signing->detail);
    if (input_status != SHRINCS_OK) {
        return input_status;
    }
    shrincs_status read_status =
        shrincs_secret_key_read(key, signing->secret_key, signing->secret_key_length, signing->detail);
    if (read_status != SHRINCS_OK) {
        return read_status;
    }
    if (signing->signature_capacity < SHRINCS_SL_SIGNATURE_SIZE_BYTES) {
        return SHRINCS_BUFFER_TOO_SMALL;
    }
    return shrincs_read_kept_trees(kept_trees, signing->help, key, signing->detail);
}

/* The whole stateless signature, from the bytes the caller gave: written, or compared with the one
 * already written. */
static shrincs_status shrincs_compute_stateless(const shrincs_signing *signing, shrincs_signature_writer *writer) {
    shrincs_secret_key key;
    const shrincs_hash_value *kept_trees = NULL;
    shrincs_known_top top_of_this_one;
    top_of_this_one.is_known = 0;
    shrincs_status status = shrincs_sign_preamble(&key, &kept_trees, signing);
    if (status == SHRINCS_OK) {
        shrincs_bound_message bound;
        shrincs_bound_message_init(&bound, signing->context, signing->context_length, key.stateful_root,
                                   signing->message, signing->message_length);
        status =
            shrincs_sign_stateless_internal(signing->engine, &key, &bound, signing->optional_randomness, signing->help,
                                            kept_trees, signing->top != NULL ? signing->top : &top_of_this_one, writer);
    }
    shrincs_wipe_bytes(&key, sizeof(key));
    return status;
}

/* Two computations, which must give the same signature. A single fault makes a one-time key inside it sign
 * two values, which can be enough to forge, and the signature still verifies: only a second computation
 * sees it (BIP 363, "Computation Faults"). The top tree alone is computed once, when it has the root of the key.
 *
 * Twice the same, and not the root of the key: the computation is right, and the key has changed. Nobody could
 * verify this signature with the public key that the key holds. */
static shrincs_status shrincs_sign_stateless_apart(void *call) {
    shrincs_signing *signing = call;
    shrincs_known_top top;
    top.is_known = 0;
    signing->top = &top;
    shrincs_signature_writer written = shrincs_writer_on(signing->signature, SHRINCS_WRITES_FIELDS);
    shrincs_status status = shrincs_compute_stateless(signing, &written);
    if (status == SHRINCS_COMPUTATION_FAULT) {
        shrincs_wipe_bytes(signing->signature, SHRINCS_SL_SIGNATURE_SIZE_BYTES);
    }
    if (status != SHRINCS_OK) {
        return status;
    }
    shrincs_signature_writer compared = shrincs_writer_on(signing->signature, SHRINCS_COMPARES_FIELDS);
    status = shrincs_compute_stateless(signing, &compared);
    if (status != SHRINCS_OK || compared.has_difference) {
        shrincs_wipe_bytes(signing->signature, SHRINCS_SL_SIGNATURE_SIZE_BYTES);
        return status == SHRINCS_JOB_NOT_RUN ? status : SHRINCS_COMPUTATION_FAULT;
    }
    if (!top.is_known) {
        shrincs_wipe_bytes(signing->signature, SHRINCS_SL_SIGNATURE_SIZE_BYTES);
        return SHRINCS_INCONSISTENT_SECRET_KEY;
    }
    *signing->signature_length = written.length_bytes;
    return SHRINCS_OK;
}

shrincs_status shrincs_sign_stateless(shrincs_engine engine, const unsigned char *message, size_t message_length,
                                      const unsigned char *context, size_t context_length,
                                      const unsigned char *secret_key, size_t secret_key_length,
                                      const unsigned char *optional_randomness, unsigned char *signature,
                                      size_t signature_capacity, size_t *signature_length,
                                      shrincs_error_detail *detail) {
    return shrincs_sign_stateless_with_help(engine, message, message_length, context, context_length, secret_key,
                                            secret_key_length, optional_randomness, NULL, signature, signature_capacity,
                                            signature_length, detail);
}

shrincs_status shrincs_sign_stateless_with_help(shrincs_engine engine, const unsigned char *message,
                                                size_t message_length, const unsigned char *context,
                                                size_t context_length, const unsigned char *secret_key,
                                                size_t secret_key_length, const unsigned char *optional_randomness,
                                                const shrincs_help *help, unsigned char *signature,
                                                size_t signature_capacity, size_t *signature_length,
                                                shrincs_error_detail *detail) {
    shrincs_error_detail unused_detail;
    shrincs_error_detail *target = shrincs_detail_to_fill(detail, &unused_detail);
    *signature_length = 0;
    shrincs_signing signing = {
        .engine = engine,
        .message = message,
        .message_length = message_length,
        .context = context,
        .context_length = context_length,
        .secret_key = secret_key,
        .secret_key_length = secret_key_length,
        .optional_randomness = optional_randomness,
        .help = help,
        .signature = signature,
        .signature_capacity = signature_capacity,
        .signature_length = signature_length,
        .detail = target,
    };
    return shrincs_run_and_scrub(shrincs_sign_stateless_apart, &signing);
}

shrincs_status shrincs_state_record_create(shrincs_engine engine, const unsigned char *secret_key,
                                           size_t secret_key_length, unsigned char record[SHRINCS_STATE_RECORD_BYTES],
                                           shrincs_error_detail *detail) {
    int is_consistent = 0;
    shrincs_status status =
        shrincs_secret_key_is_consistent(engine, secret_key, secret_key_length, &is_consistent, detail);
    if (status != SHRINCS_OK) {
        return status;
    }
    if (!is_consistent) {
        return SHRINCS_INCONSISTENT_SECRET_KEY;
    }
    unsigned char public_key[SHRINCS_PUBLIC_KEY_SIZE_BYTES];
    status = shrincs_public_key_from_secret_key(secret_key, secret_key_length, public_key, detail);
    if (status != SHRINCS_OK) {
        return status;
    }
    shrincs_encode_record(record, public_key, 0);
    return SHRINCS_OK;
}

shrincs_status shrincs_state_reserve(unsigned char record[SHRINCS_STATE_RECORD_BYTES], const unsigned char *secret_key,
                                     size_t secret_key_length, shrincs_reservation *reservation,
                                     shrincs_error_detail *detail) {
    shrincs_error_detail unused_detail;
    shrincs_error_detail *target = shrincs_detail_to_fill(detail, &unused_detail);
    unsigned char public_key[SHRINCS_PUBLIC_KEY_SIZE_BYTES];
    shrincs_key_reading reading = {
        .secret_key = secret_key,
        .secret_key_length = secret_key_length,
        .public_key = public_key,
        .detail = target,
    };
    shrincs_status read_status = shrincs_run_and_scrub(shrincs_read_key_apart, &reading);
    if (read_status != SHRINCS_OK) {
        return read_status;
    }
    uint64_t counter = 0;
    shrincs_status record_status = shrincs_decode_record(&counter, record, public_key);
    if (record_status != SHRINCS_OK) {
        return record_status;
    }
    if (counter >= reading.budget) {
        target->budget = reading.budget;
        return SHRINCS_STATE_EXHAUSTED;
    }
    shrincs_encode_record(record, public_key, counter + 1u);
    reservation->counter = counter;
    memcpy(reservation->public_key, public_key, SHRINCS_PUBLIC_KEY_SIZE_BYTES);
    return SHRINCS_OK;
}

/* The checks of a reservation against the key: never used, of this key, on a leaf of its tree. */
static shrincs_status shrincs_reservation_leaf(shrincs_fxmss_leaf *leaf, const shrincs_secret_key *key,
                                               const shrincs_reservation *reservation, shrincs_error_detail *detail) {
    if (reservation->counter == SHRINCS_SPENT_COUNTER) {
        return SHRINCS_RESERVATION_ALREADY_USED;
    }
    unsigned char public_key[SHRINCS_PUBLIC_KEY_SIZE_BYTES];
    shrincs_secret_key_public_key(public_key, key);
    if (memcmp(public_key, reservation->public_key, SHRINCS_PUBLIC_KEY_SIZE_BYTES) != 0) {
        return SHRINCS_RESERVATION_FOR_ANOTHER_KEY;
    }
    if (!shrincs_leaf_for_counter(leaf, key->structure, reservation->counter)) {
        detail->counter = reservation->counter;
        return SHRINCS_STATEFUL_BUDGET_SPENT;
    }
    return SHRINCS_OK;
}

/* Whether shrincs_verify() accepts the signature that is in the buffer of the caller, for the message and the context
 * of the caller, and for the public key that the reservation names. All of it is computed again from there: what the
 * signer computed, the digest of the message first, may be what went wrong. `verified` may be NULL. */
static int shrincs_is_accepted(const shrincs_signing *signing, size_t signature_length, shrincs_verified *verified) {
    return shrincs_verify(signing->engine, signing->message, signing->message_length, signing->signature,
                          signature_length, signing->context, signing->context_length, signing->reservation->public_key,
                          SHRINCS_PUBLIC_KEY_SIZE_BYTES, verified, NULL) == SHRINCS_OK;
}

/* The signature of a leaf, whose reservation is spent, erased when shrincs_verify() refuses it. One computation is
 * enough: the leaf signs one digest, right or wrong, and no other tree signs above it. */
static shrincs_status shrincs_sign_with_leaf(const shrincs_signing *signing, const shrincs_secret_key *key,
                                             shrincs_fxmss_leaf leaf, const shrincs_hash_value *kept_trees) {
    shrincs_bound_message bound;
    shrincs_bound_message_init(&bound, signing->context, signing->context_length, key->stateless_root, signing->message,
                               signing->message_length);
    shrincs_signature_writer writer = shrincs_writer_on(signing->signature, SHRINCS_WRITES_FIELDS);
    shrincs_status status =
        shrincs_write_stateful(signing->engine, key, leaf, &bound, signing->help, kept_trees, &writer);
    if (status != SHRINCS_OK) {
        return status;
    }
    if (!shrincs_is_accepted(signing, writer.length_bytes, NULL)) {
        shrincs_wipe_bytes(signing->signature, SHRINCS_SL_SIGNATURE_SIZE_BYTES);
        return SHRINCS_INCONSISTENT_SECRET_KEY;
    }
    *signing->signature_length = writer.length_bytes;
    return SHRINCS_OK;
}

static shrincs_status shrincs_sign_stateful_apart(void *call) {
    const shrincs_signing *signing = call;
    shrincs_secret_key key;
    const shrincs_hash_value *kept_trees = NULL;
    shrincs_status status = shrincs_sign_preamble(&key, &kept_trees, signing);
    shrincs_fxmss_leaf leaf = {0, 0};
    if (status == SHRINCS_OK) {
        status = shrincs_reservation_leaf(&leaf, &key, signing->reservation, signing->detail);
    }
    if (status == SHRINCS_OK) {
        /* Spent before the leaf is touched, so that no path out of here leaves it usable. */
        signing->reservation->counter = SHRINCS_SPENT_COUNTER;
        status = shrincs_sign_with_leaf(signing, &key, leaf, kept_trees);
    }
    shrincs_wipe_bytes(&key, sizeof(key));
    return status;
}

shrincs_status shrincs_sign_stateful(shrincs_engine engine, const unsigned char *message, size_t message_length,
                                     const unsigned char *context, size_t context_length,
                                     const unsigned char *secret_key, size_t secret_key_length,
                                     shrincs_reservation *reservation, unsigned char *signature,
                                     size_t signature_capacity, size_t *signature_length,
                                     shrincs_error_detail *detail) {
    return shrincs_sign_stateful_with_help(engine, message, message_length, context, context_length, secret_key,
                                           secret_key_length, reservation, NULL, signature, signature_capacity,
                                           signature_length, detail);
}

shrincs_status shrincs_sign_stateful_with_help(shrincs_engine engine, const unsigned char *message,
                                               size_t message_length, const unsigned char *context,
                                               size_t context_length, const unsigned char *secret_key,
                                               size_t secret_key_length, shrincs_reservation *reservation,
                                               const shrincs_help *help, unsigned char *signature,
                                               size_t signature_capacity, size_t *signature_length,
                                               shrincs_error_detail *detail) {
    shrincs_error_detail unused_detail;
    shrincs_error_detail *target = shrincs_detail_to_fill(detail, &unused_detail);
    *signature_length = 0;
    shrincs_signing signing = {
        .engine = engine,
        .message = message,
        .message_length = message_length,
        .context = context,
        .context_length = context_length,
        .secret_key = secret_key,
        .secret_key_length = secret_key_length,
        .reservation = reservation,
        .help = help,
        .signature = signature,
        .signature_capacity = signature_capacity,
        .signature_length = signature_length,
        .detail = target,
    };
    return shrincs_run_and_scrub(shrincs_sign_stateful_apart, &signing);
}

void shrincs_wipe(void *secret, size_t length) {
    shrincs_wipe_bytes(secret, length);
    shrincs_clear_registers();
}

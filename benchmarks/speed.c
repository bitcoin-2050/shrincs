/* Copyright (c) 2026 Mounir R'Quiba. MIT license, see LICENSE. https://bitcoin2050.org */

/*
 * How long the public functions take, on every engine of the build (method: timing.h).
 *
 * Sixteen keys of depth 255, made from fixed seeds. The program signs its own inputs, each on a
 * leaf of its own, then measures: making a key, signing with and without a state, the same with
 * trees kept from before, and verifying a stateful signature of a leaf at depth 1, 8, 32 and 255,
 * and a stateless one. Then a key for whoever signs often: a balanced tree of depth 16, 65,536
 * signatures of one size. A call that does not succeed stops the program, since its time would mean
 * nothing.
 *
 * Usage: speed [samples] (1 to 101, 15 by default)
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "command_line.h"
#include "shrincs.h"
#include "timing.h"

#define DEFAULT_SAMPLES 15u
#define KEY_COUNT 16u
#define TREE_DEPTH 255u
#define BALANCED_TREE_DEPTH 16u
#define MESSAGE_BYTES 32u
/* What shrincs_kept_trees_bytes gives for each of the two trees. */
#define KEPT_TREES_BYTES 24560u
#define KEPT_BALANCED_TREES_BYTES 2113504u
/* Passes over the signatures in one sample of a verification: sixteen keys, or one. */
#define VERIFICATION_ROUNDS 50u
#define VERIFICATION_ROUNDS_OF_ONE_KEY (VERIFICATION_ROUNDS * KEY_COUNT)
/* Signatures in one sample, for the key that signs often: a thousand samples of them would not use it up. */
#define SIGNING_ROUNDS_OF_ONE_KEY 50u
/* The signatures verified: four depths with a state, then one without. */
#define SHAPE_COUNT 5u
#define STATELESS_SHAPE 4u

/* The depth of the leaf of each stateful shape: counter c signs with a leaf at depth c + 1. */
static const unsigned shape_depths[STATELESS_SHAPE] = {1u, 8u, 32u, 255u};
static const char *const shape_names[SHAPE_COUNT] = {"verify stateful, depth 1", "verify stateful, depth 8",
                                                     "verify stateful, depth 32", "verify stateful, depth 255",
                                                     "verify stateless"};

typedef struct signature {
    unsigned char bytes[SHRINCS_SIGNATURE_MAX_BYTES];
    size_t length;
} signature;

/* A key, its state, its message, a signature of each shape, and where its trees are kept. */
typedef struct signer {
    unsigned char structure[SHRINCS_STRUCTURE_BYTES];
    unsigned char seed[SHRINCS_SEED_BYTES];
    unsigned char secret_key[SHRINCS_SECRET_KEY_BYTES];
    unsigned char public_key[SHRINCS_PUBLIC_KEY_BYTES];
    unsigned char record[SHRINCS_STATE_RECORD_BYTES];
    unsigned char message[MESSAGE_BYTES];
    unsigned char *kept_trees;
    size_t kept_trees_length;
    signature signatures[SHAPE_COUNT];
} signer;

/* The signers that an operation is measured on, one after the other. */
typedef struct signer_group {
    signer *signers;
    size_t count;
} signer_group;

/* An operation on one signer; returns 0 when the library refused. */
typedef int (*operation)(shrincs_engine engine, signer *subject, size_t shape);

static int make_key(shrincs_engine engine, signer *subject, size_t shape) {
    (void)shape;
    return shrincs_generate_keys(engine, subject->seed, subject->structure, subject->secret_key, subject->public_key,
                                 NULL, NULL) == SHRINCS_OK;
}

static int sign_with_reservation(shrincs_engine engine, signer *subject, shrincs_reservation *reservation,
                                 signature *signed_message) {
    return shrincs_sign_stateful(engine, subject->message, MESSAGE_BYTES, NULL, 0, subject->secret_key,
                                 SHRINCS_SECRET_KEY_BYTES, reservation, signed_message->bytes,
                                 sizeof(signed_message->bytes), &signed_message->length, NULL) == SHRINCS_OK;
}

static int reserve(signer *subject, shrincs_reservation *reservation) {
    return shrincs_state_reserve(subject->record, subject->secret_key, SHRINCS_SECRET_KEY_BYTES, reservation, NULL) ==
           SHRINCS_OK;
}

/* Reserves the next leaf and signs with it. Storing the record is not measured. */
static int sign_stateful(shrincs_engine engine, signer *subject, size_t shape) {
    (void)shape;
    shrincs_reservation reservation;
    signature signed_message;
    return reserve(subject, &reservation) && sign_with_reservation(engine, subject, &reservation, &signed_message);
}

static int sign_stateless_into(shrincs_engine engine, const signer *subject, signature *signed_message) {
    return shrincs_sign_stateless(engine, subject->message, MESSAGE_BYTES, NULL, 0, subject->secret_key,
                                  SHRINCS_SECRET_KEY_BYTES, NULL, signed_message->bytes, sizeof(signed_message->bytes),
                                  &signed_message->length, NULL) == SHRINCS_OK;
}

static int sign_stateless(shrincs_engine engine, signer *subject, size_t shape) {
    (void)shape;
    signature signed_message;
    return sign_stateless_into(engine, subject, &signed_message);
}

static int keep_trees(shrincs_engine engine, signer *subject, size_t shape) {
    (void)shape;
    return shrincs_keep_trees(engine, subject->secret_key, SHRINCS_SECRET_KEY_BYTES, NULL, subject->kept_trees,
                              subject->kept_trees_length, NULL) == SHRINCS_OK;
}

static shrincs_help help_of_kept_trees(const signer *subject) {
    shrincs_help help;
    memset(&help, 0, sizeof(help));
    help.kept_trees = subject->kept_trees;
    help.kept_trees_length = subject->kept_trees_length;
    return help;
}

static int sign_stateful_with_kept_trees(shrincs_engine engine, signer *subject, size_t shape) {
    (void)shape;
    const shrincs_help help = help_of_kept_trees(subject);
    shrincs_reservation reservation;
    signature signed_message;
    return reserve(subject, &reservation) &&
           shrincs_sign_stateful_with_help(engine, subject->message, MESSAGE_BYTES, NULL, 0, subject->secret_key,
                                           SHRINCS_SECRET_KEY_BYTES, &reservation, &help, signed_message.bytes,
                                           sizeof(signed_message.bytes), &signed_message.length, NULL) == SHRINCS_OK;
}

static int sign_stateless_with_kept_trees(shrincs_engine engine, signer *subject, size_t shape) {
    (void)shape;
    const shrincs_help help = help_of_kept_trees(subject);
    signature signed_message;
    return shrincs_sign_stateless_with_help(engine, subject->message, MESSAGE_BYTES, NULL, 0, subject->secret_key,
                                            SHRINCS_SECRET_KEY_BYTES, NULL, &help, signed_message.bytes,
                                            sizeof(signed_message.bytes), &signed_message.length, NULL) == SHRINCS_OK;
}

static int verify(shrincs_engine engine, signer *subject, size_t shape) {
    const signature *verified = &subject->signatures[shape];
    return shrincs_verify(engine, subject->message, MESSAGE_BYTES, verified->bytes, verified->length, NULL, 0,
                          subject->public_key, SHRINCS_PUBLIC_KEY_BYTES, NULL, NULL) == SHRINCS_OK;
}

static int create_record(shrincs_engine engine, signer *subject) {
    return shrincs_state_record_create(engine, subject->secret_key, SHRINCS_SECRET_KEY_BYTES, subject->record, NULL) ==
           SHRINCS_OK;
}

/* Signs once at each depth of the stateful shapes, walking the record from leaf to leaf. */
static int prepare_stateful_signatures(shrincs_engine engine, signer *subject) {
    size_t shape = 0;
    while (shape < STATELESS_SHAPE) {
        shrincs_reservation reservation;
        if (!reserve(subject, &reservation)) {
            return 0;
        }
        if (reservation.counter + 1u != shape_depths[shape]) {
            continue;
        }
        if (!sign_with_reservation(engine, subject, &reservation, &subject->signatures[shape])) {
            return 0;
        }
        shape++;
    }
    return 1;
}

/* Fixed seeds and messages, so that every run measures the same work. The record starts again
 * after the inputs are signed: these keys sign nothing but measurements. */
static int prepare_signer(shrincs_engine engine, signer *subject, size_t number) {
    static unsigned char kept_trees[KEY_COUNT][KEPT_TREES_BYTES];
    subject->structure[0] = SHRINCS_SHAPE_UNBALANCED;
    subject->structure[1] = TREE_DEPTH;
    subject->kept_trees = kept_trees[number];
    subject->kept_trees_length = KEPT_TREES_BYTES;
    memset(subject->seed, (int)(number + 1u), sizeof(subject->seed));
    memset(subject->message, (int)(number + 101u), sizeof(subject->message));
    return make_key(engine, subject, 0) && create_record(engine, subject) &&
           prepare_stateful_signatures(engine, subject) &&
           sign_stateless_into(engine, subject, &subject->signatures[STATELESS_SHAPE]) &&
           create_record(engine, subject);
}

/* The key of whoever signs often, with its trees kept and its first signature. */
static int prepare_balanced_signer(shrincs_engine engine, signer *subject) {
    static unsigned char kept_trees[KEPT_BALANCED_TREES_BYTES];
    shrincs_reservation reservation;
    subject->structure[0] = SHRINCS_SHAPE_BALANCED;
    subject->structure[1] = BALANCED_TREE_DEPTH;
    subject->kept_trees = kept_trees;
    subject->kept_trees_length = sizeof(kept_trees);
    memset(subject->seed, 1, sizeof(subject->seed));
    memset(subject->message, 101, sizeof(subject->message));
    return make_key(engine, subject, 0) && keep_trees(engine, subject, 0) && create_record(engine, subject) &&
           reserve(subject, &reservation) &&
           sign_with_reservation(engine, subject, &reservation, &subject->signatures[0]);
}

/* One sample: `rounds` passes over the signers, in nanoseconds per operation. */
static int take_sample(double *nanoseconds, operation run, shrincs_engine engine, signer_group group, size_t shape,
                       size_t rounds) {
    uint64_t start_ns = timing_now_ns();
    for (size_t round = 0; round < rounds; round++) {
        for (size_t i = 0; i < group.count; i++) {
            if (!run(engine, &group.signers[i], shape)) {
                return 0;
            }
        }
    }
    *nanoseconds = (double)(timing_now_ns() - start_ns) / (double)(rounds * group.count);
    return 1;
}

static const char *engine_name(shrincs_engine engine) {
    switch (engine) {
    case SHRINCS_ENGINE_ARM_SHA2:
        return "arm";
    case SHRINCS_ENGINE_X86_SHA_NI:
        return "x86";
    case SHRINCS_ENGINE_X86_AVX2:
        return "avx2";
    case SHRINCS_ENGINE_PORTABLE:
        break;
    }
    return "portable";
}

static int measure(const char *name, operation run, shrincs_engine engine, signer_group group, size_t shape,
                   size_t rounds, size_t sample_count) {
    double samples[TIMING_MAX_SAMPLES];
    double warm_up = 0.0;
    int succeeded = take_sample(&warm_up, run, engine, group, shape, rounds);
    for (size_t sample = 0; succeeded && sample < sample_count; sample++) {
        succeeded = take_sample(&samples[sample], run, engine, group, shape, rounds);
    }
    if (!succeeded) {
        fprintf(stderr, "speed: %s was refused\n", name);
        return 0;
    }
    char label[96];
    snprintf(label, sizeof(label), "%s: %s", engine_name(engine), name);
    timing_report(label, samples, sample_count, rounds * group.count);
    return 1;
}

static int measure_balanced_key(shrincs_engine engine, signer *subject, size_t sample_count) {
    const signer_group group = {subject, 1u};
    printf("a key of 65,536 signatures, %zu bytes each\n", subject->signatures[0].length);
    return measure("make a key, balanced, depth 16", make_key, engine, group, 0, 1u, sample_count) &&
           measure("sign stateful, balanced, kept trees", sign_stateful_with_kept_trees, engine, group, 0,
                   SIGNING_ROUNDS_OF_ONE_KEY, sample_count) &&
           measure("verify stateful, balanced", verify, engine, group, 0, VERIFICATION_ROUNDS_OF_ONE_KEY, sample_count);
}

static int measure_engine(shrincs_engine engine, signer_group signers, signer *balanced_signer, size_t sample_count) {
    for (size_t shape = 0; shape < SHAPE_COUNT; shape++) {
        if (!measure(shape_names[shape], verify, engine, signers, shape, VERIFICATION_ROUNDS, sample_count)) {
            return 0;
        }
    }
    for (size_t i = 0; i < signers.count; i++) {
        if (!create_record(engine, &signers.signers[i])) {
            return 0;
        }
    }
    return measure("make a key, depth 255", make_key, engine, signers, 0, 1u, sample_count) &&
           measure("sign stateful, depth 255", sign_stateful, engine, signers, 0, 1u, sample_count) &&
           measure("sign stateless", sign_stateless, engine, signers, 0, 1u, sample_count) &&
           measure("keep the trees, depth 255", keep_trees, engine, signers, 0, 1u, sample_count) &&
           measure("sign stateful, kept trees", sign_stateful_with_kept_trees, engine, signers, 0, 1u, sample_count) &&
           measure("sign stateless, kept trees", sign_stateless_with_kept_trees, engine, signers, 0, 1u,
                   sample_count) &&
           measure_balanced_key(engine, balanced_signer, sample_count);
}

int main(int argument_count, char **arguments) {
    static signer signers[KEY_COUNT];
    static signer balanced_signer;
    const signer_group group = {signers, KEY_COUNT};
    uint64_t sample_count = DEFAULT_SAMPLES;
    if (argument_count > 2 || (argument_count == 2 && !command_line_parse_number(arguments[1], &sample_count)) ||
        sample_count == 0 || sample_count > TIMING_MAX_SAMPLES) {
        fprintf(stderr, "usage: speed [samples, 1 to %u]\n", TIMING_MAX_SAMPLES);
        return EXIT_FAILURE;
    }
    shrincs_engine fastest = shrincs_engine_fastest();
    for (size_t i = 0; i < KEY_COUNT; i++) {
        if (!prepare_signer(fastest, &signers[i], i)) {
            fprintf(stderr, "speed: the inputs could not be signed\n");
            return EXIT_FAILURE;
        }
    }
    if (!prepare_balanced_signer(fastest, &balanced_signer)) {
        fprintf(stderr, "speed: the key of 65,536 signatures could not be made\n");
        return EXIT_FAILURE;
    }
    int succeeded = measure_engine(SHRINCS_ENGINE_PORTABLE, group, &balanced_signer, (size_t)sample_count);
    if (succeeded && fastest != SHRINCS_ENGINE_PORTABLE) {
        succeeded = measure_engine(fastest, group, &balanced_signer, (size_t)sample_count);
    }
    return succeeded ? EXIT_SUCCESS : EXIT_FAILURE;
}

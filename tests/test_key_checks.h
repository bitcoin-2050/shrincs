/* Copyright (c) 2026 Mounir R'Quiba. MIT license, see LICENSE. https://bitcoin2050.org */

/*
 * A key that has changed, and a computation that goes wrong. A changed key must not get a new state
 * record, which would sign again with the leaves of the true key, nor give a signature that nobody can
 * verify, with a state or without. A fault in a signature without state still verifies: only the second
 * computation sees it.
 */
#ifndef TEST_KEY_CHECKS_H
#define TEST_KEY_CHECKS_H

#include <stdint.h>
#include <string.h>

#include "support/test_framework.h"
#include "test_reservation.h"
#include "test_support.h"

/* One byte of the secret key, and what it belongs to. */
typedef struct key_change {
    size_t offset;
    const char *field;
} key_change;

/* The bytes of a key that decide its roots, and the first and last byte of each root. */
static const key_change root_changes[7] = {
    {SHRINCS_SECRET_SEED_OFFSET, "secret seed"},
    {SHRINCS_SECRET_KEY_PUBLIC_SEED_OFFSET, "public seed"},
    {SHRINCS_SECRET_KEY_STATELESS_ROOT_OFFSET, "stateless root, first byte"},
    {SHRINCS_SECRET_KEY_STATELESS_ROOT_OFFSET + SHRINCS_HASH_SIZE_BYTES - 1u, "stateless root, last byte"},
    {SHRINCS_STRUCTURE_OFFSET + 1u, "depth"},
    {SHRINCS_SECRET_KEY_STATEFUL_ROOT_OFFSET, "stateful root, first byte"},
    {SHRINCS_SECRET_KEY_STATEFUL_ROOT_OFFSET + SHRINCS_HASH_SIZE_BYTES - 1u, "stateful root, last byte"},
};

/* A changed key gets no record: a new one would start at counter 0, on leaves already used. */
static void test_breaking_record_for_an_inconsistent_key_is_refused(test_context *context) {
    small_signer signer;
    make_small_signer(context, &signer, SHRINCS_SHAPE_UNBALANCED, 2u);
    shrincs_engine engines[2];
    size_t engine_count = shrincs_test_engines(engines);
    for (size_t i = 0; i < 7u; i++) {
        unsigned char changed_key[SHRINCS_SECRET_KEY_BYTES];
        memcpy(changed_key, signer.secret_key, sizeof(changed_key));
        changed_key[root_changes[i].offset] ^= 1u;
        unsigned char record[SHRINCS_STATE_RECORD_BYTES];
        memset(record, (int)UNTOUCHED_BYTE, sizeof(record));
        for (size_t engine = 0; engine < engine_count; engine++) {
            CHECK_INTEGER(context,
                          shrincs_state_record_create(engines[engine], changed_key, sizeof(changed_key), record, NULL),
                          SHRINCS_INCONSISTENT_SECRET_KEY);
        }
        CHECK(context, every_byte_is(record, sizeof(record), UNTOUCHED_BYTE));
    }
}

/* Signs with a reservation made for the public key this secret key holds: the refusal, if any, is not
 * that of a foreign reservation. */
static shrincs_status sign_first_leaf(const unsigned char secret_key[SHRINCS_SECRET_KEY_BYTES],
                                      shrincs_reservation *reservation,
                                      unsigned char signature[SHRINCS_SIGNATURE_MAX_BYTES], size_t *signature_length) {
    unsigned char public_key[SHRINCS_PUBLIC_KEY_BYTES];
    shrincs_status status = shrincs_public_key_from_secret_key(secret_key, SHRINCS_SECRET_KEY_BYTES, public_key, NULL);
    if (status != SHRINCS_OK) {
        return status;
    }
    *reservation = reservation_at(0, public_key);
    return shrincs_sign_stateful(shrincs_engine_fastest(), NULL, 0, NULL, 0, secret_key, SHRINCS_SECRET_KEY_BYTES,
                                 reservation, signature, SHRINCS_SIGNATURE_MAX_BYTES, signature_length, NULL);
}

/* The refusal leaves no byte of the signature in the buffer, and the reservation is spent. */
static void check_stateful_signing_is_refused(test_context *context,
                                              const unsigned char secret_key[SHRINCS_SECRET_KEY_BYTES]) {
    unsigned char signature[SHRINCS_SIGNATURE_MAX_BYTES];
    memset(signature, (int)UNTOUCHED_BYTE, sizeof(signature));
    size_t signature_length = 12u;
    shrincs_reservation reservation;
    CHECK_INTEGER(context, sign_first_leaf(secret_key, &reservation, signature, &signature_length),
                  SHRINCS_INCONSISTENT_SECRET_KEY);
    CHECK_INTEGER(context, signature_length, 0);
    CHECK(context, every_byte_is(signature, sizeof(signature), 0));
    CHECK_INTEGER(context,
                  shrincs_sign_stateful(shrincs_engine_fastest(), NULL, 0, NULL, 0, secret_key,
                                        SHRINCS_SECRET_KEY_BYTES, &reservation, signature, sizeof(signature),
                                        &signature_length, NULL),
                  SHRINCS_RESERVATION_ALREADY_USED);
}

/* Every change that moves the root of the tree away from the root the key holds, on both shapes. The
 * stateless root is not on this path: the record and the reservation bind it. */
static void test_breaking_stateful_signing_refuses_a_key_whose_stateful_root_is_not_its_own(test_context *context) {
    static const unsigned char shapes[2] = {SHRINCS_SHAPE_UNBALANCED, SHRINCS_SHAPE_BALANCED};
    for (size_t shape = 0; shape < 2u; shape++) {
        small_signer signer;
        make_small_signer(context, &signer, shapes[shape], 2u);
        for (size_t i = 0; i < 7u; i++) {
            size_t offset = root_changes[i].offset;
            int is_stateless_root = offset >= SHRINCS_SECRET_KEY_STATELESS_ROOT_OFFSET &&
                                    offset < SHRINCS_SECRET_KEY_STATELESS_ROOT_OFFSET + SHRINCS_HASH_SIZE_BYTES;
            if (is_stateless_root) {
                continue;
            }
            unsigned char changed_key[SHRINCS_SECRET_KEY_BYTES];
            memcpy(changed_key, signer.secret_key, sizeof(changed_key));
            changed_key[offset] ^= 1u;
            check_stateful_signing_is_refused(context, changed_key);
        }
    }
}

/* A root of zeros says that the key does not sign with a state (BIP 363, "Disabling a Signing
 * Component"). */
static void test_breaking_stateful_signing_with_a_zero_stateful_root_is_refused(test_context *context) {
    small_signer signer;
    make_small_signer(context, &signer, SHRINCS_SHAPE_UNBALANCED, 2u);
    memset(&signer.secret_key[SHRINCS_SECRET_KEY_STATEFUL_ROOT_OFFSET], 0, SHRINCS_HASH_SIZE_BYTES);
    check_stateful_signing_is_refused(context, signer.secret_key);
}

/* The record of the true key gives nothing to the changed one, and a reservation taken before the
 * change does not sign after it. */
static void test_breaking_a_changed_stateless_root_uses_no_leaf_of_the_true_key(test_context *context) {
    small_signer signer;
    make_small_signer(context, &signer, SHRINCS_SHAPE_UNBALANCED, 2u);
    shrincs_reservation reservation;
    reserve_next(context, &signer, &reservation);
    signer.secret_key[SHRINCS_SECRET_KEY_STATELESS_ROOT_OFFSET] ^= 1u;
    unsigned char signature[SHRINCS_SIGNATURE_MAX_BYTES];
    size_t signature_length = 0;
    CHECK_INTEGER(context,
                  shrincs_sign_stateful(shrincs_engine_fastest(), NULL, 0, NULL, 0, signer.secret_key,
                                        SHRINCS_SECRET_KEY_BYTES, &reservation, signature, sizeof(signature),
                                        &signature_length, NULL),
                  SHRINCS_RESERVATION_FOR_ANOTHER_KEY);
    shrincs_reservation next;
    CHECK_INTEGER(context,
                  shrincs_state_reserve(signer.record, signer.secret_key, SHRINCS_SECRET_KEY_BYTES, &next, NULL),
                  SHRINCS_STATE_ANOTHER_KEY);
}

/* The limit of the check: no root depends on the message seed, so a change there is not seen. The public
 * key does not move, so the record is that of the true key, and its leaves are taken in the same order. */
static void test_derived_a_changed_message_seed_is_not_seen_and_keeps_the_record(test_context *context) {
    small_signer signer;
    make_small_signer(context, &signer, SHRINCS_SHAPE_UNBALANCED, 2u);
    for (size_t position = 0; position < SHRINCS_HASH_SIZE_BYTES; position++) {
        unsigned char changed_key[SHRINCS_SECRET_KEY_BYTES];
        memcpy(changed_key, signer.secret_key, sizeof(changed_key));
        changed_key[SHRINCS_MESSAGE_SEED_OFFSET + position] ^= 1u;
        unsigned char record[SHRINCS_STATE_RECORD_BYTES];
        CHECK_INTEGER(
            context,
            shrincs_state_record_create(shrincs_engine_fastest(), changed_key, sizeof(changed_key), record, NULL),
            SHRINCS_OK);
        CHECK_BYTES(context, record, signer.record, SHRINCS_STATE_RECORD_BYTES);
    }
}

/* A signature without state of a message of one byte, by a key and an engine. */
static shrincs_status sign_without_state(shrincs_engine engine, const unsigned char *secret_key,
                                         const unsigned char *optional_randomness,
                                         unsigned char signature[SHRINCS_SIGNATURE_MAX_BYTES],
                                         size_t *signature_length) {
    static const unsigned char message[1] = {'m'};
    return shrincs_sign_stateless(engine, message, sizeof(message), NULL, 0, secret_key, SHRINCS_SECRET_KEY_BYTES,
                                  optional_randomness, signature, SHRINCS_SIGNATURE_MAX_BYTES, signature_length, NULL);
}

/* Whether that signature is one of this public key. */
static shrincs_status verdict_without_state(const unsigned char *public_key,
                                            const unsigned char signature[SHRINCS_SIGNATURE_MAX_BYTES],
                                            size_t signature_length) {
    static const unsigned char message[1] = {'m'};
    return shrincs_verify(shrincs_engine_fastest(), message, sizeof(message), signature, signature_length, NULL, 0,
                          public_key, SHRINCS_PUBLIC_KEY_BYTES, NULL, NULL);
}

/* The refusal of a changed key: nothing of the signature stays in the buffer. */
static void check_a_changed_key_is_refused(test_context *context, shrincs_engine engine,
                                           const unsigned char *changed_key, const unsigned char *optional_randomness) {
    unsigned char signature[SHRINCS_SIGNATURE_MAX_BYTES];
    memset(signature, (int)UNTOUCHED_BYTE, sizeof(signature));
    size_t signature_length = 12u;
    CHECK_INTEGER(context, sign_without_state(engine, changed_key, optional_randomness, signature, &signature_length),
                  SHRINCS_INCONSISTENT_SECRET_KEY);
    CHECK_INTEGER(context, signature_length, 0);
    CHECK(context, every_byte_is(signature, sizeof(signature), 0));
}

/* Both computations of a signature without state start from the same changed key, and agree: only the root
 * of the key says that nobody can verify what comes out. The first and last byte of the two seeds that this
 * root depends on, and of the root; tests/one_wrong_bit.py tries each byte of the key. */
static void test_breaking_stateless_signing_refuses_a_key_whose_stateless_root_is_not_its_own(test_context *context) {
    static const size_t ends_of_each_field[6] = {
        SHRINCS_SECRET_SEED_OFFSET,
        SHRINCS_MESSAGE_SEED_OFFSET - 1u,
        SHRINCS_SECRET_KEY_PUBLIC_SEED_OFFSET,
        SHRINCS_SECRET_KEY_STATELESS_ROOT_OFFSET - 1u,
        SHRINCS_SECRET_KEY_STATELESS_ROOT_OFFSET,
        SHRINCS_STRUCTURE_OFFSET - 1u,
    };
    small_signer signer;
    make_small_signer(context, &signer, SHRINCS_SHAPE_UNBALANCED, 2u);
    for (size_t i = 0; i < 6u; i++) {
        signer.secret_key[ends_of_each_field[i]] ^= 1u;
        check_a_changed_key_is_refused(context, shrincs_engine_fastest(), signer.secret_key, NULL);
        signer.secret_key[ends_of_each_field[i]] ^= 1u;
    }
}

/* The same refusal from every engine, on the other shape, and with bytes drawn for the signature. */
static void test_breaking_every_engine_refuses_a_changed_key_without_a_state(test_context *context) {
    static const unsigned char randomness[SHRINCS_OPTIONAL_RANDOMNESS_BYTES] = {7u};
    small_signer signer;
    make_small_signer(context, &signer, SHRINCS_SHAPE_BALANCED, 2u);
    signer.secret_key[SHRINCS_SECRET_SEED_OFFSET] ^= 1u;
    shrincs_engine engines[2];
    size_t engine_count = shrincs_test_engines(engines);
    for (size_t engine = 0; engine < engine_count; engine++) {
        check_a_changed_key_is_refused(context, engines[engine], signer.secret_key, randomness);
    }
}

/* A root that was replaced says that the key does not sign without a state, and its signer must not
 * (BIP 363, "Disabling a Signing Component"). */
static void test_breaking_stateless_signing_with_a_zero_stateless_root_is_refused(test_context *context) {
    small_signer signer;
    make_small_signer(context, &signer, SHRINCS_SHAPE_UNBALANCED, 2u);
    memset(&signer.secret_key[SHRINCS_SECRET_KEY_STATELESS_ROOT_OFFSET], 0, SHRINCS_HASH_SIZE_BYTES);
    check_a_changed_key_is_refused(context, shrincs_engine_fastest(), signer.secret_key, NULL);
}

/* The message seed chooses the randomness of a signature, and the structure is that of the other tree: with
 * either one changed, a signature without state is still good for the true public key. */
static void
test_neutral_a_change_that_leaves_the_stateless_root_alone_still_signs_without_a_state(test_context *context) {
    static const size_t offsets[2] = {SHRINCS_MESSAGE_SEED_OFFSET, SHRINCS_STRUCTURE_OFFSET};
    small_signer signer;
    make_small_signer(context, &signer, SHRINCS_SHAPE_UNBALANCED, 2u);
    for (size_t i = 0; i < 2u; i++) {
        signer.secret_key[offsets[i]] ^= 1u;
        unsigned char signature[SHRINCS_SIGNATURE_MAX_BYTES];
        size_t signature_length = 0;
        CHECK_INTEGER(
            context,
            sign_without_state(shrincs_engine_fastest(), signer.secret_key, NULL, signature, &signature_length),
            SHRINCS_OK);
        CHECK_INTEGER(context, verdict_without_state(signer.public_key, signature, signature_length), SHRINCS_OK);
        signer.secret_key[offsets[i]] ^= 1u;
    }
}

/* Each bit of the structure, for each shape at depth 3. No root of these signatures depends on it: they are good, or
 * refused when no tree has this structure. That is 7 bits of the shape, and at depth 3 the bits that give more than 32
 * levels to a balanced tree. */
static void test_neutral_a_bit_changed_in_the_structure_gives_a_good_signature_or_none(test_context *context) {
    static const unsigned char shapes[2] = {SHRINCS_SHAPE_UNBALANCED, SHRINCS_SHAPE_BALANCED};
    static const unsigned refused_structures[2] = {7u, 7u + 3u};
    for (size_t shape = 0; shape < 2u; shape++) {
        small_signer signer;
        make_small_signer(context, &signer, shapes[shape], 3u);
        unsigned refusals = 0;
        for (unsigned bit = 0; bit < 8u * SHRINCS_STRUCTURE_BYTES; bit++) {
            unsigned char *changed_byte = &signer.secret_key[SHRINCS_STRUCTURE_OFFSET + bit / 8u];
            unsigned char signature[SHRINCS_SIGNATURE_MAX_BYTES];
            size_t signature_length = 0;
            *changed_byte ^= (unsigned char)(1u << (bit % 8u));
            shrincs_status status =
                sign_without_state(shrincs_engine_fastest(), signer.secret_key, NULL, signature, &signature_length);
            *changed_byte ^= (unsigned char)(1u << (bit % 8u));
            if (status == SHRINCS_INVALID_FXMSS_STRUCTURE) {
                refusals++;
                continue;
            }
            CHECK_INTEGER(context, status, SHRINCS_OK);
            CHECK_INTEGER(context, verdict_without_state(signer.public_key, signature, signature_length), SHRINCS_OK);
        }
        CHECK_INTEGER(context, refusals, refused_structures[shape]);
    }
}

/* The key put back as it was signs again, with the same bytes. */
static void test_inverse_a_key_put_back_signs_the_same_bytes_without_a_state(test_context *context) {
    small_signer signer;
    make_small_signer(context, &signer, SHRINCS_SHAPE_UNBALANCED, 2u);
    unsigned char before[SHRINCS_SIGNATURE_MAX_BYTES];
    unsigned char after[SHRINCS_SIGNATURE_MAX_BYTES];
    size_t signature_length = 0;
    CHECK_INTEGER(context,
                  sign_without_state(shrincs_engine_fastest(), signer.secret_key, NULL, before, &signature_length),
                  SHRINCS_OK);
    signer.secret_key[SHRINCS_SECRET_SEED_OFFSET] ^= 1u;
    check_a_changed_key_is_refused(context, shrincs_engine_fastest(), signer.secret_key, NULL);
    signer.secret_key[SHRINCS_SECRET_SEED_OFFSET] ^= 1u;
    CHECK_INTEGER(context,
                  sign_without_state(shrincs_engine_fastest(), signer.secret_key, NULL, after, &signature_length),
                  SHRINCS_OK);
    CHECK_BYTES(context, after, before, sizeof(before));
}

/* A changed stateful root is another public key, and a signature without state is good for that one alone. A
 * key may have such a root on purpose, to sign without a state only, so the signer gives the signature: the
 * check of the key, before it is used, is what sees the change. */
static void test_derived_a_changed_stateful_root_is_seen_by_the_check_of_the_key(test_context *context) {
    small_signer signer;
    make_small_signer(context, &signer, SHRINCS_SHAPE_UNBALANCED, 2u);
    signer.secret_key[SHRINCS_SECRET_KEY_STATEFUL_ROOT_OFFSET] ^= 1u;
    unsigned char signature[SHRINCS_SIGNATURE_MAX_BYTES];
    size_t signature_length = 0;
    CHECK_INTEGER(context,
                  sign_without_state(shrincs_engine_fastest(), signer.secret_key, NULL, signature, &signature_length),
                  SHRINCS_OK);
    unsigned char changed_public_key[SHRINCS_PUBLIC_KEY_BYTES];
    CHECK_INTEGER(
        context,
        shrincs_public_key_from_secret_key(signer.secret_key, SHRINCS_SECRET_KEY_BYTES, changed_public_key, NULL),
        SHRINCS_OK);
    CHECK_INTEGER(context, verdict_without_state(changed_public_key, signature, signature_length), SHRINCS_OK);
    CHECK_INTEGER(context, verdict_without_state(signer.public_key, signature, signature_length),
                  SHRINCS_STATELESS_ROOT_MISMATCH);
    static const unsigned char structure[SHRINCS_STRUCTURE_BYTES] = {SHRINCS_SHAPE_UNBALANCED, 2u};
    int is_consistent = 1;
    CHECK_INTEGER(context,
                  shrincs_secret_key_is_consistent_with(shrincs_engine_fastest(), structure, signer.secret_key,
                                                        SHRINCS_SECRET_KEY_BYTES, &is_consistent, NULL),
                  SHRINCS_OK);
    CHECK_INTEGER(context, is_consistent, 0);
}

/* A key without a stateful root still signs without state. */
static void test_neutral_a_zero_stateful_root_still_signs_without_state(test_context *context) {
    small_signer signer;
    make_small_signer(context, &signer, SHRINCS_SHAPE_UNBALANCED, 1u);
    memset(&signer.secret_key[SHRINCS_SECRET_KEY_STATEFUL_ROOT_OFFSET], 0, SHRINCS_HASH_SIZE_BYTES);
    memset(&signer.public_key[SHRINCS_STATEFUL_ROOT_OFFSET], 0, SHRINCS_HASH_SIZE_BYTES);
    unsigned char signature[SHRINCS_SIGNATURE_MAX_BYTES];
    size_t signature_length = 0;
    CHECK_INTEGER(context,
                  shrincs_sign_stateless(shrincs_engine_fastest(), NULL, 0, NULL, 0, signer.secret_key,
                                         SHRINCS_SECRET_KEY_BYTES, NULL, signature, sizeof(signature),
                                         &signature_length, NULL),
                  SHRINCS_OK);
    CHECK_INTEGER(context,
                  shrincs_verify(shrincs_engine_fastest(), NULL, 0, signature, signature_length, NULL, 0,
                                 signer.public_key, SHRINCS_PUBLIC_KEY_BYTES, NULL, NULL),
                  SHRINCS_OK);
}

/* Before a stateful signature is given, it is verified once, whole: what the BIP counts for H_msg_sf, then H_grind, 240
 * chain steps, T_sf (9 blocks) and one H per level, and the block of pk_seed. */
static void test_derived_the_check_of_the_signer_costs_one_verification(test_context *context) {
    small_signer signer;
    make_small_signer(context, &signer, SHRINCS_SHAPE_UNBALANCED, 5u);
    const uint64_t digest_blocks = 2u + 2u;
    const uint64_t public_seed_block = 1u;
    for (uint64_t counter = 0; counter <= 5u; counter++) {
        shrincs_reservation reservation;
        reserve_next(context, &signer, &reservation);
        unsigned char signature[SHRINCS_SIGNATURE_MAX_BYTES];
        size_t signature_length = 0;
        CHECK_INTEGER(context,
                      shrincs_sign_stateful(shrincs_engine_fastest(), NULL, 0, NULL, 0, signer.secret_key,
                                            SHRINCS_SECRET_KEY_BYTES, &reservation, signature, sizeof(signature),
                                            &signature_length, NULL),
                      SHRINCS_OK);
        const shrincs_signing given = {
            .engine = shrincs_engine_fastest(),
            .reservation = &reservation,
            .signature = signature,
        };
        shrincs_verified verified;
        CHECK(context, shrincs_is_accepted(&given, signature_length, &verified));
        uint64_t leaf_depth = SHRINCS_FXMSS_HEIGHT - verified.leaf_height;
        CHECK_INTEGER(context, verified.compressions, 250u + leaf_depth + digest_blocks + public_seed_block);
    }
}

/* The limit of the record: its checksum shows damage, not forgery. Whoever can write the file can take
 * the counter back, and the record says nothing. */
static void test_derived_a_record_with_an_older_counter_and_a_right_checksum_is_accepted(test_context *context) {
    small_signer signer;
    make_small_signer(context, &signer, SHRINCS_SHAPE_UNBALANCED, 2u);
    shrincs_reservation reservation;
    reserve_next(context, &signer, &reservation);
    reserve_next(context, &signer, &reservation);
    shrincs_encode_record(signer.record, signer.public_key, 1u);
    reserve_next(context, &signer, &reservation);
    CHECK_INTEGER(context, reservation.counter, 1);
}

/* What a verifier computes from a stateless signature: the digest fields and the FORS key. */
static void stateless_fields_of(shrincs_tweakable_hash *hashes, shrincs_stateless_digest_fields *fields,
                                unsigned char fors_public_key[SHRINCS_HASH_SIZE_BYTES], const shrincs_secret_key *key,
                                const shrincs_stateless_signature *signature) {
    shrincs_bound_message bound;
    shrincs_bound_message_init(&bound, NULL, 0, key->stateful_root, NULL, 0);
    shrincs_digest_key digest_key = {signature->randomizer, key->public_seed, key->stateless_root};
    unsigned char digest[SHRINCS_SHA256_DIGEST_SIZE_BYTES];
    shrincs_stateless_message_digest(&hashes->hashing, &digest_key, &bound, digest);
    shrincs_split_stateless_digest(fields, digest);
    shrincs_address_prefix bottom_tree = {0, fields->tree_index};
    shrincs_fors_public_key_from_signature(hashes, fors_public_key, signature->fors_trees, fields->fors_digest,
                                           bottom_tree, fields->leaf_index);
}

/* The signature the signer gives when one node of the tree of `faulted_layer` comes out wrong: the
 * wrong node is in the path, the root of that layer follows from it, and the layers above sign that
 * root. */
static void sign_with_a_faulted_layer(shrincs_tweakable_hash *hashes, const shrincs_secret_key *key,
                                      unsigned char signature[SHRINCS_SIGNATURE_MAX_BYTES], unsigned faulted_layer) {
    shrincs_stateless_signature view;
    shrincs_decode_stateless(&view, &signature[SHRINCS_INDICATOR_SIZE_BYTES]);
    size_t layers_offset = SHRINCS_SL_SIGNATURE_SIZE_BYTES - SHRINCS_HYPERTREE_SIGNATURE_SIZE_BYTES;
    size_t faulted_layer_end = layers_offset + (faulted_layer + 1u) * SHRINCS_SPHX_XMSS_SIGNATURE_SIZE_BYTES;
    signature[faulted_layer_end - 1u] ^= 1u;
    shrincs_stateless_digest_fields fields;
    unsigned char message[SHRINCS_HASH_SIZE_BYTES];
    stateless_fields_of(hashes, &fields, message, key, &view);
    shrincs_signature_writer writer = shrincs_writer_on(signature, SHRINCS_WRITES_FIELDS);
    writer.length_bytes = faulted_layer_end;
    uint64_t tree_index = fields.tree_index;
    uint32_t leaf_index = fields.leaf_index;
    for (unsigned layer = 0; layer < SHRINCS_SPHX_LAYER_COUNT; layer++) {
        shrincs_address_prefix tree = {(uint8_t)layer, tree_index};
        unsigned char root[SHRINCS_HASH_SIZE_BYTES];
        if (layer <= faulted_layer) {
            unsigned char wots_public_key[SHRINCS_HASH_SIZE_BYTES];
            shrincs_wots_tw_public_key_from_signature(hashes, wots_public_key, view.layers[layer].wots_chain_values,
                                                      message, tree, leaf_index);
            shrincs_xmss_root_from_leaf(hashes, root, wots_public_key, leaf_index, tree,
                                        view.layers[layer].authentication_path);
        } else {
            shrincs_write_xmss_signature(hashes, root, key->secret_seed, message, tree, leaf_index, &writer);
        }
        memcpy(message, root, SHRINCS_HASH_SIZE_BYTES);
        leaf_index = (uint32_t)(tree_index % ((uint64_t)1 << SHRINCS_SPHX_XMSS_HEIGHT));
        tree_index >>= SHRINCS_SPHX_XMSS_HEIGHT;
    }
}

/* What the second computation compares, against a signature with a fault in one layer. */
static int second_computation_differs(const small_signer *signer, unsigned char *faulted) {
    size_t signature_length = 0;
    shrincs_error_detail detail;
    shrincs_signing signing = {
        .engine = shrincs_engine_fastest(),
        .secret_key = signer->secret_key,
        .secret_key_length = SHRINCS_SECRET_KEY_BYTES,
        .signature = faulted,
        .signature_capacity = SHRINCS_SIGNATURE_MAX_BYTES,
        .signature_length = &signature_length,
        .detail = &detail,
    };
    shrincs_signature_writer compared = shrincs_writer_on(faulted, SHRINCS_COMPARES_FIELDS);
    return shrincs_compute_stateless(&signing, &compared) == SHRINCS_OK && compared.has_difference;
}

/* Why a stateless signature is computed twice (BIP 363, "Computation Faults"): with a fault in any
 * layer but the last, the signature verifies, while the one-time key above has signed two different
 * roots. In the last layer, the root is the key's, and the verifier sees the fault. The second
 * computation sees it in all of them. */
static void test_derived_a_fault_in_a_layer_gives_a_signature_that_still_verifies(test_context *context) {
    small_signer signer;
    make_small_signer(context, &signer, SHRINCS_SHAPE_UNBALANCED, 1u);
    unsigned char correct[SHRINCS_SIGNATURE_MAX_BYTES];
    size_t signature_length = 0;
    CHECK_INTEGER(context,
                  shrincs_sign_stateless(shrincs_engine_fastest(), NULL, 0, NULL, 0, signer.secret_key,
                                         SHRINCS_SECRET_KEY_BYTES, NULL, correct, sizeof(correct), &signature_length,
                                         NULL),
                  SHRINCS_OK);
    shrincs_secret_key key;
    shrincs_error_detail detail;
    CHECK_INTEGER(context, shrincs_secret_key_read(&key, signer.secret_key, SHRINCS_SECRET_KEY_BYTES, &detail),
                  SHRINCS_OK);
    size_t layers_offset = SHRINCS_SL_SIGNATURE_SIZE_BYTES - SHRINCS_HYPERTREE_SIGNATURE_SIZE_BYTES;
    for (unsigned layer = 0; layer < SHRINCS_SPHX_LAYER_COUNT; layer++) {
        unsigned char faulted[SHRINCS_SIGNATURE_MAX_BYTES];
        memcpy(faulted, correct, sizeof(faulted));
        shrincs_tweakable_hash hashes;
        shrincs_tweakable_init(&hashes, shrincs_engine_fastest(), key.public_seed);
        sign_with_a_faulted_layer(&hashes, &key, faulted, layer);
        CHECK(context, second_computation_differs(&signer, faulted));
        int is_last_layer = layer == SHRINCS_SPHX_LAYER_COUNT - 1u;
        CHECK_INTEGER(context,
                      shrincs_verify(shrincs_engine_fastest(), NULL, 0, faulted, signature_length, NULL, 0,
                                     signer.public_key, SHRINCS_PUBLIC_KEY_BYTES, NULL, NULL),
                      is_last_layer ? SHRINCS_STATELESS_ROOT_MISMATCH : SHRINCS_OK);
        if (!is_last_layer) {
            size_t next_layer = layers_offset + (layer + 1u) * SHRINCS_SPHX_XMSS_SIGNATURE_SIZE_BYTES;
            CHECK(context, memcmp(&faulted[next_layer], &correct[next_layer], SHRINCS_WOTS_TW_CHAINS_SIZE_BYTES) != 0);
        }
    }
}

/* A message in the buffer of the signature is no longer the same for the second computation: this stands
 * for a computation that goes wrong once. */
static void test_breaking_a_signature_that_differs_the_second_time_is_not_given(test_context *context) {
    small_signer signer;
    make_small_signer(context, &signer, SHRINCS_SHAPE_UNBALANCED, 1u);
    unsigned char signature[SHRINCS_SIGNATURE_MAX_BYTES];
    memset(signature, 0x5a, sizeof(signature));
    size_t signature_length = sizeof(signature);
    CHECK_INTEGER(context,
                  shrincs_sign_stateless(shrincs_engine_fastest(), signature, 32u, NULL, 0, signer.secret_key,
                                         SHRINCS_SECRET_KEY_BYTES, NULL, signature, sizeof(signature),
                                         &signature_length, NULL),
                  SHRINCS_COMPUTATION_FAULT);
    CHECK_INTEGER(context, signature_length, 0);
    static const unsigned char zeros[SHRINCS_SIGNATURE_MAX_BYTES] = {0};
    CHECK(context, memcmp(signature, zeros, sizeof(zeros)) == 0);
}

/* The same with a state: the signature is verified for the message as it is then in the memory of the caller, and for
 * no digest that was kept. In the buffer of the signature, the message is another one when it is read again. This
 * stands for a message that was hashed wrong: the leaf is spent, and nothing is given. */
static void test_breaking_a_stateful_signature_of_another_message_is_not_given(test_context *context) {
    static const unsigned char shapes[2] = {SHRINCS_SHAPE_UNBALANCED, SHRINCS_SHAPE_BALANCED};
    for (size_t shape = 0; shape < 2u; shape++) {
        small_signer signer;
        make_small_signer(context, &signer, shapes[shape], 2u);
        shrincs_reservation reservation;
        reserve_next(context, &signer, &reservation);
        unsigned char signature[SHRINCS_SIGNATURE_MAX_BYTES];
        memset(signature, 0x5a, sizeof(signature));
        size_t signature_length = sizeof(signature);
        CHECK_INTEGER(context,
                      shrincs_sign_stateful(shrincs_engine_fastest(), signature, 32u, NULL, 0, signer.secret_key,
                                            SHRINCS_SECRET_KEY_BYTES, &reservation, signature, sizeof(signature),
                                            &signature_length, NULL),
                      SHRINCS_INCONSISTENT_SECRET_KEY);
        CHECK_INTEGER(context, signature_length, 0);
        CHECK(context, every_byte_is(signature, sizeof(signature), 0));
        CHECK_INTEGER(context,
                      shrincs_sign_stateful(shrincs_engine_fastest(), NULL, 0, NULL, 0, signer.secret_key,
                                            SHRINCS_SECRET_KEY_BYTES, &reservation, signature, sizeof(signature),
                                            &signature_length, NULL),
                      SHRINCS_RESERVATION_ALREADY_USED);
    }
}

#endif

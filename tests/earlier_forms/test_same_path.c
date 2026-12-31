/* Copyright (c) 2026 Mounir R'Quiba. MIT license, see LICENSE. https://bitcoin2050.org */

/*
 * The two forms of a verification side by side, on inputs drawn from a fixed seed: the same inputs on
 * every machine and at every run.
 */
#include "../../src/shrincs.c"

#include "../support/test_framework.h"
#include "../test_support.h"
#include "earlier_path.h"

#define DRAWN_MESSAGES 4000u
/* Longer than four blocks: every way of filling, passing and leaving a pending block. */
#define LONGEST_MESSAGE_BYTES 300u
#define DRAWN_SIGNATURES 24u
/* The changes made to each signature, one bit each. */
#define CHANGES_PER_SIGNATURE 40u
/* Bytes that no key signed: they lead to a root all the same. */
#define DRAWN_ROOTS 300u

static void test_neutral_a_message_in_two_parts_gives_the_digest_of_the_earlier_stream(test_context *context) {
    uint64_t random_state = UINT64_C(0x5348524e43531011);
    shrincs_engine engines[2];
    size_t engine_count = shrincs_test_engines(engines);
    for (size_t input = 0; input < DRAWN_MESSAGES; input++) {
        unsigned char message[LONGEST_MESSAGE_BYTES];
        shrincs_test_fill_random(message, sizeof(message), &random_state);
        size_t length = (size_t)(shrincs_test_next_random(&random_state) % (LONGEST_MESSAGE_BYTES + 1u));
        size_t cut = (size_t)(shrincs_test_next_random(&random_state) % (length + 1u));
        for (size_t engine = 0; engine < engine_count; engine++) {
            shrincs_hash_engine hashing;
            shrincs_hash_engine_init(&hashing, engines[engine]);
            shrincs_byte_span parts[2] = {{message, cut}, {&message[cut], length - cut}};
            unsigned char digest[32], earlier_digest[32];
            shrincs_sha256_of_parts(&hashing, parts, 2u, digest);
            uint64_t earlier_compressions =
                earlier_digest_of_two_parts(engines[engine], message, length, cut, earlier_digest);
            CHECK_BYTES(context, digest, earlier_digest, sizeof(digest));
            CHECK_INTEGER(context, hashing.compressions, earlier_compressions);
        }
    }
}

/* Both forms give the same status, the same detail and the same count. */
static void check_same_answer(test_context *context, shrincs_engine engine, const unsigned char *message,
                              size_t message_length, const unsigned char *signature, size_t signature_length,
                              const unsigned char public_key[SHRINCS_PUBLIC_KEY_BYTES]) {
    shrincs_verified verified, earlier_verified;
    shrincs_error_detail detail, earlier_detail;
    memset(&verified, 0, sizeof(verified));
    memset(&earlier_verified, 0, sizeof(earlier_verified));
    memset(&detail, 0, sizeof(detail));
    memset(&earlier_detail, 0, sizeof(earlier_detail));
    shrincs_status status =
        shrincs_verify_internal(engine, message, message_length, signature, signature_length, message, 3u, public_key,
                                SHRINCS_PUBLIC_KEY_BYTES, &verified, &detail);
    shrincs_status earlier_status =
        earlier_verify(engine, message, message_length, signature, signature_length, message, 3u, public_key,
                       SHRINCS_PUBLIC_KEY_BYTES, &earlier_verified, &earlier_detail);
    CHECK_INTEGER(context, status, earlier_status);
    CHECK(context, memcmp(&verified, &earlier_verified, sizeof(verified)) == 0);
    CHECK(context, memcmp(&detail, &earlier_detail, sizeof(detail)) == 0);
}

/* A valid signature of each path, then the same with one bit changed, then cut short. */
static void test_neutral_a_verification_answers_as_its_earlier_form_did(test_context *context) {
    uint64_t random_state = UINT64_C(0x5348524e43531012);
    shrincs_engine engine = shrincs_engine_fastest();
    unsigned char structure[SHRINCS_STRUCTURE_BYTES] = {SHRINCS_SHAPE_UNBALANCED, 12u};
    unsigned char seed[SHRINCS_SEED_BYTES], secret_key[SHRINCS_SECRET_KEY_BYTES], public_key[SHRINCS_PUBLIC_KEY_BYTES];
    unsigned char record[SHRINCS_STATE_RECORD_BYTES];
    shrincs_test_fill_random(seed, sizeof(seed), &random_state);
    CHECK_INTEGER(context, shrincs_generate_keys(engine, seed, structure, secret_key, public_key, NULL, NULL),
                  SHRINCS_OK);
    CHECK_INTEGER(context, shrincs_state_record_create(engine, secret_key, sizeof(secret_key), record, NULL),
                  SHRINCS_OK);
    for (size_t input = 0; input < DRAWN_SIGNATURES; input++) {
        unsigned char message[96], signature[SHRINCS_SIGNATURE_MAX_BYTES];
        shrincs_test_fill_random(message, sizeof(message), &random_state);
        size_t length = 0;
        shrincs_reservation reservation;
        int is_stateful =
            shrincs_state_reserve(record, secret_key, sizeof(secret_key), &reservation, NULL) == SHRINCS_OK;
        shrincs_status signed_status =
            is_stateful
                ? shrincs_sign_stateful(engine, message, sizeof(message), message, 3u, secret_key, sizeof(secret_key),
                                        &reservation, signature, sizeof(signature), &length, NULL)
                : shrincs_sign_stateless(engine, message, sizeof(message), message, 3u, secret_key, sizeof(secret_key),
                                         NULL, signature, sizeof(signature), &length, NULL);
        CHECK_INTEGER(context, signed_status, SHRINCS_OK);
        check_same_answer(context, engine, message, sizeof(message), signature, length, public_key);
        for (size_t change = 0; change < CHANGES_PER_SIGNATURE; change++) {
            uint64_t draw = shrincs_test_next_random(&random_state);
            /* One change in four is in the header, whose values choose the path and the sizes. */
            size_t changed_byte = (size_t)((draw >> 8) % (change % 4u == 0 ? 24u : length));
            unsigned char changed_bit = (unsigned char)(1u << (draw & 7u));
            signature[changed_byte] ^= changed_bit;
            check_same_answer(context, engine, message, sizeof(message), signature, length, public_key);
            check_same_answer(context, SHRINCS_ENGINE_PORTABLE, message, sizeof(message), signature,
                              (size_t)((draw >> 32) % (length + 1u)), public_key);
            signature[changed_byte] ^= changed_bit;
        }
    }
}

/* A status only says that two roots differ: here the roots themselves are compared, whatever the bytes. */
static void test_neutral_a_drawn_signature_leads_to_the_root_of_the_earlier_path(test_context *context) {
    uint64_t random_state = UINT64_C(0x5348524e43531013);
    shrincs_engine engines[2];
    size_t engine_count = shrincs_test_engines(engines);
    for (size_t input = 0; input < DRAWN_ROOTS; input++) {
        unsigned char body[SHRINCS_SPHX_SIGNATURE_SIZE_BYTES], public_seed[SHRINCS_HASH_SIZE_BYTES];
        unsigned char fors_digest[SHRINCS_FORS_DIGEST_SIZE_BYTES];
        shrincs_test_fill_random(body, sizeof(body), &random_state);
        shrincs_test_fill_random(public_seed, sizeof(public_seed), &random_state);
        shrincs_test_fill_random(fors_digest, sizeof(fors_digest), &random_state);
        uint64_t tree_index = shrincs_test_next_random(&random_state) >> (64u - SHRINCS_SPHX_TREE_INDEX_BITS);
        uint32_t leaf_index = (uint32_t)(shrincs_test_next_random(&random_state) >> (64u - SHRINCS_SPHX_XMSS_HEIGHT));
        for (size_t engine = 0; engine < engine_count; engine++) {
            shrincs_tweakable_hash hashes;
            shrincs_tweakable_init(&hashes, engines[engine], public_seed);
            shrincs_stateless_signature view;
            shrincs_decode_stateless(&view, body);
            shrincs_address_prefix bottom_tree = {0, tree_index};
            unsigned char fors_public_key[SHRINCS_HASH_SIZE_BYTES], root[SHRINCS_HASH_SIZE_BYTES];
            shrincs_fors_public_key_in_tree(&hashes, fors_public_key, view.fors_trees, fors_digest, &bottom_tree,
                                            leaf_index);
            shrincs_hypertree_root(&hashes, root, &view, fors_public_key, tree_index, leaf_index);
            unsigned char earlier_fors_public_key[SHRINCS_HASH_SIZE_BYTES], earlier_root[SHRINCS_HASH_SIZE_BYTES];
            uint64_t earlier_compressions =
                earlier_stateless_root(engines[engine], body, public_seed, fors_digest, tree_index, leaf_index,
                                       earlier_fors_public_key, earlier_root);
            CHECK_BYTES(context, fors_public_key, earlier_fors_public_key, sizeof(fors_public_key));
            CHECK_BYTES(context, root, earlier_root, sizeof(root));
            CHECK_INTEGER(context, hashes.hashing.compressions, earlier_compressions);
        }
    }
}

int main(int argument_count, char **arguments) {
    static const test_case cases[] = {
        TEST_CASE(test_neutral_a_message_in_two_parts_gives_the_digest_of_the_earlier_stream),
        TEST_CASE(test_neutral_a_verification_answers_as_its_earlier_form_did),
        TEST_CASE(test_neutral_a_drawn_signature_leads_to_the_root_of_the_earlier_path),
    };
    const char *filter = argument_count > 1 ? arguments[1] : NULL;
    return test_run_suite("earlier path", cases, TEST_CASE_COUNT(cases), filter);
}

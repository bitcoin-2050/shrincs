/* Copyright (c) 2026 Mounir R'Quiba. MIT license, see LICENSE. https://bitcoin2050.org */

/*
 * The hashing layer of SHRINCS: SHA-256 (FIPS 180-4), HMAC (RFC 2104), the engines and their
 * lanes, the tweakable hashes, the addresses, base_2b and the chains.
 */
#ifndef TEST_SHRINCS_HASHING_H
#define TEST_SHRINCS_HASHING_H

#include <stdint.h>
#include <string.h>

#include "support/test_framework.h"
#include "test_support.h"

/* The library writes this address in place only: here it is by value, as the others. */
static shrincs_address shrincs_address_fors_roots(shrincs_address_prefix prefix, uint32_t keypair_index) {
    shrincs_address address;
    shrincs_address_write_fors_roots(&address, &prefix, keypair_index);
    return address;
}

/* The digest of a message on one engine. */
static void digest_with(shrincs_engine engine, const unsigned char *message, size_t length,
                        unsigned char digest[SHRINCS_SHA256_DIGEST_SIZE_BYTES]) {
    shrincs_hash_engine hashing;
    shrincs_hash_engine_init(&hashing, engine);
    shrincs_byte_span part = {message, length};
    shrincs_sha256_of_parts(&hashing, &part, 1u, digest);
}

/* The examples of FIPS 180-2, appendix B (one block, two blocks) and the empty message, on
 * every engine. */
static void test_passing_fips_180_examples_on_every_engine(test_context *context) {
    static const char *const messages[3] = {"abc", "abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq", ""};
    static const char *const digests[3] = {"ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
                                           "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1",
                                           "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"};
    shrincs_engine engines[2];
    size_t engine_count = shrincs_test_engines(engines);
    for (size_t engine = 0; engine < engine_count; engine++) {
        for (size_t i = 0; i < 3u; i++) {
            unsigned char expected[SHRINCS_SHA256_DIGEST_SIZE_BYTES];
            size_t expected_length = 0;
            hex_decode_string(expected, sizeof(expected), &expected_length, digests[i]);
            unsigned char streamed[SHRINCS_SHA256_DIGEST_SIZE_BYTES];
            digest_with(engines[engine], (const unsigned char *)messages[i], strlen(messages[i]), streamed);
            CHECK_BYTES(context, streamed, expected, SHRINCS_SHA256_DIGEST_SIZE_BYTES);
        }
    }
}

/* RFC 4231, test cases 1 and 2 (keys of 20 and 4 bytes, zero-padded to a block). */
static void test_passing_hmac_rfc_4231_cases(test_context *context) {
    shrincs_block first_key;
    memset(first_key.bytes, 0, sizeof(first_key.bytes));
    memset(first_key.bytes, 0x0b, 20u);
    shrincs_block second_key;
    memset(second_key.bytes, 0, sizeof(second_key.bytes));
    memcpy(second_key.bytes, "Jefe", 4u);
    const shrincs_block *keys[2] = {&first_key, &second_key};
    static const char *const messages[2] = {"Hi There", "what do ya want for nothing?"};
    static const char *const tags[2] = {"b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7",
                                        "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"};
    shrincs_engine engines[2];
    size_t engine_count = shrincs_test_engines(engines);
    for (size_t engine = 0; engine < engine_count; engine++) {
        for (size_t i = 0; i < 2u; i++) {
            shrincs_hash_engine hashing;
            shrincs_hash_engine_init(&hashing, engines[engine]);
            shrincs_byte_span message = {(const unsigned char *)messages[i], strlen(messages[i])};
            unsigned char tag[SHRINCS_SHA256_DIGEST_SIZE_BYTES];
            shrincs_hmac_sha256(&hashing, keys[i], &message, 1u, tag);
            unsigned char expected[SHRINCS_SHA256_DIGEST_SIZE_BYTES];
            size_t expected_length = 0;
            hex_decode_string(expected, sizeof(expected), &expected_length, tags[i]);
            CHECK_BYTES(context, tag, expected, SHRINCS_SHA256_DIGEST_SIZE_BYTES);
        }
    }
}

/* One compression per 64 bytes of padded message, counted: ceil((len + 9) / 64). */
static void test_derived_compressions_are_counted_per_padded_block(test_context *context) {
    static unsigned char message[300];
    memset(message, 0xa5, sizeof(message));
    for (size_t length = 0; length < sizeof(message); length++) {
        shrincs_hash_engine hashing;
        shrincs_hash_engine_init(&hashing, SHRINCS_ENGINE_PORTABLE);
        shrincs_byte_span part = {message, length};
        unsigned char digest[SHRINCS_SHA256_DIGEST_SIZE_BYTES];
        shrincs_sha256_of_parts(&hashing, &part, 1u, digest);
        CHECK_INTEGER(context, hashing.compressions, shrincs_test_padded_blocks(length));
    }
}

/* An empty part changes neither the digest nor the count. */
static void test_neutral_empty_parts_change_nothing(test_context *context) {
    shrincs_hash_engine plain;
    shrincs_hash_engine_init(&plain, SHRINCS_ENGINE_PORTABLE);
    shrincs_byte_span whole = {(const unsigned char *)"bitcoin", 7u};
    unsigned char expected[SHRINCS_SHA256_DIGEST_SIZE_BYTES];
    shrincs_sha256_of_parts(&plain, &whole, 1u, expected);
    shrincs_hash_engine with_empty;
    shrincs_hash_engine_init(&with_empty, SHRINCS_ENGINE_PORTABLE);
    shrincs_byte_span parts[5] = {{NULL, 0},
                                  {(const unsigned char *)"bit", 3u},
                                  {(const unsigned char *)"", 0},
                                  {(const unsigned char *)"coin", 4u},
                                  {NULL, 0}};
    unsigned char obtained[SHRINCS_SHA256_DIGEST_SIZE_BYTES];
    shrincs_sha256_of_parts(&with_empty, parts, 5u, obtained);
    CHECK_BYTES(context, obtained, expected, SHRINCS_SHA256_DIGEST_SIZE_BYTES);
    CHECK_INTEGER(context, with_empty.compressions, plain.compressions);
}

/* Resuming from the state after a whole first block gives the digest of the whole message:
 * the cached pk_seed state of the tweakable hashes is sound. */
static void test_inverse_resumed_stream_equals_one_shot_digest(test_context *context) {
    unsigned char whole[64 + 44];
    memset(whole, 0x5c, 64u);
    memcpy(&whole[64], "the rest of the message, longer than nothing", 44u);
    shrincs_engine engines[2];
    size_t engine_count = shrincs_test_engines(engines);
    for (size_t engine = 0; engine < engine_count; engine++) {
        shrincs_hash_engine hashing;
        shrincs_hash_engine_init(&hashing, engines[engine]);
        shrincs_sha256_state state = SHRINCS_INITIAL_STATE;
        shrincs_block first_block;
        memcpy(first_block.bytes, whole, 64u);
        shrincs_compress_block(&hashing, &state, &first_block);
        shrincs_sha256_stream resumed;
        shrincs_stream_resume(&resumed, &state, 64u);
        shrincs_stream_update(&resumed, &hashing, &whole[64], 44u);
        unsigned char resumed_digest[SHRINCS_SHA256_DIGEST_SIZE_BYTES];
        shrincs_stream_finalize(&resumed, &hashing, resumed_digest);
        unsigned char expected[SHRINCS_SHA256_DIGEST_SIZE_BYTES];
        digest_with(engines[engine], whole, sizeof(whole), expected);
        CHECK_BYTES(context, resumed_digest, expected, SHRINCS_SHA256_DIGEST_SIZE_BYTES);
    }
}

/* Any states (not only those reachable from the initial value) and every lane count: every
 * engine agrees with the portable one-block compression, and a block sequence equals one
 * block at a time. */
static void test_derived_engines_agree_on_random_states_and_blocks(test_context *context) {
    uint64_t random_state = UINT64_C(0x5348524e43530001);
    shrincs_engine engines[2];
    size_t engine_count = shrincs_test_engines(engines);
    for (size_t round = 0; round < 256u; round++) {
        shrincs_sha256_state start_states[SHRINCS_MAX_LANES];
        shrincs_block blocks[SHRINCS_MAX_LANES];
        shrincs_test_fill_random((unsigned char *)start_states, sizeof(start_states), &random_state);
        shrincs_test_fill_random((unsigned char *)blocks, sizeof(blocks), &random_state);
        for (size_t lanes = 1; lanes <= SHRINCS_MAX_LANES; lanes++) {
            shrincs_sha256_state expected[SHRINCS_MAX_LANES];
            memcpy(expected, start_states, sizeof(expected));
            for (size_t lane = 0; lane < lanes; lane++) {
                shrincs_compress_block_portable(&expected[lane], &blocks[lane]);
            }
            for (size_t engine = 0; engine < engine_count; engine++) {
                shrincs_sha256_state states[SHRINCS_MAX_LANES];
                memcpy(states, start_states, sizeof(states));
                shrincs_hash_engine hashing;
                shrincs_hash_engine_init(&hashing, engines[engine]);
                shrincs_compress_lanes(&hashing, states, blocks, lanes);
                CHECK(context, memcmp(states, expected, lanes * sizeof(shrincs_sha256_state)) == 0);
                CHECK_INTEGER(context, hashing.compressions, lanes);
            }
        }
    }
}

/* Several blocks of one message: the sequence call equals block after block. */
static void test_inverse_block_sequence_equals_one_block_at_a_time(test_context *context) {
    uint64_t random_state = UINT64_C(0x5348524e43530002);
    shrincs_engine engines[2];
    size_t engine_count = shrincs_test_engines(engines);
    for (size_t block_count = 0; block_count <= 6u; block_count++) {
        shrincs_block blocks[6];
        shrincs_sha256_state start_state;
        shrincs_test_fill_random((unsigned char *)blocks, sizeof(blocks), &random_state);
        shrincs_test_fill_random((unsigned char *)&start_state, sizeof(start_state), &random_state);
        for (size_t engine = 0; engine < engine_count; engine++) {
            shrincs_hash_engine hashing;
            shrincs_hash_engine_init(&hashing, engines[engine]);
            shrincs_sha256_state sequence_state = start_state;
            shrincs_compress_blocks_of(&hashing, &sequence_state, blocks, block_count, SHRINCS_PUBLIC_VALUES);
            shrincs_sha256_state one_at_a_time = start_state;
            for (size_t block = 0; block < block_count; block++) {
                shrincs_compress_block(&hashing, &one_at_a_time, &blocks[block]);
            }
            CHECK(context, memcmp(&sequence_state, &one_at_a_time, sizeof(sequence_state)) == 0);
        }
    }
}

/* A batch of any size from one state: as many compressions as blocks, each output the
 * truncated digest of its own block. */
static void test_derived_hash_from_state_hashes_each_block_once(test_context *context) {
    uint64_t random_state = UINT64_C(0x5348524e43530003);
    shrincs_engine engines[2];
    size_t engine_count = shrincs_test_engines(engines);
    for (size_t block_count = 0; block_count <= 11u; block_count++) {
        shrincs_block blocks[11];
        shrincs_sha256_state start_state;
        shrincs_test_fill_random((unsigned char *)blocks, sizeof(blocks), &random_state);
        shrincs_test_fill_random((unsigned char *)&start_state, sizeof(start_state), &random_state);
        for (size_t engine = 0; engine < engine_count; engine++) {
            shrincs_hash_engine hashing;
            shrincs_hash_engine_init(&hashing, engines[engine]);
            shrincs_hash_value outputs[11];
            shrincs_hash_from_state(&hashing, &start_state, blocks, block_count, outputs, SHRINCS_PUBLIC_VALUES);
            CHECK_INTEGER(context, hashing.compressions, block_count);
            for (size_t block = 0; block < block_count; block++) {
                shrincs_sha256_state state = start_state;
                shrincs_compress_block_portable(&state, &blocks[block]);
                unsigned char expected[SHRINCS_HASH_SIZE_BYTES];
                shrincs_truncated_digest(expected, &state);
                CHECK_BYTES(context, outputs[block].bytes, expected, SHRINCS_HASH_SIZE_BYTES);
            }
        }
    }
}

/* sha256(pk_seed || zeros(48) || ADRS || input)[:16], the BIP's definition, on the stream. */
static void by_definition(unsigned char output[SHRINCS_HASH_SIZE_BYTES], const unsigned char *public_seed,
                          const unsigned char *address, size_t address_length, const unsigned char *input,
                          size_t input_length) {
    static const unsigned char zeros[48] = {0};
    shrincs_byte_span parts[4] = {{public_seed, 16u}, {zeros, 48u}, {address, address_length}, {input, input_length}};
    shrincs_hash_engine hashing;
    shrincs_hash_engine_init(&hashing, SHRINCS_ENGINE_PORTABLE);
    unsigned char digest[SHRINCS_SHA256_DIGEST_SIZE_BYTES];
    shrincs_sha256_of_parts(&hashing, parts, 4u, digest);
    memcpy(output, digest, SHRINCS_HASH_SIZE_BYTES);
}

/* The cached pk_seed state and the prepared padding give the definitions' outputs, one
 * compression each for F, H and H_grind. */
static void test_derived_one_block_functions_equal_their_definitions(test_context *context) {
    uint64_t random_state = UINT64_C(0x5348524e43530004);
    shrincs_engine engines[2];
    size_t engine_count = shrincs_test_engines(engines);
    for (size_t round = 0; round < 64u; round++) {
        unsigned char public_seed[16], left[16], right[16], digest[32], both[32], grind_input[42];
        shrincs_test_fill_random(public_seed, 16u, &random_state);
        shrincs_test_fill_random(left, 16u, &random_state);
        shrincs_test_fill_random(right, 16u, &random_state);
        shrincs_test_fill_random(digest, 32u, &random_state);
        uint16_t counter = (uint16_t)shrincs_test_next_random(&random_state);
        shrincs_address_prefix prefix = {(uint8_t)round, shrincs_test_next_random(&random_state)};
        memcpy(both, left, 16u);
        memcpy(&both[16], right, 16u);
        memcpy(grind_input, digest, 32u);
        memset(&grind_input[32], 0, 8u);
        grind_input[40] = (unsigned char)(counter >> 8);
        grind_input[41] = (unsigned char)counter;
        for (size_t engine = 0; engine < engine_count; engine++) {
            shrincs_tweakable_hash hashes;
            shrincs_tweakable_init(&hashes, engines[engine], public_seed);
            shrincs_address chain_address = shrincs_address_wots_c_hash(prefix, 7u);
            shrincs_address node_address = shrincs_address_fxmss_tree(prefix);
            shrincs_address grind_address = shrincs_address_wots_c_grind(prefix);
            unsigned char obtained[16], expected[16];
            shrincs_chain_hash(&hashes, obtained, &chain_address, left);
            by_definition(expected, public_seed, chain_address.bytes, 22u, left, 16u);
            CHECK_BYTES(context, obtained, expected, 16u);
            shrincs_node_hash(&hashes, obtained, &node_address, left, right);
            by_definition(expected, public_seed, node_address.bytes, 22u, both, 32u);
            CHECK_BYTES(context, obtained, expected, 16u);
            shrincs_grind_hash(&hashes, obtained, &grind_address, digest, counter);
            by_definition(expected, public_seed, grind_address.bytes, 10u, grind_input, 42u);
            CHECK_BYTES(context, obtained, expected, 16u);
            CHECK_INTEGER(context, hashes.hashing.compressions, 1u + 3u);
        }
    }
}

/* The multi-block T functions, for the three input sizes of the BIP, by the stream and by
 * the interleaved lanes of t_many. */
static void test_derived_multi_block_functions_equal_their_definitions(test_context *context) {
    static const size_t input_lengths[3] = {160u, 512u, 560u};
    unsigned char public_seed[16];
    uint64_t random_state = UINT64_C(0x5348524e43530005);
    shrincs_test_fill_random(public_seed, 16u, &random_state);
    shrincs_address_prefix prefix = {4u, 77u};
    shrincs_engine engines[2];
    size_t engine_count = shrincs_test_engines(engines);
    for (size_t size = 0; size < 3u; size++) {
        static unsigned char inputs[4][560];
        shrincs_test_fill_random(&inputs[0][0], sizeof(inputs), &random_state);
        shrincs_address addresses[4];
        const unsigned char *input_pointers[4];
        unsigned char expected[4][16];
        for (size_t key = 0; key < 4u; key++) {
            addresses[key] = shrincs_address_fors_roots(prefix, (uint32_t)key);
            input_pointers[key] = inputs[key];
            by_definition(expected[key], public_seed, addresses[key].bytes, 22u, inputs[key], input_lengths[size]);
        }
        for (size_t engine = 0; engine < engine_count; engine++) {
            shrincs_tweakable_hash hashes;
            shrincs_tweakable_init(&hashes, engines[engine], public_seed);
            unsigned char streamed[16];
            shrincs_compress_values(&hashes, streamed, &addresses[0], inputs[0], input_lengths[size]);
            CHECK_BYTES(context, streamed, expected[0], 16u);
            for (size_t key_count = 1; key_count <= 4u; key_count++) {
                shrincs_hash_value outputs[4];
                shrincs_t_many(&hashes, addresses, input_pointers, input_lengths[size], key_count, outputs);
                for (size_t key = 0; key < key_count; key++) {
                    CHECK_BYTES(context, outputs[key].bytes, expected[key], 16u);
                }
            }
        }
    }
}

/* The payload layouts of "ADRS Payloads", byte for byte. */
static void test_derived_address_layouts_follow_the_bip_tables(test_context *context) {
    shrincs_address_prefix prefix = {0xab, UINT64_C(0x0102030405060708)};
    static const unsigned char common[9] = {0xab, 1, 2, 3, 4, 5, 6, 7, 8};
    shrincs_fors_node fors_node = {13u, 0x1234u};
    static const unsigned char structure[2] = {1, 20};
    shrincs_address addresses[5] = {
        shrincs_address_wots_tw_hash(prefix, 0x11u, 0x22u), shrincs_address_xmss_tree(prefix, 5u, 9u),
        shrincs_address_fors_tree(prefix, 3u, fors_node), shrincs_address_wots_c_prf(prefix, structure, 31u),
        shrincs_address_fors_prf(prefix, 2u, 70u)};
    static const unsigned char type_bytes[5] = {0, 2, 3, 21, 6};
    static const unsigned char payloads[5][12] = {{0, 0, 0, 0x11, 0, 0, 0, 0x22, 0, 0, 0, 0},
                                                  {0, 0, 0, 0, 0, 0, 0, 5, 0, 0, 0, 9},
                                                  {0, 0, 0, 3, 0, 0, 0, 13, 0, 0, 0x12, 0x34},
                                                  {1, 20, 0, 0, 0, 0, 0, 31, 0, 0, 0, 0},
                                                  {0, 0, 0, 2, 0, 0, 0, 0, 0, 0, 0, 70}};
    for (size_t i = 0; i < 5u; i++) {
        CHECK_BYTES(context, addresses[i].bytes, common, 9u);
        CHECK_INTEGER(context, addresses[i].bytes[9], type_bytes[i]);
        CHECK_BYTES(context, &addresses[i].bytes[10], payloads[i], 12u);
    }
}

/* The worked example of BIP 363 ("WOTS-TW", "Example"): checksum 260, appended as
 * 0001 0000 0100. */
static void test_passing_bip_checksum_example(test_context *context) {
    static const uint8_t message_indexes[32] = {10, 11, 2, 2, 3, 12, 15, 8, 1, 2, 8, 2, 2, 10, 9, 13,
                                                10, 11, 2, 2, 3, 12, 15, 8, 1, 2, 8, 2, 2, 10, 9, 13};
    unsigned char message[16];
    for (size_t i = 0; i < 16u; i++) {
        message[i] = (unsigned char)((message_indexes[2u * i] << 4) | message_indexes[2u * i + 1u]);
    }
    uint8_t indexes[SHRINCS_WOTS_TW_CHAIN_COUNT];
    shrincs_wots_tw_message_to_indexes(indexes, message);
    CHECK_BYTES(context, indexes, message_indexes, 32u);
    static const uint8_t checksum_indexes[3] = {1, 0, 4};
    CHECK_BYTES(context, &indexes[32], checksum_indexes, 3u);
}

/* base_2b by single bits, the slowest correct way. */
static uint16_t bit_by_bit_value(const unsigned char *bytes, size_t byte_count, size_t first_bit, unsigned width) {
    uint16_t value = 0;
    for (unsigned offset = 0; offset < width; offset++) {
        size_t position = first_bit + offset;
        unsigned bit = position / 8u < byte_count ? (bytes[position / 8u] >> (7u - position % 8u)) & 1u : 0u;
        value = (uint16_t)((value << 1) | bit);
    }
    return value;
}

static void test_derived_base_2b_matches_bit_by_bit_reading(test_context *context) {
    uint64_t random_state = UINT64_C(0x5348524e43530006);
    static const unsigned widths[3] = {13u, 4u, 13u};
    static const size_t counts[3] = {10u, 32u, 11u};
    for (size_t round = 0; round < 512u; round++) {
        unsigned char bytes[17];
        shrincs_test_fill_random(bytes, sizeof(bytes), &random_state);
        for (size_t form = 0; form < 3u; form++) {
            uint16_t values[32];
            shrincs_base_2b(values, counts[form], bytes, sizeof(bytes), widths[form]);
            for (size_t i = 0; i < counts[form]; i++) {
                CHECK_INTEGER(context, values[i],
                              bit_by_bit_value(bytes, sizeof(bytes), i * widths[form], widths[form]));
            }
        }
    }
}

/* Missing trailing bits count as zero: 17 bytes fill ten 13-bit values; an eleventh has 6
 * bits of input and 7 zero bits. */
static void test_neutral_missing_trailing_bits_count_as_zero(test_context *context) {
    unsigned char all_ones[17];
    memset(all_ones, 0xff, sizeof(all_ones));
    uint16_t values[11];
    shrincs_base_2b(values, 11u, all_ones, sizeof(all_ones), 13u);
    for (size_t i = 0; i < 9u; i++) {
        CHECK_INTEGER(context, values[i], 0x1fff);
    }
    CHECK_INTEGER(context, values[10], 0x1fff & ~0x7f);
}

/* FIPS 205, Algorithm 7, lines 3-7: the checksum shifted by 4 and read with base_2b. */
static void test_derived_checksum_matches_the_fips_205_algorithm(test_context *context) {
    uint64_t random_state = UINT64_C(0x5348524e43530007);
    for (size_t round = 0; round < 1024u; round++) {
        unsigned char message[16];
        shrincs_test_fill_random(message, sizeof(message), &random_state);
        uint16_t message_indexes[32];
        shrincs_base_2b(message_indexes, 32u, message, 16u, 4u);
        uint32_t index_sum = 0;
        for (size_t i = 0; i < 32u; i++) {
            index_sum += message_indexes[i];
        }
        uint32_t shifted_checksum = (480u - index_sum) << 4;
        unsigned char checksum_bytes[2] = {(unsigned char)(shifted_checksum >> 8), (unsigned char)shifted_checksum};
        uint16_t checksum_indexes[3];
        shrincs_base_2b(checksum_indexes, 3u, checksum_bytes, 2u, 4u);
        uint8_t indexes[SHRINCS_WOTS_TW_CHAIN_COUNT];
        shrincs_wots_tw_message_to_indexes(indexes, message);
        for (size_t i = 0; i < 32u; i++) {
            CHECK_INTEGER(context, indexes[i], message_indexes[i]);
        }
        for (size_t i = 0; i < 3u; i++) {
            CHECK_INTEGER(context, indexes[32u + i], checksum_indexes[i]);
        }
    }
}

/* A WOTS+C index set exists exactly when the nibbles sum to 240, and then it is the
 * nibbles in order. */
static void test_inverse_constant_sum_indexes_are_the_hash_nibbles(test_context *context) {
    unsigned char hash[16];
    memset(hash, 0xf0, sizeof(hash));
    uint8_t indexes[SHRINCS_WOTS_C_CHAIN_COUNT];
    CHECK(context, shrincs_wots_c_constant_sum_indexes(indexes, hash));
    for (size_t i = 0; i < 32u; i++) {
        CHECK_INTEGER(context, indexes[i], i % 2u == 0 ? 15 : 0);
    }
    uint64_t random_state = UINT64_C(0x5348524e43530008);
    for (size_t round = 0; round < 1024u; round++) {
        shrincs_test_fill_random(hash, sizeof(hash), &random_state);
        unsigned nibble_sum = 0;
        for (size_t i = 0; i < 16u; i++) {
            nibble_sum += (unsigned)(hash[i] >> 4) + (unsigned)(hash[i] & 0x0fu);
        }
        CHECK_INTEGER(context, shrincs_wots_c_constant_sum_indexes(indexes, hash), nibble_sum == 240u);
    }
}

/* One chain at a time, one F call per step: wots_c_chain_iter as written. */
static void one_chain_at_a_time(shrincs_tweakable_hash *hashes, unsigned char value[16], shrincs_address chain_address,
                                unsigned start_index, unsigned step_count) {
    for (unsigned hash_index = start_index; hash_index < start_index + step_count; hash_index++) {
        shrincs_address step_address = chain_address;
        shrincs_write_be32(&step_address.bytes[SHRINCS_HASH_INDEX_OFFSET], hash_index);
        shrincs_chain_hash(hashes, value, &step_address, value);
    }
}

/* Any start indexes and step counts: the lockstep walk gives what walking each chain alone
 * gives, with exactly one compression per step. */
static void test_derived_lockstep_walk_equals_one_chain_at_a_time(test_context *context) {
    uint64_t random_state = UINT64_C(0x5348524e43530009);
    shrincs_engine engines[2];
    size_t engine_count = shrincs_test_engines(engines);
    for (size_t round = 0; round < 64u; round++) {
        unsigned char public_seed[16];
        uint8_t start_indexes[35], step_counts[35];
        shrincs_hash_value start_values[35];
        shrincs_test_fill_random(public_seed, 16u, &random_state);
        shrincs_test_fill_random((unsigned char *)start_values, sizeof(start_values), &random_state);
        uint64_t total_steps = 0;
        for (size_t chain = 0; chain < 35u; chain++) {
            start_indexes[chain] = (uint8_t)(shrincs_test_next_random(&random_state) % 16u);
            unsigned steps = (unsigned)(shrincs_test_next_random(&random_state) % 16u);
            step_counts[chain] = (uint8_t)(steps < 15u - start_indexes[chain] ? steps : 15u - start_indexes[chain]);
            total_steps += step_counts[chain];
        }
        shrincs_address_prefix prefix = {2u, 99u};
        shrincs_address key_address = shrincs_address_wots_tw_hash(prefix, 5u, 0);
        for (size_t engine = 0; engine < engine_count; engine++) {
            shrincs_tweakable_hash hashes;
            shrincs_tweakable_init(&hashes, engines[engine], public_seed);
            shrincs_chain_walk walk = {&key_address, 35u, start_indexes, step_counts, 35u, SHRINCS_PUBLIC_VALUES};
            shrincs_hash_value walked[35];
            memcpy(walked, start_values, sizeof(walked));
            shrincs_walk_chains(&hashes, &walk, walked);
            CHECK_INTEGER(context, hashes.hashing.compressions, 1u + total_steps);
            for (size_t chain = 0; chain < 35u; chain++) {
                unsigned char alone[16];
                memcpy(alone, start_values[chain].bytes, 16u);
                shrincs_address chain_address = shrincs_address_with_chain_index(key_address, (uint32_t)chain);
                one_chain_at_a_time(&hashes, alone, chain_address, start_indexes[chain], step_counts[chain]);
                CHECK_BYTES(context, walked[chain].bytes, alone, 16u);
            }
        }
    }
}

/* Chains that make no step keep their start value and cost nothing. */
static void test_neutral_chains_without_steps_keep_their_values(test_context *context) {
    shrincs_hash_value start_values[32];
    for (size_t chain = 0; chain < 32u; chain++) {
        memset(start_values[chain].bytes, (int)chain, 16u);
    }
    static const uint8_t start_indexes[32] = {15, 15, 15, 15, 15, 15, 15, 15, 15, 15, 15, 15, 15, 15, 15, 15,
                                              15, 15, 15, 15, 15, 15, 15, 15, 15, 15, 15, 15, 15, 15, 15, 15};
    static const uint8_t no_steps[32] = {0};
    shrincs_address_prefix prefix = {250u, 3u};
    shrincs_address key_address = shrincs_address_wots_c_hash(prefix, 0);
    shrincs_chain_walk walk = {&key_address, 32u, start_indexes, no_steps, 32u, SHRINCS_SECRET_VALUES};
    unsigned char public_seed[16];
    memset(public_seed, 1, sizeof(public_seed));
    shrincs_tweakable_hash hashes;
    shrincs_tweakable_init(&hashes, shrincs_engine_fastest(), public_seed);
    shrincs_hash_value walked[32];
    memcpy(walked, start_values, sizeof(walked));
    shrincs_walk_chains(&hashes, &walk, walked);
    CHECK(context, memcmp(walked, start_values, sizeof(walked)) == 0);
    CHECK_INTEGER(context, hashes.hashing.compressions, 1);
}

/* A count above the chains sorted hashes these chains and no other. */
static void test_breaking_a_step_of_more_chains_than_sorted_hashes_the_sorted_ones(test_context *context) {
    static const uint8_t start_indexes[2] = {0, 0};
    static const uint8_t step_counts[2] = {1, 2};
    static const shrincs_hash_value values[2] = {{{0}}};
    shrincs_address_prefix prefix = {250u, 3u};
    shrincs_address key_address = shrincs_address_wots_c_hash(prefix, 0);
    shrincs_chain_walk walk = {&key_address, 2u, start_indexes, step_counts, 2u, SHRINCS_SECRET_VALUES};
    shrincs_sorted_chains sorted;
    memset(&sorted, 0, sizeof(sorted));
    shrincs_sort_longest_walks_first(&sorted, &walk, values);
    CHECK_INTEGER(context, sorted.count, 2);
    shrincs_block free_place = sorted.blocks[2];
    unsigned char public_seed[16];
    memset(public_seed, 1, sizeof(public_seed));
    shrincs_tweakable_hash hashes;
    shrincs_tweakable_init(&hashes, shrincs_engine_fastest(), public_seed);
    shrincs_sorted_step(&sorted, &hashes, 3u, 0);
    CHECK_INTEGER(context, hashes.hashing.compressions, 3);
    CHECK(context, memcmp(&sorted.blocks[2], &free_place, sizeof(free_place)) == 0);
}

#endif

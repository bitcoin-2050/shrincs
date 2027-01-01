/* Copyright (c) 2026 Mounir R'Quiba. MIT license, see LICENSE. https://bitcoin2050.org */

/*
 * The engine that hashes eight blocks at once on AVX2, asked for by its name: on a processor that has the SHA
 * instructions as well, the library never chooses it. On a processor without AVX2, a test only checks that the library
 * does not choose it either. The one of the registers is about the whole library.
 */
#ifndef TEST_SHRINCS_EIGHT_LANES_H
#define TEST_SHRINCS_EIGHT_LANES_H

#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include "support/registers.h"
#include "support/test_framework.h"
#include "test_constructions.h"
#include "test_hashing.h"
#include "test_support.h"

#if SHRINCS_HAS_AVX2_LANES

#include <cpuid.h>

/* More blocks than three groups of eight, and a last group of every size. */
#define EIGHT_LANES_MAX_BLOCKS 26u
#define BITS_OF_A_BLOCK (SHRINCS_SHA256_BLOCK_SIZE_BYTES * SHRINCS_BITS_PER_BYTE)
/* No hash has digits that sum to more than 32 times 15. */
#define IMPOSSIBLE_DIGIT_SUM 481u

/* Whether this processor has AVX2. Without it a test has nothing to run, and the library never chooses this engine. */
static int has_avx2(test_context *context) {
    int is_there = shrincs_avx2_lanes_detected();
    CHECK(context, is_there || shrincs_engine_fastest() != SHRINCS_ENGINE_X86_AVX2);
    return is_there;
}

/* The same hashes of one drawn key, on the portable engine and on AVX2, in the place of the fastest one. */
static engine_pair drawn_pair_on_avx2(uint64_t *random_state) {
    engine_pair hashes = drawn_engine_pair(random_state);
    hashes.fastest = hashes.portable;
    hashes.fastest.hashing.engine = SHRINCS_ENGINE_X86_AVX2;
    return hashes;
}

/* The same answers as those that the macros of the compiler bring. */
static void test_passing_the_processor_answers_as_it_does_to_the_compiler(test_context *context) {
    uint32_t eax = 0;
    uint32_t ebx = 0;
    uint32_t ecx = 0;
    uint32_t edx = 0;
    __cpuid_count(SHRINCS_CPUID_EXTENDED_FEATURES_LEAF, 0, eax, ebx, ecx, edx);
    shrincs_processor_answer extended_features = shrincs_ask_processor(SHRINCS_CPUID_EXTENDED_FEATURES_LEAF, 0);
    CHECK(context, shrincs_highest_processor_leaf() >= SHRINCS_CPUID_EXTENDED_FEATURES_LEAF);
    CHECK_INTEGER(context, extended_features.eax, eax);
    CHECK_INTEGER(context, extended_features.ebx, ebx);
    CHECK_INTEGER(context, extended_features.ecx, ecx);
}

/* The compiler asks the processor and the system in its own way, with its runtime library. Some builds have none to
 * link, for NetBSD or for macOS from Linux: tests/CMakeLists.txt tries. */
#ifdef TEST_COMPILER_FINDS_AVX2
static void test_passing_avx2_is_found_where_the_compiler_finds_it(test_context *context) {
    __builtin_cpu_init();
    CHECK_INTEGER(context, shrincs_avx2_lanes_detected(), __builtin_cpu_supports("avx2") != 0);
}
#endif

/* The SHA instructions come first, then AVX2, then plain C. */
static void test_derived_avx2_is_chosen_only_without_the_sha_instructions(test_context *context) {
    shrincs_engine without_sha = shrincs_avx2_lanes_detected() ? SHRINCS_ENGINE_X86_AVX2 : SHRINCS_ENGINE_PORTABLE;
    CHECK_INTEGER(context, shrincs_engine_fastest(),
                  shrincs_x86_lanes_detected() ? SHRINCS_ENGINE_X86_SHA_NI : without_sha);
}

/* Any number of blocks, the last group full or not. */
static void test_passing_eight_lanes_give_the_hashes_of_the_portable_engine(test_context *context) {
    if (!has_avx2(context)) {
        return;
    }
    uint64_t random_state = UINT64_C(0x5348524e4356000a);
    engine_pair hashes = drawn_pair_on_avx2(&random_state);
    shrincs_block blocks[EIGHT_LANES_MAX_BLOCKS];
    shrincs_test_fill_random(blocks[0].bytes, sizeof(blocks), &random_state);
    for (size_t block_count = 0; block_count <= EIGHT_LANES_MAX_BLOCKS; block_count++) {
        shrincs_hash_value expected[EIGHT_LANES_MAX_BLOCKS];
        shrincs_hash_value obtained[EIGHT_LANES_MAX_BLOCKS];
        memset(expected, 0xee, sizeof(expected));
        memset(obtained, 0xee, sizeof(obtained));
        shrincs_hash_blocks(&hashes.portable, blocks, block_count, expected);
        shrincs_hash_blocks(&hashes.fastest, blocks, block_count, obtained);
        /* The bytes after the last output are compared too: nothing is written there. */
        CHECK(context, memcmp(obtained, expected, sizeof(expected)) == 0);
        check_same_count(context, &hashes);
    }
}

/* Every bit of a block counts, and no lane sees what is in another. */
static void test_breaking_a_bit_changed_in_one_lane_changes_the_output_of_that_lane_alone(test_context *context) {
    if (!has_avx2(context)) {
        return;
    }
    uint64_t random_state = UINT64_C(0x5348524e4356000b);
    engine_pair hashes = drawn_pair_on_avx2(&random_state);
    shrincs_block blocks[SHRINCS_AVX2_LANES];
    shrincs_hash_value before[SHRINCS_AVX2_LANES];
    shrincs_hash_value after[SHRINCS_AVX2_LANES];
    shrincs_test_fill_random(blocks[0].bytes, sizeof(blocks), &random_state);
    shrincs_hash_blocks(&hashes.fastest, blocks, SHRINCS_AVX2_LANES, before);
    for (size_t bit = 0; bit < BITS_OF_A_BLOCK; bit++) {
        size_t changed_lane = bit % SHRINCS_AVX2_LANES;
        unsigned char *byte = &blocks[changed_lane].bytes[bit / SHRINCS_BITS_PER_BYTE];
        /* A bit of each place in the byte, though the lane follows the bit. */
        unsigned char mask = (unsigned char)(1u << (bit / SHRINCS_AVX2_LANES + bit) % SHRINCS_BITS_PER_BYTE);
        *byte ^= mask;
        shrincs_hash_blocks(&hashes.fastest, blocks, SHRINCS_AVX2_LANES, after);
        *byte ^= mask;
        for (size_t lane = 0; lane < SHRINCS_AVX2_LANES; lane++) {
            int is_the_same = memcmp(after[lane].bytes, before[lane].bytes, SHRINCS_HASH_SIZE_BYTES) == 0;
            CHECK_INTEGER(context, is_the_same, lane != changed_lane);
        }
    }
}

/* All the counters are tried, none is given, and nothing is written. */
static void test_breaking_a_search_on_avx2_without_a_good_counter_finds_none(test_context *context) {
    if (!has_avx2(context)) {
        return;
    }
    uint64_t random_state = UINT64_C(0x5348524e4356000c);
    engine_pair hashes = drawn_pair_on_avx2(&random_state);
    shrincs_block block;
    shrincs_test_fill_random(block.bytes, sizeof(block.bytes), &random_state);
    uint32_t counter = 7u;
    static const unsigned char untouched[SHRINCS_HASH_SIZE_BYTES] = {0};
    unsigned char hash[SHRINCS_HASH_SIZE_BYTES] = {0};
    CHECK_INTEGER(context,
                  shrincs_avx2_grind(&hashes.fastest.seeded_state, &block, IMPOSSIBLE_DIGIT_SUM,
                                     SHRINCS_GRIND_COUNTER_COUNT, &counter, hash),
                  SHRINCS_GRIND_COUNTER_COUNT);
    CHECK_INTEGER(context, counter, SHRINCS_GRIND_COUNTER_COUNT);
    CHECK_BYTES(context, hash, untouched, sizeof(hash));
}

/* The first good counter, whichever lane it falls in, and as many hashes counted. */
static void test_derived_the_counter_found_on_avx2_is_the_smallest_one(test_context *context) {
    if (!has_avx2(context)) {
        return;
    }
    uint64_t random_state = UINT64_C(0x5348524e4356000d);
    unsigned int lanes_seen = 0;
    for (size_t round = 0; round < 4u * DRAWN_KEYS; round++) {
        engine_pair hashes = drawn_pair_on_avx2(&random_state);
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
        lanes_seen |= 1u << obtained % SHRINCS_AVX2_LANES;
    }
    CHECK_INTEGER(context, lanes_seen, 0xff);
}

/* A key has the same public key alone, or beside others whose chains fill the lanes that it leaves. */
static void test_neutral_a_key_on_avx2_does_not_depend_on_those_beside_it(test_context *context) {
    if (!has_avx2(context)) {
        return;
    }
    static const shrincs_wots_key_kind kinds[2] = {SHRINCS_WOTS_HYPERTREE_LEAF, SHRINCS_WOTS_FXMSS_LEAF};
    uint64_t random_state = UINT64_C(0x5348524e4356000e);
    engine_pair hashes = drawn_pair_on_avx2(&random_state);
    unsigned char secret_seed[SHRINCS_HASH_SIZE_BYTES];
    shrincs_test_fill_random(secret_seed, sizeof(secret_seed), &random_state);
    for (size_t kind = 0; kind < 2u; kind++) {
        shrincs_wots_key keys[SHRINCS_MAX_LANES];
        shrincs_hash_value alone[SHRINCS_MAX_LANES];
        for (size_t key = 0; key < SHRINCS_MAX_LANES; key++) {
            keys[key] = drawn_wots_key(kinds[kind], &random_state);
            shrincs_wots_public_keys(&hashes.portable, secret_seed, &keys[key], 1u, &alone[key]);
        }
        for (size_t key_count = 1; key_count <= SHRINCS_MAX_LANES; key_count++) {
            shrincs_hash_value together[SHRINCS_MAX_LANES];
            shrincs_wots_public_keys(&hashes.fastest, secret_seed, keys, key_count, together);
            CHECK_BYTES(context, together[0].bytes, alone[0].bytes, key_count * SHRINCS_HASH_SIZE_BYTES);
        }
    }
}

/* The first `chain_count` chains of a drawn key: up to `indexes` as a signer walks them, then on to the ends and to the
 * public key, as a verifier does. */
static void check_chains_on_avx2(test_context *context, engine_pair *hashes, const uint8_t *indexes, size_t chain_count,
                                 uint64_t *random_state) {
    const shrincs_sha256_state *start = &hashes->fastest.seeded_state;
    shrincs_key_addresses key = drawn_addresses(random_state);
    unsigned char secret_seed[SHRINCS_HASH_SIZE_BYTES];
    shrincs_test_fill_random(secret_seed, sizeof(secret_seed), random_state);
    shrincs_hash_value expected[SHRINCS_WOTS_TW_CHAIN_COUNT];
    uint8_t steps_left[SHRINCS_WOTS_TW_CHAIN_COUNT];
    for (size_t chain = 0; chain < chain_count; chain++) {
        shrincs_address address = shrincs_address_with_chain_index(key.secrets, (uint32_t)chain);
        shrincs_chain_hash(&hashes->portable, expected[chain].bytes, &address, secret_seed);
        steps_left[chain] = (uint8_t)(SHRINCS_WOTS_TW_CHAIN_LAST_INDEX - indexes[chain]);
    }
    walk_alone(&hashes->portable, &key.chains, shrincs_first_indexes, indexes, chain_count, expected);
    shrincs_hash_value obtained[SHRINCS_WOTS_TW_CHAIN_COUNT];
    hashes->fastest.hashing.compressions +=
        shrincs_avx2_signature_values(start, secret_seed, &key, indexes, chain_count, obtained);
    CHECK_BYTES(context, obtained[0].bytes, expected[0].bytes, chain_count * SHRINCS_HASH_SIZE_BYTES);
    walk_alone(&hashes->portable, &key.chains, indexes, steps_left, chain_count, expected);
    unsigned char expected_key[SHRINCS_HASH_SIZE_BYTES];
    unsigned char obtained_key[SHRINCS_HASH_SIZE_BYTES];
    shrincs_compress_values(&hashes->portable, expected_key, &key.public_key, expected[0].bytes,
                            chain_count * SHRINCS_HASH_SIZE_BYTES);
    hashes->fastest.hashing.compressions += shrincs_avx2_public_key_from_signature(
        start, &key.chains, &key.public_key, indexes, obtained[0].bytes, chain_count, obtained_key);
    CHECK_BYTES(context, obtained_key, expected_key, sizeof(expected_key));
    check_same_count(context, hashes);
}

/* One to 35 chains, all of one length, from 0 to 15 steps, then each of a drawn one: a last group of every size, and
 * every place where the padding and the length can fall in the last block of T. */
static void test_inverse_a_signature_on_avx2_leads_back_to_its_public_key_from_every_index(test_context *context) {
    if (!has_avx2(context)) {
        return;
    }
    uint64_t random_state = UINT64_C(0x5348524e4356000f);
    engine_pair hashes = drawn_pair_on_avx2(&random_state);
    for (size_t chain_count = 1; chain_count <= SHRINCS_WOTS_TW_CHAIN_COUNT; chain_count++) {
        uint8_t indexes[SHRINCS_WOTS_TW_CHAIN_COUNT];
        for (unsigned index = 0; index <= SHRINCS_WOTS_TW_CHAIN_LAST_INDEX; index++) {
            memset(indexes, (int)index, sizeof(indexes));
            check_chains_on_avx2(context, &hashes, indexes, chain_count, &random_state);
        }
        for (size_t chain = 0; chain < chain_count; chain++) {
            indexes[chain] = (uint8_t)(shrincs_test_next_random(&random_state) % SHRINCS_CHAIN_LENGTH);
        }
        check_chains_on_avx2(context, &hashes, indexes, chain_count, &random_state);
    }
}

/* Leaves and parents whose indexes begin anywhere around 65,536, where a word that eight hashes share changes. */
static void test_derived_nodes_on_avx2_are_right_on_both_sides_of_65536(test_context *context) {
    if (!has_avx2(context)) {
        return;
    }
    uint64_t random_state = UINT64_C(0x5348524e43560010);
    engine_pair hashes = drawn_pair_on_avx2(&random_state);
    unsigned char secret_seed[SHRINCS_HASH_SIZE_BYTES];
    shrincs_test_fill_random(secret_seed, sizeof(secret_seed), &random_state);
    shrincs_leaf_source source = drawn_fors_leaves(secret_seed, &random_state);
    for (uint32_t before = 0; before <= 2u * SHRINCS_AVX2_LANES + 1u; before++) {
        uint32_t first_index = FIRST_INDEX_ON_17_BITS + 1u - before;
        size_t leaf_count = DRAWN_NODES - before;
        shrincs_hash_value expected[DRAWN_NODES] = {{{0}}};
        shrincs_hash_value obtained[DRAWN_NODES] = {{{0}}};
        shrincs_source_leaves(&source, &hashes.portable, first_index, expected, leaf_count);
        shrincs_source_leaves(&source, &hashes.fastest, first_index, obtained, leaf_count);
        CHECK(context, memcmp(obtained, expected, sizeof(expected)) == 0);
        /* The parents take the place of their children, as the library asks. */
        shrincs_combine_level(&hashes.portable, &source, expected, expected, 3u, first_index, leaf_count / 2u);
        shrincs_combine_level(&hashes.fastest, &source, obtained, obtained, 3u, first_index, leaf_count / 2u);
        CHECK(context, memcmp(obtained, expected, sizeof(expected)) == 0);
        check_same_count(context, &hashes);
    }
}

/* A key and its signatures, with and without a state, byte for byte those of the portable engine, which accepts what
 * the eight lanes signed, and the other way round. */
static void test_derived_keys_and_signatures_on_avx2_are_the_same_bytes(test_context *context) {
    if (!has_avx2(context)) {
        return;
    }
    static const shrincs_engine engines[2] = {SHRINCS_ENGINE_PORTABLE, SHRINCS_ENGINE_X86_AVX2};
    static const unsigned char message[] = "eight at once";
    static const unsigned char structure[SHRINCS_STRUCTURE_BYTES] = {SHRINCS_SHAPE_BALANCED, 5u};
    static unsigned char signatures[2][2][SHRINCS_SIGNATURE_MAX_BYTES];
    size_t lengths[2][2] = {{0}};
    unsigned char seed[SHRINCS_SEED_BYTES];
    unsigned char secret_keys[2][SHRINCS_SECRET_KEY_BYTES];
    unsigned char public_keys[2][SHRINCS_PUBLIC_KEY_BYTES];
    uint64_t random_state = UINT64_C(0x5348524e43560011);
    shrincs_test_fill_random(seed, sizeof(seed), &random_state);
    for (size_t i = 0; i < 2u; i++) {
        CHECK_INTEGER(context,
                      shrincs_generate_keys(engines[i], seed, structure, secret_keys[i], public_keys[i], NULL, NULL),
                      SHRINCS_OK);
        shrincs_reservation reservation = reservation_at(3u, public_keys[i]);
        CHECK_INTEGER(context,
                      shrincs_sign_stateful(engines[i], message, sizeof(message), NULL, 0, secret_keys[i],
                                            SHRINCS_SECRET_KEY_BYTES, &reservation, signatures[i][0],
                                            SHRINCS_SIGNATURE_MAX_BYTES, &lengths[i][0], NULL),
                      SHRINCS_OK);
        CHECK_INTEGER(context,
                      shrincs_sign_stateless(engines[i], message, sizeof(message), NULL, 0, secret_keys[i],
                                             SHRINCS_SECRET_KEY_BYTES, NULL, signatures[i][1],
                                             SHRINCS_SIGNATURE_MAX_BYTES, &lengths[i][1], NULL),
                      SHRINCS_OK);
    }
    CHECK_BYTES(context, secret_keys[1], secret_keys[0], SHRINCS_SECRET_KEY_BYTES);
    CHECK_BYTES(context, public_keys[1], public_keys[0], SHRINCS_PUBLIC_KEY_BYTES);
    CHECK(context, memcmp(signatures[1], signatures[0], sizeof(signatures[0])) == 0);
    for (size_t i = 0; i < 2u; i++) {
        for (size_t kind = 0; kind < 2u; kind++) {
            CHECK_INTEGER(context, lengths[1][kind], lengths[0][kind]);
            CHECK_INTEGER(context,
                          shrincs_verify(engines[i], message, sizeof(message), signatures[1u - i][kind],
                                         lengths[1u - i][kind], NULL, 0, public_keys[0], SHRINCS_PUBLIC_KEY_BYTES, NULL,
                                         NULL),
                          SHRINCS_OK);
        }
    }
}

#endif

#if defined(__GNUC__) && defined(__x86_64__)

/* rax, rcx, rdx, rsi, rdi and r8 to r11 come first in what is read (support/registers.h). */
#define GENERAL_REGISTERS_BYTES (9u * 8u)

/* Fills the vector registers, at the full width that AVX gives them. */
static void fill_registers(void) {
    __asm__ volatile("vpcmpeqd %%xmm0, %%xmm0, %%xmm0\n\t"
                     "vinsertf128 $1, %%xmm0, %%ymm0, %%ymm0\n\t"
                     "vmovaps %%ymm0, %%ymm1\n\t"
                     "vmovaps %%ymm0, %%ymm2\n\t"
                     "vmovaps %%ymm0, %%ymm3\n\t"
                     "vmovaps %%ymm0, %%ymm4\n\t"
                     "vmovaps %%ymm0, %%ymm5\n\t"
                     "vmovaps %%ymm0, %%ymm6\n\t"
                     "vmovaps %%ymm0, %%ymm7\n\t"
                     "vmovaps %%ymm0, %%ymm8\n\t"
                     "vmovaps %%ymm0, %%ymm9\n\t"
                     "vmovaps %%ymm0, %%ymm10\n\t"
                     "vmovaps %%ymm0, %%ymm11\n\t"
                     "vmovaps %%ymm0, %%ymm12\n\t"
                     "vmovaps %%ymm0, %%ymm13\n\t"
                     "vmovaps %%ymm0, %%ymm14\n\t"
                     "vmovaps %%ymm0, %%ymm15\n\t"
                     :
                     :
                     : "xmm0", "xmm1", "xmm2", "xmm3", "xmm4", "xmm5", "xmm6", "xmm7", "xmm8", "xmm9", "xmm10", "xmm11",
                       "xmm12", "xmm13", "xmm14", "xmm15");
}

/* The library's own clearing, on registers that are full where the processor has AVX. */
static void clear_full_registers(void *argument) {
    (void)argument;
    if (shrincs_widest_registers() != SHRINCS_SSE_REGISTERS) {
        fill_registers();
    }
    shrincs_clear_registers();
}

/* Whatever the C library does with wide registers: the high halves are zeroed, as the low ones are. */
static void test_derived_the_clearing_zeroes_the_vector_registers_whole(test_context *context) {
    static const unsigned char zeros[REGISTERS_BYTES - GENERAL_REGISTERS_BYTES] = {0};
    unsigned char registers[REGISTERS_BYTES];
    call_and_read_registers(clear_full_registers, NULL, registers);
    CHECK(context, memcmp(&registers[GENERAL_REGISTERS_BYTES], zeros, sizeof(zeros)) == 0);
}

#endif

#endif

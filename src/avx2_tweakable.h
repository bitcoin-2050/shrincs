/* Copyright (c) 2026 Mounir R'Quiba. MIT license, see LICENSE. https://bitcoin2050.org */

/*
 * Whole constructions of BIP 363 on AVX2, eight hashes at once: the chains of a key, its public key, the leaves and the
 * nodes of a tree, the trees of a FORS signature. A hash value stays in vectors from one hash to the next, and the
 * bytes are read and written once, at both ends.
 *
 * When fewer than eight hashes are left, the other lanes do the work of the last one again, and what they give is
 * dropped. What cannot be done side by side, a climb to a root or a message of several blocks alone, stays with the
 * portable C, which is faster than one lane out of eight.
 *
 * Each function gives what the portable C beside its call gives, and returns the compressions that this C would run:
 * those that the work asks for, not the lanes left empty. What the vectors leave on the stack is wiped with it, before
 * a public function or a job returns (wipe.h). No branch and no address depends on a secret: the lengths of the walks
 * are those of a signature, which everyone sees.
 */
#ifndef SHRINCS_AVX2_TWEAKABLE_H
#define SHRINCS_AVX2_TWEAKABLE_H

#include "avx2_one_block.h"

#if SHRINCS_HAS_AVX2_LANES

#include <immintrin.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include "address.h"
#include "constructions.h"
#include "engine.h"
#include "params.h"
#include "sha256_portable.h"
#include "sha256_stream.h"

/* The digits of a hash are its halves of bytes. */
#define SHRINCS_AVX2_DIGIT_BITS 4
#define SHRINCS_AVX2_LOW_DIGIT_MASK 0x0f
/* The blocks of the longest T, that of the tips of all the chains of a key. */
#define SHRINCS_AVX2_MAX_T_BLOCKS                                                                                      \
    SHRINCS_CEILDIV(SHRINCS_ADDRESS_SIZE_BYTES + SHRINCS_HASH_SIZE_BYTES * SHRINCS_MAX_KEY_CHAINS +                    \
                        SHRINCS_LEAST_PADDING_BYTES,                                                                   \
                    SHRINCS_SHA256_BLOCK_SIZE_BYTES)

SHRINCS_STATIC_ASSERT(SHRINCS_AVX2_HEAD_WORDS == SHRINCS_AVX2_VALUE_WORDS + 1u,
                      an_address_is_a_value_a_word_and_a_half);

/* ---- Addresses. */

/* The word of an address that begins at `first_byte`. */
static uint32_t shrincs_avx2_address_word(const shrincs_address *address, size_t first_byte) {
    const unsigned char *bytes = &address->bytes[first_byte];
    return ((uint32_t)bytes[0] << 24) | ((uint32_t)bytes[1] << 16) | ((uint32_t)bytes[2] << 8) | (uint32_t)bytes[3];
}

/* The whole words of eight addresses. */
static SHRINCS_AVX2_HELPER void shrincs_avx2_load_heads(__m256i head[SHRINCS_AVX2_HEAD_WORDS],
                                                        const shrincs_address *const addresses[SHRINCS_AVX2_LANES]) {
    const unsigned char *first_bytes[SHRINCS_AVX2_LANES];
    uint32_t last_words[SHRINCS_AVX2_LANES];
    for (size_t lane = 0; lane < SHRINCS_AVX2_LANES; lane++) {
        first_bytes[lane] = addresses[lane]->bytes;
        last_words[lane] = shrincs_avx2_address_word(addresses[lane], SHRINCS_HASH_SIZE_BYTES);
    }
    shrincs_avx2_load_values(head, first_bytes);
    head[SHRINCS_AVX2_HEAD_WORDS - 1u] = shrincs_avx2_load_words(last_words);
}

/* The same value for the eight hashes. */
static SHRINCS_AVX2_HELPER void shrincs_avx2_repeat_value(__m256i values[SHRINCS_AVX2_VALUE_WORDS],
                                                          const unsigned char value[SHRINCS_HASH_SIZE_BYTES]) {
    const unsigned char *const sources[SHRINCS_AVX2_LANES] = {value, value, value, value, value, value, value, value};
    shrincs_avx2_load_values(values, sources);
}

/* ---- Choices without a branch. */

/* For each hash, the value of `if_all` where the bits of `selector` are all ones, that of `if_none` where none is. Not
 * by _mm256_blendv_epi8: with -funsigned-char, GCC 12.1 to 12.3 and 13.1 compile it into a test that is never true. */
static SHRINCS_AVX2_HELPER void shrincs_avx2_select(__m256i chosen[SHRINCS_AVX2_VALUE_WORDS], __m256i selector,
                                                    const __m256i if_all[SHRINCS_AVX2_VALUE_WORDS],
                                                    const __m256i if_none[SHRINCS_AVX2_VALUE_WORDS]) {
    for (size_t word = 0; word < SHRINCS_AVX2_VALUE_WORDS; word++) {
        __m256i kept = _mm256_andnot_si256(selector, if_none[word]);
        chosen[word] = _mm256_or_si256(_mm256_and_si256(selector, if_all[word]), kept);
    }
}

/* All the bits of each word that is odd. */
static SHRINCS_AVX2_HELPER __m256i shrincs_avx2_is_odd(__m256i words) {
    const int highest_bit = (int)SHRINCS_WORD_BITS - 1;
    return _mm256_srai_epi32(_mm256_slli_epi32(words, highest_bit), highest_bit);
}

/* ---- The chains of a key. */

/* Eight chains: the address of the hashes of each, that of the chain 0 of its key, and its number in the key. */
typedef struct shrincs_avx2_chains {
    const shrincs_address *secrets[SHRINCS_AVX2_LANES];
    const shrincs_address *steps[SHRINCS_AVX2_LANES];
    uint32_t numbers[SHRINCS_AVX2_LANES];
    /* Where each walk starts, and how many steps it makes. */
    uint32_t start_indexes[SHRINCS_AVX2_LANES];
    uint32_t step_counts[SHRINCS_AVX2_LANES];
} shrincs_avx2_chains;

/* The hashes of eight chains of these numbers. */
SHRINCS_AVX2_ATTRIBUTE static void
shrincs_avx2_group_of_chains(shrincs_avx2_group *group, const __m256i start[SHRINCS_STATE_WORDS],
                             const shrincs_address *const addresses[SHRINCS_AVX2_LANES],
                             const uint32_t numbers[SHRINCS_AVX2_LANES]) {
    __m256i head[SHRINCS_AVX2_HEAD_WORDS];
    shrincs_avx2_load_heads(head, addresses);
    __m256i raised_numbers = shrincs_avx2_low_halves_raised(shrincs_avx2_load_words(numbers));
    head[SHRINCS_AVX2_HEAD_WORDS - 1u] = _mm256_or_si256(head[SHRINCS_AVX2_HEAD_WORDS - 1u], raised_numbers);
    shrincs_avx2_group_init(group, start, head);
}

/* Walks the chains from their values, and leaves what each reaches in its place. All make as many steps as the longest
 * walk: a chain that has made its own keeps its value. */
SHRINCS_AVX2_ATTRIBUTE static void shrincs_avx2_walk(const __m256i start[SHRINCS_STATE_WORDS],
                                                     const shrincs_avx2_chains *chains,
                                                     __m256i values[SHRINCS_AVX2_VALUE_WORDS]) {
    uint32_t most_steps = 0;
    for (size_t lane = 0; lane < SHRINCS_AVX2_LANES; lane++) {
        most_steps = chains->step_counts[lane] > most_steps ? chains->step_counts[lane] : most_steps;
    }
    shrincs_avx2_group steps;
    shrincs_avx2_group_of_chains(&steps, start, chains->steps, chains->numbers);
    const __m256i one_step = shrincs_avx2_repeated(UINT32_C(1) << SHRINCS_HALF_WORD_BITS);
    __m256i step_counts = shrincs_avx2_load_words(chains->step_counts);
    __m256i index_words = shrincs_avx2_low_halves_raised(shrincs_avx2_load_words(chains->start_indexes));
    for (uint32_t step = 0; step < most_steps; step++) {
        __m256i hashed[SHRINCS_AVX2_VALUE_WORDS] = {values[0], values[1], values[2], values[3]};
        shrincs_avx2_hash_values(&steps, index_words, hashed);
        __m256i still_walks = _mm256_cmpgt_epi32(step_counts, shrincs_avx2_repeated(step));
        shrincs_avx2_select(values, still_walks, hashed, values);
        index_words = _mm256_add_epi32(index_words, one_step);
    }
}

/* PRF, then the walk: the values that the chains reach from the secrets that `secret_seed` gives them. */
SHRINCS_AVX2_ATTRIBUTE static void shrincs_avx2_walk_from_secrets(const __m256i start[SHRINCS_STATE_WORDS],
                                                                  const unsigned char *secret_seed,
                                                                  const shrincs_avx2_chains *chains,
                                                                  __m256i values[SHRINCS_AVX2_VALUE_WORDS]) {
    shrincs_avx2_group secrets;
    shrincs_avx2_group_of_chains(&secrets, start, chains->secrets, chains->numbers);
    shrincs_avx2_repeat_value(values, secret_seed);
    shrincs_avx2_hash_values(&secrets, _mm256_setzero_si256(), values);
    shrincs_avx2_walk(start, chains, values);
}

/* ---- T: a message of several blocks. */

/* The words of eight messages of T, padding included: the addresses, then `value_count` values of each list. */
SHRINCS_AVX2_ATTRIBUTE static void
shrincs_avx2_write_messages(__m256i *words, const shrincs_address *const addresses[SHRINCS_AVX2_LANES],
                            const unsigned char *const lists[SHRINCS_AVX2_LANES], size_t value_count) {
    size_t word_count = SHRINCS_BLOCK_WORDS * shrincs_t_blocks(value_count);
    shrincs_avx2_load_heads(words, addresses);
    /* The last 2 bytes of an address of T are zeros: it ends with a hash index, and T has none ("ADRS Payloads"). */
    __m256i before = _mm256_setzero_si256();
    size_t place = SHRINCS_AVX2_HEAD_WORDS;
    for (size_t number = 0; number < value_count; number++) {
        const unsigned char *sources[SHRINCS_AVX2_LANES];
        for (size_t lane = 0; lane < SHRINCS_AVX2_LANES; lane++) {
            sources[lane] = &lists[lane][SHRINCS_HASH_SIZE_BYTES * number];
        }
        __m256i values[SHRINCS_AVX2_VALUE_WORDS];
        shrincs_avx2_load_values(values, sources);
        words[place] = shrincs_avx2_straddling(before, values[0]);
        words[place + 1u] = shrincs_avx2_straddling(values[0], values[1]);
        words[place + 2u] = shrincs_avx2_straddling(values[1], values[2]);
        words[place + 3u] = shrincs_avx2_straddling(values[2], values[3]);
        before = values[3];
        place += SHRINCS_AVX2_VALUE_WORDS;
    }
    words[place] = shrincs_avx2_straddling(before, shrincs_avx2_repeated(SHRINCS_AVX2_PADDING_START));
    for (place++; place + 1u < word_count; place++) {
        words[place] = _mm256_setzero_si256();
    }
    words[word_count - 1u] = shrincs_avx2_length_of(value_count);
}

/* T of eight lists of `value_count` values, side by side. */
SHRINCS_AVX2_ATTRIBUTE static void
shrincs_avx2_compress_lists(const __m256i start[SHRINCS_STATE_WORDS],
                            const shrincs_address *const addresses[SHRINCS_AVX2_LANES],
                            const unsigned char *const lists[SHRINCS_AVX2_LANES], size_t value_count,
                            __m256i outputs[SHRINCS_AVX2_VALUE_WORDS]) {
    __m256i words[SHRINCS_BLOCK_WORDS * SHRINCS_AVX2_MAX_T_BLOCKS];
    shrincs_avx2_write_messages(words, addresses, lists, value_count);
    __m256i states[SHRINCS_STATE_WORDS];
    for (size_t word = 0; word < SHRINCS_STATE_WORDS; word++) {
        states[word] = start[word];
    }
    size_t block_count = shrincs_t_blocks(value_count);
    for (size_t block = 0; block < block_count; block++) {
        shrincs_avx2_compress(states, &words[SHRINCS_BLOCK_WORDS * block]);
    }
    for (size_t word = 0; word < SHRINCS_AVX2_VALUE_WORDS; word++) {
        outputs[word] = states[word];
    }
}

/* T of one list alone: its blocks wait for each other, and the portable compression does one sooner than eight
 * lanes. */
static void shrincs_avx2_compress_list(const shrincs_sha256_state *start_state, const shrincs_address *address,
                                       const unsigned char *list, size_t value_count,
                                       unsigned char output[SHRINCS_HASH_SIZE_BYTES]) {
    shrincs_hash_engine hashing;
    shrincs_hash_engine_init(&hashing, SHRINCS_ENGINE_PORTABLE);
    shrincs_sha256_stream stream;
    shrincs_stream_resume(&stream, start_state, SHRINCS_SHA256_BLOCK_SIZE_BYTES);
    shrincs_stream_update(&stream, &hashing, address->bytes, SHRINCS_ADDRESS_SIZE_BYTES);
    shrincs_stream_update(&stream, &hashing, list, SHRINCS_HASH_SIZE_BYTES * value_count);
    unsigned char digest[SHRINCS_SHA256_DIGEST_SIZE_BYTES];
    shrincs_stream_finalize(&stream, &hashing, digest);
    memcpy(output, digest, SHRINCS_HASH_SIZE_BYTES);
}

/* ---- Keys and signatures. */

/* The public keys of up to four keys of `chain_count` chains. The chains follow each other from one key to the next, so
 * that only the last group may not be full. */
SHRINCS_AVX2_ATTRIBUTE static size_t shrincs_avx2_public_keys(const shrincs_sha256_state *start_state,
                                                              const unsigned char secret_seed[SHRINCS_HASH_SIZE_BYTES],
                                                              const shrincs_key_addresses *keys, size_t key_count,
                                                              size_t chain_count, shrincs_hash_value *public_keys) {
    __m256i start[SHRINCS_STATE_WORDS];
    shrincs_avx2_load_state(start, start_state);
    shrincs_hash_value tips[SHRINCS_MAX_LANES * SHRINCS_MAX_KEY_CHAINS];
    __m256i values[SHRINCS_AVX2_VALUE_WORDS];
    size_t chain_total = key_count * chain_count;
    for (size_t first = 0; first < chain_total; first += SHRINCS_AVX2_LANES) {
        shrincs_avx2_chains chains;
        for (size_t lane = 0; lane < SHRINCS_AVX2_LANES; lane++) {
            uint32_t position = (uint32_t)shrincs_avx2_in_lane(first, lane, chain_total);
            const shrincs_key_addresses *key = &keys[position / (uint32_t)chain_count];
            chains.secrets[lane] = &key->secrets;
            chains.steps[lane] = &key->chains;
            chains.numbers[lane] = position % (uint32_t)chain_count;
            chains.start_indexes[lane] = 0;
            chains.step_counts[lane] = SHRINCS_WOTS_TW_CHAIN_LAST_INDEX;
        }
        shrincs_avx2_walk_from_secrets(start, secret_seed, &chains, values);
        shrincs_avx2_store_group(tips[0].bytes, values, first, chain_total);
    }
    const shrincs_address *addresses[SHRINCS_AVX2_LANES];
    const unsigned char *lists[SHRINCS_AVX2_LANES];
    for (size_t lane = 0; lane < SHRINCS_AVX2_LANES; lane++) {
        size_t key = shrincs_avx2_in_lane(0, lane, key_count);
        addresses[lane] = &keys[key].public_key;
        lists[lane] = tips[key * chain_count].bytes;
    }
    shrincs_avx2_compress_lists(start, addresses, lists, chain_count, values);
    shrincs_avx2_store_group(public_keys[0].bytes, values, 0, key_count);
    return chain_total * SHRINCS_CHAIN_LENGTH + key_count * shrincs_t_blocks(chain_count);
}

/* The chains of one key, longest walks first: a chain that walks further than those beside it leaves their lanes idle,
 * and sorted, they walk about as far as each other. The step counts are those of a signature, which everyone sees. */
static void shrincs_avx2_sort_chains(uint8_t sorted[SHRINCS_MAX_KEY_CHAINS], const uint8_t *step_counts,
                                     size_t chain_count) {
    shrincs_walk_order order;
    shrincs_order_walk(&order, step_counts, chain_count);
    for (size_t chain = 0; chain < chain_count; chain++) {
        sorted[order.places[chain]] = (uint8_t)chain;
    }
}

static size_t shrincs_avx2_sum_of_steps(const uint8_t *step_counts, size_t chain_count) {
    size_t step_total = 0;
    for (size_t chain = 0; chain < chain_count; chain++) {
        step_total += step_counts[chain];
    }
    return step_total;
}

/* The values of a signature: each chain of the key from its secret to its index. */
SHRINCS_AVX2_ATTRIBUTE static size_t
shrincs_avx2_signature_values(const shrincs_sha256_state *start_state,
                              const unsigned char secret_seed[SHRINCS_HASH_SIZE_BYTES],
                              const shrincs_key_addresses *key, const uint8_t *indexes, size_t chain_count,
                              shrincs_hash_value *signature_values) {
    __m256i start[SHRINCS_STATE_WORDS];
    shrincs_avx2_load_state(start, start_state);
    uint8_t sorted[SHRINCS_MAX_KEY_CHAINS];
    shrincs_avx2_sort_chains(sorted, indexes, chain_count);
    for (size_t first = 0; first < chain_count; first += SHRINCS_AVX2_LANES) {
        shrincs_avx2_chains chains;
        for (size_t lane = 0; lane < SHRINCS_AVX2_LANES; lane++) {
            size_t chain = sorted[shrincs_avx2_in_lane(first, lane, chain_count)];
            chains.secrets[lane] = &key->secrets;
            chains.steps[lane] = &key->chains;
            chains.numbers[lane] = (uint32_t)chain;
            chains.start_indexes[lane] = 0;
            chains.step_counts[lane] = indexes[chain];
        }
        __m256i values[SHRINCS_AVX2_VALUE_WORDS];
        shrincs_avx2_walk_from_secrets(start, secret_seed, &chains, values);
        shrincs_hash_value reached[SHRINCS_AVX2_LANES];
        shrincs_avx2_store_group(reached[0].bytes, values, 0, SHRINCS_AVX2_LANES);
        for (size_t lane = 0; lane < SHRINCS_AVX2_LANES; lane++) {
            signature_values[chains.numbers[lane]] = reached[lane];
        }
    }
    return chain_count + shrincs_avx2_sum_of_steps(indexes, chain_count);
}

/* The public key that the values of a signature lead to, each chain walked from its index to its end. */
SHRINCS_AVX2_ATTRIBUTE static size_t
shrincs_avx2_public_key_from_signature(const shrincs_sha256_state *start_state, const shrincs_address *steps_address,
                                       const shrincs_address *public_key_address, const uint8_t *start_indexes,
                                       const unsigned char *chain_values, size_t chain_count,
                                       unsigned char public_key[SHRINCS_HASH_SIZE_BYTES]) {
    __m256i start[SHRINCS_STATE_WORDS];
    shrincs_avx2_load_state(start, start_state);
    uint8_t step_counts[SHRINCS_MAX_KEY_CHAINS] = {0};
    shrincs_steps_to_the_end(step_counts, start_indexes, chain_count);
    uint8_t sorted[SHRINCS_MAX_KEY_CHAINS];
    shrincs_avx2_sort_chains(sorted, step_counts, chain_count);
    /* Each chain writes its own below. GCC does not see that there is always one, and warns without the zeros. */
    shrincs_hash_value tips[SHRINCS_MAX_KEY_CHAINS] = {{{0}}};
    for (size_t first = 0; first < chain_count; first += SHRINCS_AVX2_LANES) {
        shrincs_avx2_chains chains;
        const unsigned char *sources[SHRINCS_AVX2_LANES];
        for (size_t lane = 0; lane < SHRINCS_AVX2_LANES; lane++) {
            size_t chain = sorted[shrincs_avx2_in_lane(first, lane, chain_count)];
            chains.steps[lane] = steps_address;
            chains.numbers[lane] = (uint32_t)chain;
            chains.start_indexes[lane] = start_indexes[chain];
            chains.step_counts[lane] = step_counts[chain];
            sources[lane] = &chain_values[SHRINCS_HASH_SIZE_BYTES * chain];
        }
        __m256i values[SHRINCS_AVX2_VALUE_WORDS];
        shrincs_avx2_load_values(values, sources);
        shrincs_avx2_walk(start, &chains, values);
        shrincs_hash_value reached[SHRINCS_AVX2_LANES];
        shrincs_avx2_store_group(reached[0].bytes, values, 0, SHRINCS_AVX2_LANES);
        for (size_t lane = 0; lane < SHRINCS_AVX2_LANES; lane++) {
            tips[chains.numbers[lane]] = reached[lane];
        }
    }
    shrincs_avx2_compress_list(start_state, public_key_address, tips[0].bytes, chain_count, public_key);
    return shrincs_avx2_sum_of_steps(step_counts, chain_count) + shrincs_t_blocks(chain_count);
}

/* ---- H_grind on eight counters after the others. */

/* All the bits of the word of each hash whose 32 digits sum to `wanted_sum`. */
static SHRINCS_AVX2_HELPER __m256i shrincs_avx2_has_digit_sum(const __m256i hashes[SHRINCS_AVX2_VALUE_WORDS],
                                                              uint32_t wanted_sum) {
    const __m256i mask = _mm256_set1_epi8(SHRINCS_AVX2_LOW_DIGIT_MASK);
    /* At most 30 for a byte of each word, so 120 for the four: no byte overflows. */
    __m256i byte_sums = _mm256_setzero_si256();
    for (size_t word = 0; word < SHRINCS_AVX2_VALUE_WORDS; word++) {
        __m256i low_digits = _mm256_and_si256(hashes[word], mask);
        __m256i high_digits = _mm256_and_si256(_mm256_srli_epi32(hashes[word], SHRINCS_AVX2_DIGIT_BITS), mask);
        byte_sums = _mm256_add_epi8(byte_sums, _mm256_add_epi8(low_digits, high_digits));
    }
    __m256i pair_sums = _mm256_maddubs_epi16(byte_sums, _mm256_set1_epi8(1));
    __m256i digit_sums = _mm256_madd_epi16(pair_sums, _mm256_set1_epi16(1));
    return _mm256_cmpeq_epi32(digit_sums, shrincs_avx2_repeated(wanted_sum));
}

/* Hashes `block` with the counters from 0 on until the digits of one of the hashes sum to `wanted_sum`: writes this
 * hash and gives its counter, the smallest one. The counter is in the word 12 of the block, which holds 0 there: the
 * rounds 0 to 11 are done once. When no counter does, `counter` receives `counter_count` and `hash` is left as it was.
 * The other engines try four counters at a time: the count is that of their groups. */
SHRINCS_AVX2_ATTRIBUTE static size_t shrincs_avx2_grind(const shrincs_sha256_state *start_state,
                                                        const shrincs_block *block, uint32_t wanted_sum,
                                                        uint32_t counter_count, uint32_t *counter,
                                                        unsigned char hash[SHRINCS_HASH_SIZE_BYTES]) {
    const shrincs_block *const blocks[SHRINCS_AVX2_LANES] = {block, block, block, block, block, block, block, block};
    __m256i words[SHRINCS_BLOCK_WORDS];
    shrincs_avx2_load_blocks(words, blocks);
    __m256i start[SHRINCS_STATE_WORDS];
    __m256i after_round_11[SHRINCS_STATE_WORDS];
    shrincs_avx2_load_state(start, start_state);
    shrincs_avx2_load_state(after_round_11, start_state);
    shrincs_avx2_before_the_counter(after_round_11, words);
    for (uint32_t first = 0; first < counter_count; first += SHRINCS_AVX2_LANES) {
        __m256i hashes[SHRINCS_AVX2_VALUE_WORDS];
        shrincs_avx2_hash_counters(start, after_round_11, words, first, hashes);
        __m256i is_wanted = shrincs_avx2_has_digit_sum(hashes, wanted_sum);
        unsigned int wanted_lanes = (unsigned int)_mm256_movemask_ps(_mm256_castsi256_ps(is_wanted));
        if (wanted_lanes != 0) {
            uint32_t lane = (uint32_t)__builtin_ctz(wanted_lanes);
            unsigned char outputs[SHRINCS_AVX2_LANES][SHRINCS_HASH_SIZE_BYTES];
            shrincs_avx2_store_values(outputs, hashes);
            memcpy(hash, outputs[lane], SHRINCS_HASH_SIZE_BYTES);
            *counter = first + lane;
            return ((size_t)*counter / SHRINCS_MAX_LANES + 1u) * SHRINCS_MAX_LANES;
        }
    }
    *counter = counter_count;
    return counter_count;
}

/* ---- The nodes of a tree whose addresses differ only by the height and the index that end them. */

/* The hashes of the nodes at `height` with these indexes, in the tree of `nodes_address`. */
SHRINCS_AVX2_ATTRIBUTE static void shrincs_avx2_group_of_nodes(shrincs_avx2_group *group,
                                                               const __m256i start[SHRINCS_STATE_WORDS],
                                                               const shrincs_address *nodes_address, uint32_t height,
                                                               __m256i indexes) {
    __m256i head[SHRINCS_AVX2_HEAD_WORDS];
    shrincs_avx2_repeat_value(head, nodes_address->bytes);
    head[SHRINCS_AVX2_HEAD_WORDS - 1u] = shrincs_avx2_straddling(shrincs_avx2_repeated(height), indexes);
    shrincs_avx2_group_init(group, start, head);
}

/* Nodes of one height, eight at a time by consecutive indexes. */
typedef struct shrincs_avx2_nodes {
    const __m256i *start;
    const shrincs_address *address;
    uint32_t height;
    /* The high halves of the first and of the last index that `group` is for: they change once in 65,536. */
    uint32_t high_halves[2];
    shrincs_avx2_group group;
} shrincs_avx2_nodes;

/* Makes the group of the eight nodes from `first_index` on. */
SHRINCS_AVX2_ATTRIBUTE static void shrincs_avx2_move_to(shrincs_avx2_nodes *nodes, uint32_t first_index) {
    __m256i indexes = _mm256_add_epi32(shrincs_avx2_repeated(first_index), shrincs_avx2_lane_numbers());
    nodes->high_halves[0] = first_index >> SHRINCS_HALF_WORD_BITS;
    nodes->high_halves[1] = (first_index + SHRINCS_AVX2_LANES - 1u) >> SHRINCS_HALF_WORD_BITS;
    shrincs_avx2_group_of_nodes(&nodes->group, nodes->start, nodes->address, nodes->height, indexes);
}

/* The words that end the addresses of the eight nodes from `first_index` on, once the group is theirs. */
static SHRINCS_AVX2_HELPER __m256i shrincs_avx2_ends_from(shrincs_avx2_nodes *nodes, uint32_t first_index) {
    uint32_t last_index = first_index + SHRINCS_AVX2_LANES - 1u;
    if (nodes->high_halves[0] != first_index >> SHRINCS_HALF_WORD_BITS ||
        nodes->high_halves[1] != last_index >> SHRINCS_HALF_WORD_BITS) {
        shrincs_avx2_move_to(nodes, first_index);
    }
    return shrincs_avx2_low_halves_raised(
        _mm256_add_epi32(shrincs_avx2_repeated(first_index), shrincs_avx2_lane_numbers()));
}

/* The FORS leaves from `first_index` on: PRF gives their secrets, then F the leaves. */
SHRINCS_AVX2_ATTRIBUTE static size_t shrincs_avx2_fors_leaves(const shrincs_sha256_state *start_state,
                                                              const unsigned char secret_seed[SHRINCS_HASH_SIZE_BYTES],
                                                              const shrincs_address *secrets_address,
                                                              const shrincs_address *nodes_address,
                                                              uint32_t first_index, shrincs_hash_value *leaves,
                                                              size_t leaf_count) {
    __m256i start[SHRINCS_STATE_WORDS];
    shrincs_avx2_load_state(start, start_state);
    shrincs_avx2_nodes secrets = {.start = start, .address = secrets_address};
    shrincs_avx2_nodes nodes = {.start = start, .address = nodes_address};
    shrincs_avx2_move_to(&secrets, first_index);
    shrincs_avx2_move_to(&nodes, first_index);
    __m256i seed[SHRINCS_AVX2_VALUE_WORDS];
    shrincs_avx2_repeat_value(seed, secret_seed);
    for (size_t done = 0; done < leaf_count; done += SHRINCS_AVX2_LANES) {
        uint32_t index = first_index + (uint32_t)done;
        __m256i values[SHRINCS_AVX2_VALUE_WORDS] = {seed[0], seed[1], seed[2], seed[3]};
        shrincs_avx2_hash_values(&secrets.group, shrincs_avx2_ends_from(&secrets, index), values);
        shrincs_avx2_hash_values(&nodes.group, shrincs_avx2_ends_from(&nodes, index), values);
        shrincs_avx2_store_group(leaves[0].bytes, values, done, leaf_count);
    }
    return 2u * leaf_count;
}

/* The `parent_count` parents at `height`, from `first_index` on, of the nodes of `children`, two for each.
 * `parents` may be `children` itself: a parent never takes the place of a child that is still to be read. */
SHRINCS_AVX2_ATTRIBUTE static size_t shrincs_avx2_parents(const shrincs_sha256_state *start_state,
                                                          const shrincs_address *nodes_address, uint32_t height,
                                                          uint32_t first_index, const shrincs_hash_value *children,
                                                          shrincs_hash_value *parents, size_t parent_count) {
    __m256i start[SHRINCS_STATE_WORDS];
    shrincs_avx2_load_state(start, start_state);
    shrincs_avx2_nodes nodes = {.start = start, .address = nodes_address, .height = height};
    shrincs_avx2_move_to(&nodes, first_index);
    for (size_t done = 0; done < parent_count; done += SHRINCS_AVX2_LANES) {
        const unsigned char *left_sources[SHRINCS_AVX2_LANES];
        const unsigned char *right_sources[SHRINCS_AVX2_LANES];
        for (size_t lane = 0; lane < SHRINCS_AVX2_LANES; lane++) {
            size_t parent = shrincs_avx2_in_lane(done, lane, parent_count);
            left_sources[lane] = children[2u * parent].bytes;
            right_sources[lane] = children[2u * parent + 1u].bytes;
        }
        __m256i lefts[SHRINCS_AVX2_VALUE_WORDS];
        __m256i rights[SHRINCS_AVX2_VALUE_WORDS];
        shrincs_avx2_load_values(lefts, left_sources);
        shrincs_avx2_load_values(rights, right_sources);
        __m256i hashed[SHRINCS_AVX2_VALUE_WORDS];
        __m256i ends = shrincs_avx2_ends_from(&nodes, first_index + (uint32_t)done);
        shrincs_avx2_hash_pairs(&nodes.group, ends, lefts, rights, hashed);
        shrincs_avx2_store_group(parents[0].bytes, hashed, done, parent_count);
    }
    return parent_count;
}

/* ---- The trees of a FORS signature. */

/* What a FORS signature holds of eight trees: the index of each leaf in the forest, its secret and its path. */
typedef struct shrincs_avx2_trees {
    uint32_t leaf_indexes[SHRINCS_AVX2_LANES];
    const unsigned char *preimages[SHRINCS_AVX2_LANES];
    const unsigned char *authentication_paths[SHRINCS_AVX2_LANES];
} shrincs_avx2_trees;

/* The roots that eight trees lead to, one level after the other. */
SHRINCS_AVX2_ATTRIBUTE static void shrincs_avx2_climb(const __m256i start[SHRINCS_STATE_WORDS],
                                                      const shrincs_address *nodes_address,
                                                      const shrincs_avx2_trees *trees,
                                                      __m256i nodes[SHRINCS_AVX2_VALUE_WORDS]) {
    __m256i indexes = shrincs_avx2_load_words(trees->leaf_indexes);
    shrincs_avx2_group group;
    shrincs_avx2_group_of_nodes(&group, start, nodes_address, 0, indexes);
    shrincs_avx2_load_values(nodes, trees->preimages);
    shrincs_avx2_hash_values(&group, shrincs_avx2_low_halves_raised(indexes), nodes);
    for (uint32_t height = 1; height < SHRINCS_FORS_LEVELS; height++) {
        const unsigned char *sources[SHRINCS_AVX2_LANES];
        for (size_t lane = 0; lane < SHRINCS_AVX2_LANES; lane++) {
            sources[lane] = &trees->authentication_paths[lane][SHRINCS_HASH_SIZE_BYTES * (height - 1u)];
        }
        __m256i siblings[SHRINCS_AVX2_VALUE_WORDS];
        shrincs_avx2_load_values(siblings, sources);
        /* A node is the right child when its index is odd. A processor would guess a branch wrong every other time. */
        __m256i is_on_the_right = shrincs_avx2_is_odd(indexes);
        __m256i lefts[SHRINCS_AVX2_VALUE_WORDS];
        __m256i rights[SHRINCS_AVX2_VALUE_WORDS];
        shrincs_avx2_select(lefts, is_on_the_right, siblings, nodes);
        shrincs_avx2_select(rights, is_on_the_right, nodes, siblings);
        indexes = _mm256_srli_epi32(indexes, 1);
        shrincs_avx2_group_of_nodes(&group, start, nodes_address, height, indexes);
        shrincs_avx2_hash_pairs(&group, shrincs_avx2_low_halves_raised(indexes), lefts, rights, nodes);
    }
}

/* The FORS public key that a signature leads to: `preimages` and `authentication_paths` hold, for each tree, the
 * place of the revealed secret and of its path. Eight trees climb together, then the others. */
SHRINCS_AVX2_ATTRIBUTE static size_t
shrincs_avx2_fors_public_key(const shrincs_sha256_state *start_state, const shrincs_address *nodes_address,
                             const shrincs_address *roots_address, const uint32_t leaf_indexes[SHRINCS_SPHX_FORS_COUNT],
                             const unsigned char *const preimages[SHRINCS_SPHX_FORS_COUNT],
                             const unsigned char *const authentication_paths[SHRINCS_SPHX_FORS_COUNT],
                             unsigned char public_key[SHRINCS_HASH_SIZE_BYTES]) {
    __m256i start[SHRINCS_STATE_WORDS];
    shrincs_avx2_load_state(start, start_state);
    shrincs_hash_value roots[SHRINCS_SPHX_FORS_COUNT];
    for (size_t first = 0; first < SHRINCS_SPHX_FORS_COUNT; first += SHRINCS_AVX2_LANES) {
        shrincs_avx2_trees trees;
        for (size_t lane = 0; lane < SHRINCS_AVX2_LANES; lane++) {
            size_t tree = shrincs_avx2_in_lane(first, lane, SHRINCS_SPHX_FORS_COUNT);
            trees.leaf_indexes[lane] = leaf_indexes[tree];
            trees.preimages[lane] = preimages[tree];
            trees.authentication_paths[lane] = authentication_paths[tree];
        }
        __m256i values[SHRINCS_AVX2_VALUE_WORDS];
        shrincs_avx2_climb(start, nodes_address, &trees, values);
        shrincs_avx2_store_group(roots[0].bytes, values, first, SHRINCS_SPHX_FORS_COUNT);
    }
    shrincs_avx2_compress_list(start_state, roots_address, roots[0].bytes, SHRINCS_SPHX_FORS_COUNT, public_key);
    return SHRINCS_SPHX_FORS_COUNT * SHRINCS_FORS_LEVELS + shrincs_t_blocks(SHRINCS_SPHX_FORS_COUNT);
}

#endif

#endif

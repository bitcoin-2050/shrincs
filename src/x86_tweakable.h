/* Copyright (c) 2026 Mounir R'Quiba. MIT license, see LICENSE. https://bitcoin2050.org */

/*
 * Whole constructions of BIP 363 on the SHA instructions of x86-64: the chains of a key, its public key, the leaves
 * and the nodes of a tree, a climb to a root. A hash value stays in a register from one hash to the next, as four
 * words, and the bytes are read and written once, at both ends.
 *
 * The rounds 0 to 3 take the first 16 bytes of the address, the same for all the chains of a key and for all the
 * nodes of a tree: they are done once (shrincs_x86_head). The hashes go two by two, an odd last one alone, for the
 * reason that sha256_x86_lanes.h gives.
 *
 * Each function gives what the portable C beside its call gives, and returns the compressions that it ran. The
 * secret start of a chain, or of a FORS leaf, is replaced in its place by what is computed from it. What the
 * working vectors leave on the stack is wiped with it, before a public function or a job returns (wipe.h). No branch
 * and no address depends on a secret: the lengths of the walks are those of a signature, which everyone sees.
 */
#ifndef SHRINCS_X86_TWEAKABLE_H
#define SHRINCS_X86_TWEAKABLE_H

#include "sha256_x86_lanes.h"

#if SHRINCS_HAS_X86_LANES

#include <immintrin.h>
#include <stddef.h>
#include <stdint.h>

#include "address.h"
#include "constructions.h"
#include "engine.h"
#include "params.h"
#include "sha256_portable.h"

/* As on the other processor (arm_one_block.h): without optimisation, the helpers stay calls. */
#if defined(__OPTIMIZE__)
#define SHRINCS_X86_HELPER SHRINCS_TARGET_SHA_NI
#else
#define SHRINCS_X86_HELPER SHRINCS_SHA_NI_ATTRIBUTE inline
#endif

/* The chains of a key two by two, the last one alone when their number is odd. */
#define SHRINCS_X86_MAX_CHAIN_PLACES (SHRINCS_MAX_KEY_CHAINS + 1u)
/* Pairs of hashes that go through the same work before the next one, when each work waits for the last. */
#define SHRINCS_X86_PAIRS_TOGETHER 4u
/* Counters hashed before their digits are summed, in pairs. */
#define SHRINCS_X86_GRIND_COUNTERS (2u * SHRINCS_X86_MAX_LANES)
/* The bytes of an address after its first 16: the value that follows them begins there in the second vector of a
 * block, and its last 6 bytes begin the third one. */
#define SHRINCS_X86_BYTES_BEFORE_VALUE (SHRINCS_ADDRESS_SIZE_BYTES - SHRINCS_X86_VECTOR_SIZE_BYTES)
/* The byte 0x80 after a value that ends 6 bytes into a vector, in the word that holds it. */
#define SHRINCS_X86_PADDING_START_WORD ((uint32_t)SHRINCS_PADDING_START_BYTE << 8)
/* The digits of a hash are its halves of bytes. */
#define SHRINCS_X86_DIGIT_BITS 4
#define SHRINCS_X86_LOW_DIGITS_MASK 0x0f0f0f0f

SHRINCS_STATIC_ASSERT(SHRINCS_X86_BYTES_BEFORE_VALUE == 6u, a_value_begins_six_bytes_into_a_vector);

/* The state after the block of pk_seed, or after the four rounds that take the first 16 bytes of an address, with
 * these bytes. */
typedef struct shrincs_x86_start {
    __m128i abef;
    __m128i cdgh;
} shrincs_x86_start;

typedef struct shrincs_x86_head {
    __m128i words;
    __m128i abef;
    __m128i cdgh;
} shrincs_x86_head;

/* ---- Vectors. */

/* A hash value as four big-endian words. */
static SHRINCS_X86_HELPER __m128i shrincs_x86_load_value(const unsigned char value[SHRINCS_HASH_SIZE_BYTES]) {
    return shrincs_x86_reverse_word_bytes(shrincs_x86_load(value));
}

static SHRINCS_X86_HELPER void shrincs_x86_store_value(unsigned char value[SHRINCS_HASH_SIZE_BYTES], __m128i words) {
    shrincs_x86_store(value, shrincs_x86_reverse_word_bytes(words));
}

/* The constants of the rounds 4 * group to 4 * group + 3. */
static SHRINCS_X86_HELPER __m128i shrincs_x86_round_constants(size_t group) {
    return shrincs_x86_load(&SHRINCS_ROUND_CONSTANTS[SHRINCS_X86_WORDS_PER_VECTOR * group]);
}

/* ---- The rounds. `place` says which vector of the schedule holds the oldest four words. It is a constant in each
 * call: the words stay where they are, and no register is copied. */

/* Four rounds on the words at `place`. */
static SHRINCS_X86_HELPER void shrincs_x86_rounds_at(shrincs_x86_lane *lane, size_t place, __m128i constants) {
    __m128i round_input = _mm_add_epi32(lane->schedule[place], constants);
    __m128i abef_after_two = _mm_sha256rnds2_epu32(lane->cdgh, lane->abef, round_input);
    __m128i last_round_input = _mm_shuffle_epi32(round_input, SHRINCS_X86_HIGH_WORDS_TO_LOW);
    lane->abef = _mm_sha256rnds2_epu32(lane->abef, abef_after_two, last_round_input);
    lane->cdgh = abef_after_two;
}

/* Replaces the words at `place` by the next four. */
static SHRINCS_X86_HELPER void shrincs_x86_extend_at(shrincs_x86_lane *lane, size_t place) {
    __m128i second = lane->schedule[(place + 1u) % SHRINCS_X86_VECTORS_PER_BLOCK];
    __m128i third = lane->schedule[(place + 2u) % SHRINCS_X86_VECTORS_PER_BLOCK];
    __m128i fourth = lane->schedule[(place + 3u) % SHRINCS_X86_VECTORS_PER_BLOCK];
    __m128i with_sigma_zero = _mm_sha256msg1_epu32(lane->schedule[place], second);
    __m128i seven_back = _mm_alignr_epi8(fourth, third, SHRINCS_X86_ONE_WORD_BYTES);
    lane->schedule[place] = _mm_sha256msg2_epu32(_mm_add_epi32(with_sigma_zero, seven_back), fourth);
}

/* The rounds of `group` on every lane, then, for the groups that need it, the next four words of each. `lane_count`
 * and `group` are constants in each call. */
static SHRINCS_X86_HELPER void shrincs_x86_group(shrincs_x86_lane *lanes, size_t lane_count, size_t group) {
    __m128i constants = shrincs_x86_round_constants(group);
    size_t place = group % SHRINCS_X86_VECTORS_PER_BLOCK;
    shrincs_x86_rounds_at(&lanes[0], place, constants);
    if (lane_count > 1u) {
        shrincs_x86_rounds_at(&lanes[1], place, constants);
    }
    if (group < SHRINCS_X86_SCHEDULE_EXTENSION_GROUPS) {
        shrincs_x86_extend_at(&lanes[0], place);
        if (lane_count > 1u) {
            shrincs_x86_extend_at(&lanes[1], place);
        }
    }
}

/* The rounds 12 to 63 of every lane. */
static SHRINCS_X86_HELPER void shrincs_x86_rounds_12_to_63(shrincs_x86_lane *lanes, size_t lane_count) {
    shrincs_x86_group(lanes, lane_count, 3u);
    shrincs_x86_group(lanes, lane_count, 4u);
    shrincs_x86_group(lanes, lane_count, 5u);
    shrincs_x86_group(lanes, lane_count, 6u);
    shrincs_x86_group(lanes, lane_count, 7u);
    shrincs_x86_group(lanes, lane_count, 8u);
    shrincs_x86_group(lanes, lane_count, 9u);
    shrincs_x86_group(lanes, lane_count, 10u);
    shrincs_x86_group(lanes, lane_count, 11u);
    shrincs_x86_group(lanes, lane_count, 12u);
    shrincs_x86_group(lanes, lane_count, 13u);
    shrincs_x86_group(lanes, lane_count, 14u);
    shrincs_x86_group(lanes, lane_count, 15u);
}

/* The state of every lane added to that of the start: 16 bytes of output for each. */
static SHRINCS_X86_HELPER void shrincs_x86_outputs(const shrincs_x86_start *start, shrincs_x86_lane *lanes,
                                                   size_t lane_count, __m128i *outputs) {
    for (size_t lane = 0; lane < lane_count; lane++) {
        lanes[lane].abef = _mm_add_epi32(lanes[lane].abef, start->abef);
        lanes[lane].cdgh = _mm_add_epi32(lanes[lane].cdgh, start->cdgh);
        outputs[lane] = shrincs_x86_first_words(&lanes[lane]);
    }
}

/* ---- The words of a message. */

/* PSHUFB sources, for the byte `place` of a vector of words. The byte `place` of the words is the byte `place ^ 3` of
 * the message, on both sides; a source of 0x80 gives 0. */
#define SHRINCS_X86_FROM_VALUE_START(place) (char)((((place) ^ 3) >= 6) ? ((((place) ^ 3) - 6) ^ 3) : 0x80)
#define SHRINCS_X86_FROM_VALUE_END(place) (char)((((place) ^ 3) < 6) ? ((((place) ^ 3) + 10) ^ 3) : 0x80)
#define SHRINCS_X86_EACH_BYTE(source)                                                                                  \
    _mm_set_epi8(source(15), source(14), source(13), source(12), source(11), source(10), source(9), source(8),         \
                 source(7), source(6), source(5), source(4), source(3), source(2), source(1), source(0))

/* The first 10 bytes of a value, as the last ones of four words of a message. */
static SHRINCS_X86_HELPER __m128i shrincs_x86_value_start(__m128i value) {
    return _mm_shuffle_epi8(value, SHRINCS_X86_EACH_BYTE(SHRINCS_X86_FROM_VALUE_START));
}

/* The last 6 bytes of a value, as the first ones of the four words that follow. */
static SHRINCS_X86_HELPER __m128i shrincs_x86_value_end(__m128i value) {
    return _mm_shuffle_epi8(value, SHRINCS_X86_EACH_BYTE(SHRINCS_X86_FROM_VALUE_END));
}

/* The last 6 bytes of an address: its word 4, then the high half of `index_word`. */
static SHRINCS_X86_HELPER __m128i shrincs_x86_end_of(uint32_t word_4, uint32_t index_word) {
    return _mm_set_epi32(0, 0, (int)index_word, (int)word_4);
}

static SHRINCS_X86_HELPER __m128i shrincs_x86_end_of_address(const shrincs_address *address) {
    const unsigned char *end = &address->bytes[SHRINCS_X86_VECTOR_SIZE_BYTES];
    uint32_t word_4 = ((uint32_t)end[0] << 24) | ((uint32_t)end[1] << 16) | ((uint32_t)end[2] << 8) | end[3];
    return shrincs_x86_end_of(word_4, ((uint32_t)end[4] << 24) | ((uint32_t)end[5] << 16));
}

/* The byte 0x80 after the last value of a message. */
static SHRINCS_X86_HELPER __m128i shrincs_x86_padding_start(void) {
    return _mm_set_epi32(0, 0, (int)SHRINCS_X86_PADDING_START_WORD, 0);
}

/* The last four words of a message of `tail_bytes` after the block of pk_seed: zeros and its length. */
static SHRINCS_X86_HELPER __m128i shrincs_x86_last_words_of_message(size_t tail_bytes) {
    return _mm_set_epi32((int)shrincs_length_in_bits(tail_bytes), 0, 0, 0);
}

/* ---- One-block hashes. */

static SHRINCS_X86_HELPER shrincs_x86_start shrincs_x86_start_from(const shrincs_sha256_state *state) {
    shrincs_x86_lane lane;
    shrincs_x86_load_state(&lane, state);
    shrincs_x86_start start = {lane.abef, lane.cdgh};
    return start;
}

/* The rounds 0 to 3 of every hash whose address starts as `address`. */
static SHRINCS_X86_HELPER shrincs_x86_head shrincs_x86_head_of(const shrincs_x86_start *start,
                                                               const shrincs_address *address) {
    shrincs_x86_lane lane;
    lane.abef = start->abef;
    lane.cdgh = start->cdgh;
    lane.schedule[0] = shrincs_x86_load_value(address->bytes);
    shrincs_x86_rounds_at(&lane, 0, shrincs_x86_round_constants(0));
    shrincs_x86_head head = {lane.schedule[0], lane.abef, lane.cdgh};
    return head;
}

/* A lane after the head, with the twelve words that follow it. */
static SHRINCS_X86_HELPER void shrincs_x86_lane_after_head(shrincs_x86_lane *lane, const shrincs_x86_head *head,
                                                           __m128i words_4_to_7, __m128i words_8_to_11,
                                                           __m128i words_12_to_15) {
    lane->abef = head->abef;
    lane->cdgh = head->cdgh;
    lane->schedule[0] = head->words;
    lane->schedule[1] = words_4_to_7;
    lane->schedule[2] = words_8_to_11;
    lane->schedule[3] = words_12_to_15;
    shrincs_x86_extend_at(lane, 0);
}

/* The rounds 4 to 63 of one or two lanes, and their outputs. */
static SHRINCS_X86_HELPER void shrincs_x86_finish_from_round_4(const shrincs_x86_start *start, shrincs_x86_lane *lanes,
                                                               size_t lane_count, __m128i *outputs) {
    shrincs_x86_group(lanes, lane_count, 1u);
    shrincs_x86_group(lanes, lane_count, 2u);
    shrincs_x86_rounds_12_to_63(lanes, lane_count);
    shrincs_x86_outputs(start, lanes, lane_count, outputs);
}

/* F or PRF on one or two values, each replaced by its hash; `ends` holds the ends of their addresses. */
static SHRINCS_X86_HELPER void shrincs_x86_hash_some_values(const shrincs_x86_start *start,
                                                            const shrincs_x86_head *head, const __m128i *ends,
                                                            __m128i *values, size_t lane_count) {
    shrincs_x86_lane lanes[SHRINCS_X86_MAX_LANES];
    for (size_t lane = 0; lane < lane_count; lane++) {
        shrincs_x86_lane_after_head(
            &lanes[lane], head, _mm_or_si128(ends[lane], shrincs_x86_value_start(values[lane])),
            _mm_or_si128(shrincs_x86_value_end(values[lane]), shrincs_x86_padding_start()),
            shrincs_x86_last_words_of_message(SHRINCS_ADDRESS_SIZE_BYTES + SHRINCS_HASH_SIZE_BYTES));
    }
    shrincs_x86_finish_from_round_4(start, lanes, lane_count, values);
}

/* H on one or two pairs of children. */
static SHRINCS_X86_HELPER void shrincs_x86_hash_some_pairs(const shrincs_x86_start *start, const shrincs_x86_head *head,
                                                           const __m128i *ends, const __m128i *lefts,
                                                           const __m128i *rights, __m128i *parents, size_t lane_count) {
    __m128i length = shrincs_x86_last_words_of_message(SHRINCS_ADDRESS_SIZE_BYTES + 2u * SHRINCS_HASH_SIZE_BYTES);
    shrincs_x86_lane lanes[SHRINCS_X86_MAX_LANES];
    for (size_t lane = 0; lane < lane_count; lane++) {
        __m128i end_of_right = _mm_or_si128(shrincs_x86_value_end(rights[lane]), shrincs_x86_padding_start());
        shrincs_x86_lane_after_head(
            &lanes[lane], head, _mm_or_si128(ends[lane], shrincs_x86_value_start(lefts[lane])),
            _mm_or_si128(shrincs_x86_value_end(lefts[lane]), shrincs_x86_value_start(rights[lane])),
            _mm_or_si128(end_of_right, length));
    }
    shrincs_x86_finish_from_round_4(start, lanes, lane_count, parents);
}

/* The same functions with a number of lanes that is not a constant. */
SHRINCS_SHA_NI_ATTRIBUTE static void shrincs_x86_hash_values(const shrincs_x86_start *start,
                                                             const shrincs_x86_head *head, const __m128i *ends,
                                                             __m128i *values, size_t lane_count) {
    if (lane_count == SHRINCS_X86_MAX_LANES) {
        shrincs_x86_hash_some_values(start, head, ends, values, SHRINCS_X86_MAX_LANES);
        return;
    }
    shrincs_x86_hash_some_values(start, head, ends, values, 1u);
}

SHRINCS_SHA_NI_ATTRIBUTE static void shrincs_x86_hash_pairs(const shrincs_x86_start *start,
                                                            const shrincs_x86_head *head, const __m128i *ends,
                                                            const __m128i *lefts, const __m128i *rights,
                                                            __m128i *parents, size_t lane_count) {
    if (lane_count == SHRINCS_X86_MAX_LANES) {
        shrincs_x86_hash_some_pairs(start, head, ends, lefts, rights, parents, SHRINCS_X86_MAX_LANES);
        return;
    }
    shrincs_x86_hash_some_pairs(start, head, ends, lefts, rights, parents, 1u);
}

/* How many lanes the hashes from `first` on fill. */
static size_t shrincs_x86_lanes_from(size_t first, size_t count) {
    return count - first < SHRINCS_X86_MAX_LANES ? count - first : SHRINCS_X86_MAX_LANES;
}

/* ---- T: a message of several blocks. */

/* The four words of the message that begin with the end of its piece `piece` and go on with the next piece. The
 * pieces are the address, the values, then the padding. */
static SHRINCS_X86_HELPER __m128i shrincs_x86_words_of_list(const shrincs_address *address, const __m128i *values,
                                                            size_t value_count, size_t piece) {
    __m128i words = _mm_setzero_si128();
    if (piece == 0) {
        words = shrincs_x86_end_of_address(address);
    } else if (piece <= value_count) {
        words = shrincs_x86_value_end(values[piece - 1u]);
    }
    if (piece < value_count) {
        return _mm_or_si128(words, shrincs_x86_value_start(values[piece]));
    }
    return piece == value_count ? _mm_or_si128(words, shrincs_x86_padding_start()) : words;
}

/* T on one or two lists of `value_count` values. */
static SHRINCS_X86_HELPER void shrincs_x86_compress_some_lists(const shrincs_x86_start *start,
                                                               const shrincs_address *const *addresses,
                                                               const __m128i *const *lists, size_t value_count,
                                                               size_t lane_count, __m128i *outputs) {
    size_t block_count = shrincs_t_blocks(value_count);
    size_t vector_count = SHRINCS_X86_VECTORS_PER_BLOCK * block_count;
    __m128i length =
        shrincs_x86_last_words_of_message(SHRINCS_ADDRESS_SIZE_BYTES + SHRINCS_HASH_SIZE_BYTES * value_count);
    shrincs_x86_lane lanes[SHRINCS_X86_MAX_LANES];
    shrincs_x86_start before[SHRINCS_X86_MAX_LANES];
    for (size_t lane = 0; lane < lane_count; lane++) {
        before[lane] = *start;
    }
    for (size_t vector = 0; vector < vector_count; vector++) {
        size_t place = vector % SHRINCS_X86_VECTORS_PER_BLOCK;
        for (size_t lane = 0; lane < lane_count; lane++) {
            lanes[lane].schedule[place] =
                vector == 0 ? shrincs_x86_load_value(addresses[lane]->bytes)
                            : shrincs_x86_words_of_list(addresses[lane], lists[lane], value_count, vector - 1u);
            if (vector + 1u == vector_count) {
                lanes[lane].schedule[place] = _mm_or_si128(lanes[lane].schedule[place], length);
            }
        }
        if (place + 1u < SHRINCS_X86_VECTORS_PER_BLOCK) {
            continue;
        }
        for (size_t lane = 0; lane < lane_count; lane++) {
            lanes[lane].abef = before[lane].abef;
            lanes[lane].cdgh = before[lane].cdgh;
        }
        shrincs_x86_group(lanes, lane_count, 0);
        shrincs_x86_group(lanes, lane_count, 1u);
        shrincs_x86_group(lanes, lane_count, 2u);
        shrincs_x86_rounds_12_to_63(lanes, lane_count);
        for (size_t lane = 0; lane < lane_count; lane++) {
            before[lane].abef = _mm_add_epi32(lanes[lane].abef, before[lane].abef);
            before[lane].cdgh = _mm_add_epi32(lanes[lane].cdgh, before[lane].cdgh);
        }
    }
    for (size_t lane = 0; lane < lane_count; lane++) {
        lanes[lane].abef = before[lane].abef;
        lanes[lane].cdgh = before[lane].cdgh;
        outputs[lane] = shrincs_x86_first_words(&lanes[lane]);
    }
}

SHRINCS_SHA_NI_ATTRIBUTE static void shrincs_x86_compress_lists(const shrincs_x86_start *start,
                                                                const shrincs_address *const *addresses,
                                                                const __m128i *const *lists, size_t value_count,
                                                                size_t lane_count, __m128i *outputs) {
    if (lane_count == SHRINCS_X86_MAX_LANES) {
        shrincs_x86_compress_some_lists(start, addresses, lists, value_count, SHRINCS_X86_MAX_LANES, outputs);
        return;
    }
    shrincs_x86_compress_some_lists(start, addresses, lists, value_count, 1u, outputs);
}

/* ---- The chains of a key. */

/* Walks each chain of a key from its start index for its number of steps, and leaves the value reached in its
 * place. All take one step before any takes the next, longest walks first, so that the hashes side by side never
 * wait for each other. `address` is that of the hashes of the key, with chain 0. */
SHRINCS_SHA_NI_ATTRIBUTE static size_t shrincs_x86_walk(const shrincs_x86_start *start, const shrincs_address *address,
                                                        const uint8_t *start_indexes, const uint8_t *step_counts,
                                                        __m128i *values, size_t chain_count) {
    shrincs_x86_head head = shrincs_x86_head_of(start, address);
    shrincs_walk_order order;
    shrincs_order_walk(&order, step_counts, chain_count);
    __m128i sorted[SHRINCS_X86_MAX_CHAIN_PLACES];
    __m128i ends[SHRINCS_X86_MAX_CHAIN_PLACES];
    for (size_t chain = 0; chain < chain_count; chain++) {
        size_t place = order.places[chain];
        sorted[place] = values[chain];
        ends[place] = shrincs_x86_end_of((uint32_t)chain << SHRINCS_HALF_WORD_BITS,
                                         (uint32_t)start_indexes[chain] << SHRINCS_HALF_WORD_BITS);
    }
    __m128i one_step = shrincs_x86_end_of(0, UINT32_C(1) << SHRINCS_HALF_WORD_BITS);
    size_t hash_count = 0;
    for (size_t step = 0; step + 1u < SHRINCS_CHAIN_LENGTH; step++) {
        size_t walking_count = order.walking_counts[step + 1u];
        for (size_t place = 0; place < walking_count; place += SHRINCS_X86_MAX_LANES) {
            size_t lane_count = shrincs_x86_lanes_from(place, walking_count);
            shrincs_x86_hash_values(start, &head, &ends[place], &sorted[place], lane_count);
            for (size_t lane = 0; lane < lane_count; lane++) {
                ends[place + lane] = _mm_add_epi32(ends[place + lane], one_step);
            }
        }
        hash_count += walking_count;
    }
    for (size_t chain = 0; chain < chain_count; chain++) {
        values[chain] = sorted[order.places[chain]];
    }
    return hash_count;
}

/* PRF for every chain of a key: the secret first values. */
SHRINCS_SHA_NI_ATTRIBUTE static size_t
shrincs_x86_secret_values(const shrincs_x86_start *start, const unsigned char secret_seed[SHRINCS_HASH_SIZE_BYTES],
                          const shrincs_address *address, __m128i *values, size_t chain_count) {
    shrincs_x86_head head = shrincs_x86_head_of(start, address);
    __m128i seed = shrincs_x86_load_value(secret_seed);
    for (size_t first = 0; first < chain_count; first += SHRINCS_X86_MAX_LANES) {
        size_t lane_count = shrincs_x86_lanes_from(first, chain_count);
        __m128i ends[SHRINCS_X86_MAX_LANES];
        for (size_t lane = 0; lane < lane_count; lane++) {
            ends[lane] = shrincs_x86_end_of((uint32_t)(first + lane) << SHRINCS_HALF_WORD_BITS, 0);
            values[first + lane] = seed;
        }
        shrincs_x86_hash_values(start, &head, ends, &values[first], lane_count);
    }
    return chain_count;
}

/* The public keys of up to four keys of `chain_count` chains. */
SHRINCS_SHA_NI_ATTRIBUTE static size_t shrincs_x86_public_keys(const shrincs_sha256_state *start_state,
                                                               const unsigned char secret_seed[SHRINCS_HASH_SIZE_BYTES],
                                                               const shrincs_key_addresses *keys, size_t key_count,
                                                               size_t chain_count, shrincs_hash_value *public_keys) {
    uint8_t whole_chains[SHRINCS_MAX_KEY_CHAINS];
    shrincs_steps_to_the_end(whole_chains, shrincs_first_indexes, chain_count);
    shrincs_x86_start start = shrincs_x86_start_from(start_state);
    size_t compressions = 0;
    for (size_t first = 0; first < key_count; first += SHRINCS_X86_MAX_LANES) {
        size_t lane_count = shrincs_x86_lanes_from(first, key_count);
        __m128i tips[SHRINCS_X86_MAX_LANES][SHRINCS_MAX_KEY_CHAINS];
        const shrincs_address *addresses[SHRINCS_X86_MAX_LANES] = {NULL, NULL};
        const __m128i *lists[SHRINCS_X86_MAX_LANES] = {tips[0], tips[1]};
        for (size_t lane = 0; lane < lane_count; lane++) {
            const shrincs_key_addresses *key = &keys[first + lane];
            addresses[lane] = &key->public_key;
            compressions += shrincs_x86_secret_values(&start, secret_seed, &key->secrets, tips[lane], chain_count);
            compressions +=
                shrincs_x86_walk(&start, &key->chains, shrincs_first_indexes, whole_chains, tips[lane], chain_count);
            compressions += shrincs_t_blocks(chain_count);
        }
        __m128i outputs[SHRINCS_X86_MAX_LANES];
        shrincs_x86_compress_lists(&start, addresses, lists, chain_count, lane_count, outputs);
        for (size_t lane = 0; lane < lane_count; lane++) {
            shrincs_x86_store_value(public_keys[first + lane].bytes, outputs[lane]);
        }
    }
    return compressions;
}

/* The values of a signature: each chain of the key from its secret to its index. */
SHRINCS_SHA_NI_ATTRIBUTE static size_t
shrincs_x86_signature_values(const shrincs_sha256_state *start_state,
                             const unsigned char secret_seed[SHRINCS_HASH_SIZE_BYTES], const shrincs_key_addresses *key,
                             const uint8_t *indexes, size_t chain_count, shrincs_hash_value *signature_values) {
    shrincs_x86_start start = shrincs_x86_start_from(start_state);
    __m128i values[SHRINCS_MAX_KEY_CHAINS];
    size_t compressions = shrincs_x86_secret_values(&start, secret_seed, &key->secrets, values, chain_count);
    compressions += shrincs_x86_walk(&start, &key->chains, shrincs_first_indexes, indexes, values, chain_count);
    for (size_t chain = 0; chain < chain_count; chain++) {
        shrincs_x86_store_value(signature_values[chain].bytes, values[chain]);
    }
    return compressions;
}

/* The public key that the values of a signature lead to, each chain walked from its index to its end. */
SHRINCS_SHA_NI_ATTRIBUTE static size_t
shrincs_x86_public_key_from_signature(const shrincs_sha256_state *start_state, const shrincs_address *chains,
                                      const shrincs_address *public_key_address, const uint8_t *start_indexes,
                                      const unsigned char *chain_values, size_t chain_count,
                                      unsigned char public_key[SHRINCS_HASH_SIZE_BYTES]) {
    shrincs_x86_start start = shrincs_x86_start_from(start_state);
    __m128i values[SHRINCS_MAX_KEY_CHAINS];
    for (size_t chain = 0; chain < chain_count; chain++) {
        values[chain] = shrincs_x86_load_value(&chain_values[SHRINCS_HASH_SIZE_BYTES * chain]);
    }
    uint8_t step_counts[SHRINCS_MAX_KEY_CHAINS];
    shrincs_steps_to_the_end(step_counts, start_indexes, chain_count);
    size_t compressions = shrincs_x86_walk(&start, chains, start_indexes, step_counts, values, chain_count);
    const __m128i *list = values;
    __m128i hashed;
    shrincs_x86_compress_lists(&start, &public_key_address, &list, chain_count, 1u, &hashed);
    shrincs_x86_store_value(public_key, hashed);
    return compressions + shrincs_t_blocks(chain_count);
}

/* ---- H_grind on one counter after the other. */

/* The sum of the 32 digits of a hash. */
static SHRINCS_X86_HELPER uint32_t shrincs_x86_digit_sum(__m128i hash) {
    __m128i mask = _mm_set1_epi32(SHRINCS_X86_LOW_DIGITS_MASK);
    __m128i low_digits = _mm_and_si128(hash, mask);
    __m128i high_digits = _mm_and_si128(_mm_srli_epi32(hash, SHRINCS_X86_DIGIT_BITS), mask);
    __m128i halves = _mm_sad_epu8(_mm_add_epi8(low_digits, high_digits), _mm_setzero_si128());
    return (uint32_t)_mm_cvtsi128_si32(halves) + (uint32_t)_mm_extract_epi16(halves, 4);
}

/* The hashes of the counters `first` and `first` + 1, from the lane of any counter after its round 11. */
static SHRINCS_X86_HELPER void shrincs_x86_hash_counters(const shrincs_x86_start *start,
                                                         const shrincs_x86_lane *before_counter, uint32_t first,
                                                         __m128i hashes[SHRINCS_X86_MAX_LANES]) {
    shrincs_x86_lane lanes[SHRINCS_X86_MAX_LANES];
    for (uint32_t lane = 0; lane < SHRINCS_X86_MAX_LANES; lane++) {
        lanes[lane] = *before_counter;
        __m128i counter_word = _mm_cvtsi32_si128((int)(first + lane));
        lanes[lane].schedule[3] = _mm_or_si128(lanes[lane].schedule[3], counter_word);
        shrincs_x86_extend_at(&lanes[lane], 0);
        shrincs_x86_extend_at(&lanes[lane], 1u);
        shrincs_x86_extend_at(&lanes[lane], 2u);
    }
    shrincs_x86_rounds_12_to_63(lanes, SHRINCS_X86_MAX_LANES);
    shrincs_x86_outputs(start, lanes, SHRINCS_X86_MAX_LANES, hashes);
}

/* Hashes `block` with the counters from 0 on, four at a time as every engine does, until the digits of one of the
 * hashes sum to `wanted_sum`: writes this hash and gives its counter, the smallest one. The counter is the word 12 of
 * the block, which holds 0 there: the rounds 0 to 11 are done once. When no counter does, `counter` receives
 * `counter_count` and `hash` is left as it was. Returns the hashes run. */
SHRINCS_SHA_NI_ATTRIBUTE static size_t shrincs_x86_grind(const shrincs_sha256_state *start_state,
                                                         const shrincs_block *block, uint32_t wanted_sum,
                                                         uint32_t counter_count, uint32_t *counter,
                                                         unsigned char hash[SHRINCS_HASH_SIZE_BYTES]) {
    shrincs_x86_start start = shrincs_x86_start_from(start_state);
    shrincs_x86_lane before_counter;
    before_counter.abef = start.abef;
    before_counter.cdgh = start.cdgh;
    shrincs_x86_load_block(before_counter.schedule, block);
    shrincs_x86_rounds_at(&before_counter, 0, shrincs_x86_round_constants(0));
    shrincs_x86_rounds_at(&before_counter, 1u, shrincs_x86_round_constants(1u));
    shrincs_x86_rounds_at(&before_counter, 2u, shrincs_x86_round_constants(2u));
    for (uint32_t first = 0; first < counter_count; first += SHRINCS_X86_GRIND_COUNTERS) {
        __m128i hashes[SHRINCS_X86_GRIND_COUNTERS];
        shrincs_x86_hash_counters(&start, &before_counter, first, &hashes[0]);
        shrincs_x86_hash_counters(&start, &before_counter, first + SHRINCS_X86_MAX_LANES,
                                  &hashes[SHRINCS_X86_MAX_LANES]);
        for (uint32_t place = 0; place < SHRINCS_X86_GRIND_COUNTERS; place++) {
            if (shrincs_x86_digit_sum(hashes[place]) == wanted_sum) {
                shrincs_x86_store_value(hash, hashes[place]);
                *counter = first + place;
                return (size_t)first + SHRINCS_X86_GRIND_COUNTERS;
            }
        }
    }
    *counter = counter_count;
    return counter_count;
}

/* ---- The nodes of a tree whose addresses differ only by the height and the index that end them. */

/* The end of the address of the node at `height` and `index`. */
static SHRINCS_X86_HELPER __m128i shrincs_x86_end_of_node(uint32_t height, uint32_t index) {
    return shrincs_x86_end_of((height << SHRINCS_HALF_WORD_BITS) | (index >> SHRINCS_HALF_WORD_BITS),
                              index << SHRINCS_HALF_WORD_BITS);
}

/* F or PRF on the values of several pairs, for the nodes at height 0 from `first_index` on. */
static SHRINCS_X86_HELPER void shrincs_x86_hash_numbered(const shrincs_x86_start *start, const shrincs_x86_head *head,
                                                         uint32_t first_index, __m128i *values, size_t value_count) {
    for (size_t first = 0; first < value_count; first += SHRINCS_X86_MAX_LANES) {
        uint32_t index = first_index + (uint32_t)first;
        const __m128i ends[SHRINCS_X86_MAX_LANES] = {shrincs_x86_end_of_node(0, index),
                                                     shrincs_x86_end_of_node(0, index + 1u)};
        shrincs_x86_hash_values(start, head, ends, &values[first], shrincs_x86_lanes_from(first, value_count));
    }
}

/* The FORS leaves from `first_index` on. Their secrets come first, for several pairs, then the leaves: a leaf waits
 * for its secret, not for another leaf. */
SHRINCS_SHA_NI_ATTRIBUTE static size_t shrincs_x86_fors_leaves(const shrincs_sha256_state *start_state,
                                                               const unsigned char secret_seed[SHRINCS_HASH_SIZE_BYTES],
                                                               const shrincs_address *secrets_address,
                                                               const shrincs_address *nodes_address,
                                                               uint32_t first_index, shrincs_hash_value *leaves,
                                                               size_t leaf_count) {
    const size_t leaves_together = SHRINCS_X86_PAIRS_TOGETHER * SHRINCS_X86_MAX_LANES;
    shrincs_x86_start start = shrincs_x86_start_from(start_state);
    shrincs_x86_head secrets = shrincs_x86_head_of(&start, secrets_address);
    shrincs_x86_head nodes = shrincs_x86_head_of(&start, nodes_address);
    __m128i seed = shrincs_x86_load_value(secret_seed);
    for (size_t done = 0; done < leaf_count; done += leaves_together) {
        size_t count = leaf_count - done < leaves_together ? leaf_count - done : leaves_together;
        __m128i values[SHRINCS_X86_PAIRS_TOGETHER * SHRINCS_X86_MAX_LANES];
        for (size_t place = 0; place < count; place++) {
            values[place] = seed;
        }
        shrincs_x86_hash_numbered(&start, &secrets, first_index + (uint32_t)done, values, count);
        shrincs_x86_hash_numbered(&start, &nodes, first_index + (uint32_t)done, values, count);
        for (size_t place = 0; place < count; place++) {
            shrincs_x86_store_value(leaves[done + place].bytes, values[place]);
        }
    }
    return 2u * leaf_count;
}

/* The `parent_count` parents at `height`, from `first_index` on, of the nodes of `children`, two for each.
 * `parents` may be `children` itself: a parent never takes the place of a child that is still to be read. */
SHRINCS_SHA_NI_ATTRIBUTE static size_t shrincs_x86_parents(const shrincs_sha256_state *start_state,
                                                           const shrincs_address *nodes_address, uint32_t height,
                                                           uint32_t first_index, const shrincs_hash_value *children,
                                                           shrincs_hash_value *parents, size_t parent_count) {
    shrincs_x86_start start = shrincs_x86_start_from(start_state);
    shrincs_x86_head head = shrincs_x86_head_of(&start, nodes_address);
    for (size_t done = 0; done < parent_count; done += SHRINCS_X86_MAX_LANES) {
        size_t lane_count = shrincs_x86_lanes_from(done, parent_count);
        __m128i ends[SHRINCS_X86_MAX_LANES];
        __m128i lefts[SHRINCS_X86_MAX_LANES];
        __m128i rights[SHRINCS_X86_MAX_LANES];
        for (size_t lane = 0; lane < lane_count; lane++) {
            size_t parent = done + lane;
            ends[lane] = shrincs_x86_end_of_node(height, first_index + (uint32_t)parent);
            lefts[lane] = shrincs_x86_load_value(children[2u * parent].bytes);
            rights[lane] = shrincs_x86_load_value(children[2u * parent + 1u].bytes);
        }
        __m128i hashed[SHRINCS_X86_MAX_LANES];
        shrincs_x86_hash_pairs(&start, &head, ends, lefts, rights, hashed, lane_count);
        for (size_t lane = 0; lane < lane_count; lane++) {
            shrincs_x86_store_value(parents[done + lane].bytes, hashed[lane]);
        }
    }
    return parent_count;
}

/* A node and its sibling, left one first: the node is the right one when the lowest bit of `index` is 1. No
 * branch, which a processor would guess wrong every other time. */
static SHRINCS_X86_HELPER void shrincs_x86_in_order(__m128i *left, __m128i *right, __m128i node, __m128i sibling,
                                                    uint32_t index) {
    __m128i is_right = _mm_set1_epi32(-(int)(index & 1u));
    __m128i difference = _mm_xor_si128(node, sibling);
    *left = _mm_xor_si128(node, _mm_and_si128(is_right, difference));
    *right = _mm_xor_si128(sibling, _mm_and_si128(is_right, difference));
}

/* From the leaf at `leaf_index` to the root of its tree, one level for each node of the path. */
SHRINCS_SHA_NI_ATTRIBUTE static size_t shrincs_x86_climb(const shrincs_sha256_state *start_state,
                                                         const shrincs_address *nodes_address, uint32_t leaf_index,
                                                         const unsigned char *authentication_path, uint32_t path_length,
                                                         const unsigned char leaf[SHRINCS_HASH_SIZE_BYTES],
                                                         unsigned char root[SHRINCS_HASH_SIZE_BYTES]) {
    shrincs_x86_start start = shrincs_x86_start_from(start_state);
    shrincs_x86_head head = shrincs_x86_head_of(&start, nodes_address);
    __m128i node = shrincs_x86_load_value(leaf);
    for (uint32_t level = 0; level < path_length; level++) {
        __m128i sibling = shrincs_x86_load_value(&authentication_path[SHRINCS_HASH_SIZE_BYTES * level]);
        __m128i left;
        __m128i right;
        shrincs_x86_in_order(&left, &right, node, sibling, leaf_index >> level);
        __m128i end = shrincs_x86_end_of_node(level + 1u, leaf_index >> (level + 1u));
        shrincs_x86_hash_pairs(&start, &head, &end, &left, &right, &node, 1u);
    }
    shrincs_x86_store_value(root, node);
    return path_length;
}

/* The same in the tree of the stateful signatures, from the leaf at `leaf_height` and `leaf_index`. The address of
 * each node begins with its height and its index, so that every hash has a head of its own; it does not wait for the
 * hash before it. */
SHRINCS_SHA_NI_ATTRIBUTE static size_t shrincs_x86_climb_fxmss(const shrincs_sha256_state *start_state,
                                                               uint8_t leaf_height, uint32_t leaf_index,
                                                               const unsigned char *authentication_path,
                                                               size_t path_length,
                                                               const unsigned char leaf[SHRINCS_HASH_SIZE_BYTES],
                                                               unsigned char root[SHRINCS_HASH_SIZE_BYTES]) {
    shrincs_x86_start start = shrincs_x86_start_from(start_state);
    const __m128i end = _mm_setzero_si128();
    __m128i node = shrincs_x86_load_value(leaf);
    uint32_t node_index = leaf_index;
    for (size_t level = 0; level < path_length; level++) {
        __m128i sibling = shrincs_x86_load_value(&authentication_path[SHRINCS_HASH_SIZE_BYTES * level]);
        __m128i left;
        __m128i right;
        shrincs_x86_in_order(&left, &right, node, sibling, node_index);
        node_index >>= 1;
        shrincs_address_prefix prefix = {(uint8_t)(leaf_height + level + 1u), node_index};
        shrincs_address address;
        shrincs_address_write_fxmss_tree(&address, &prefix);
        shrincs_x86_head head = shrincs_x86_head_of(&start, &address);
        shrincs_x86_hash_pairs(&start, &head, &end, &left, &right, &node, 1u);
    }
    shrincs_x86_store_value(root, node);
    return path_length;
}

/* The nodes at `height` of the trees of a forest, from the nodes below them; at 0, the leaves, from the revealed
 * secrets. */
static SHRINCS_X86_HELPER void shrincs_x86_climb_forest(const shrincs_x86_start *start, const shrincs_x86_head *head,
                                                        const uint32_t leaf_indexes[SHRINCS_SPHX_FORS_COUNT],
                                                        const unsigned char *const *authentication_paths,
                                                        uint32_t height, __m128i nodes[SHRINCS_SPHX_FORS_COUNT]) {
    for (size_t first = 0; first < SHRINCS_SPHX_FORS_COUNT; first += SHRINCS_X86_MAX_LANES) {
        size_t lane_count = shrincs_x86_lanes_from(first, SHRINCS_SPHX_FORS_COUNT);
        __m128i ends[SHRINCS_X86_MAX_LANES];
        __m128i lefts[SHRINCS_X86_MAX_LANES];
        __m128i rights[SHRINCS_X86_MAX_LANES];
        for (size_t lane = 0; lane < lane_count; lane++) {
            uint32_t leaf_index = leaf_indexes[first + lane];
            ends[lane] = shrincs_x86_end_of_node(height, leaf_index >> height);
            if (height > 0) {
                const unsigned char *path = authentication_paths[first + lane];
                __m128i sibling = shrincs_x86_load_value(&path[SHRINCS_HASH_SIZE_BYTES * (height - 1u)]);
                shrincs_x86_in_order(&lefts[lane], &rights[lane], nodes[first + lane], sibling,
                                     leaf_index >> (height - 1u));
            }
        }
        if (height == 0) {
            shrincs_x86_hash_values(start, head, ends, &nodes[first], lane_count);
        } else {
            shrincs_x86_hash_pairs(start, head, ends, lefts, rights, &nodes[first], lane_count);
        }
    }
}

/* The FORS public key that a signature leads to: `preimages` and `authentication_paths` hold, for each tree, the
 * place of the revealed secret and of its path. The trees climb together, one level at a time. */
SHRINCS_SHA_NI_ATTRIBUTE static size_t
shrincs_x86_fors_public_key(const shrincs_sha256_state *start_state, const shrincs_address *nodes_address,
                            const shrincs_address *roots_address, const uint32_t leaf_indexes[SHRINCS_SPHX_FORS_COUNT],
                            const unsigned char *const preimages[SHRINCS_SPHX_FORS_COUNT],
                            const unsigned char *const authentication_paths[SHRINCS_SPHX_FORS_COUNT],
                            unsigned char public_key[SHRINCS_HASH_SIZE_BYTES]) {
    shrincs_x86_start start = shrincs_x86_start_from(start_state);
    shrincs_x86_head head = shrincs_x86_head_of(&start, nodes_address);
    __m128i nodes[SHRINCS_SPHX_FORS_COUNT];
    for (size_t tree = 0; tree < SHRINCS_SPHX_FORS_COUNT; tree++) {
        nodes[tree] = shrincs_x86_load_value(preimages[tree]);
    }
    for (uint32_t height = 0; height < SHRINCS_FORS_LEVELS; height++) {
        shrincs_x86_climb_forest(&start, &head, leaf_indexes, authentication_paths, height, nodes);
    }
    const __m128i *list = nodes;
    __m128i hashed;
    shrincs_x86_compress_lists(&start, &roots_address, &list, SHRINCS_SPHX_FORS_COUNT, 1u, &hashed);
    shrincs_x86_store_value(public_key, hashed);
    return SHRINCS_SPHX_FORS_COUNT * SHRINCS_FORS_LEVELS + shrincs_t_blocks(SHRINCS_SPHX_FORS_COUNT);
}

#endif

#endif

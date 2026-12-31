/* Copyright (c) 2026 Mounir R'Quiba. MIT license, see LICENSE. https://bitcoin2050.org */

/*
 * The tweakable hash functions and the PRF of BIP 363 ("Tweakable Hash Functions",
 * "Pseudorandom Functions"), on a SHA-256 state that has absorbed pk_seed.
 *
 * Every one of them hashes pk_seed || zeros(48) || ADRS || input and keeps the first 16 bytes.
 * The first block, pk_seed || zeros(48), is the same for every call under one key: it is
 * absorbed once and the state reused, as the BIP recommends ("Implementation Notes": "This
 * doubles performance"). F, H, PRF and H_grind then fit in one more block each; T_sl, T_sf
 * and T_k take several.
 */
#ifndef SHRINCS_TWEAKABLE_H
#define SHRINCS_TWEAKABLE_H

#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include "address.h"
#include "engine.h"
#include "params.h"
#include "sha256_stream.h"
#include "wipe.h"

/* Bytes of the pk_seed block: pk_seed || zeros(48) ("Padding"). */
#define SHRINCS_SEED_BLOCK_SIZE_BYTES SHRINCS_SHA256_BLOCK_SIZE_BYTES
/* The bytes H_grind keeps of its address: the prefix and the type ("H_grind"). */
#define SHRINCS_GRIND_ADDRESS_SIZE_BYTES 10u
/* The zeros H_grind puts before its counter, to align it on a schedule word. */
#define SHRINCS_GRIND_COUNTER_ALIGNMENT_BYTES 8u
/* Bytes of the H_grind counter. */
#define SHRINCS_GRIND_COUNTER_SIZE_BYTES 2u
/* Bytes after the pk_seed block for F and PRF, for H, and for H_grind. */
#define SHRINCS_ONE_VALUE_TAIL_BYTES (SHRINCS_ADDRESS_SIZE_BYTES + SHRINCS_HASH_SIZE_BYTES)
#define SHRINCS_TWO_VALUES_TAIL_BYTES (SHRINCS_ADDRESS_SIZE_BYTES + 2u * SHRINCS_HASH_SIZE_BYTES)
#define SHRINCS_GRIND_TAIL_BYTES                                                                                       \
    (SHRINCS_GRIND_ADDRESS_SIZE_BYTES + SHRINCS_SHA256_DIGEST_SIZE_BYTES + SHRINCS_GRIND_COUNTER_ALIGNMENT_BYTES +     \
     SHRINCS_GRIND_COUNTER_SIZE_BYTES)
/* Where the value of an F block starts: right after the address. */
#define SHRINCS_F_VALUE_OFFSET SHRINCS_ADDRESS_SIZE_BYTES
/* The longest tail that leaves room for the 0x80 byte and the 8-byte length in the same
 * block (FIPS 180-4, section 5.1.1): one compression per call. */
#define SHRINCS_MAX_ONE_BLOCK_TAIL_BYTES (SHRINCS_SHA256_BLOCK_SIZE_BYTES - 9u)
/* The most blocks a T input takes after the pk_seed block: T_sl, 22 + 560 bytes and at
 * least 9 bytes of padding, in 10 blocks. */
#define SHRINCS_MAX_T_BLOCKS 10u

SHRINCS_STATIC_ASSERT(SHRINCS_ONE_VALUE_TAIL_BYTES <= SHRINCS_MAX_ONE_BLOCK_TAIL_BYTES, f_fits_one_block);
SHRINCS_STATIC_ASSERT(SHRINCS_TWO_VALUES_TAIL_BYTES <= SHRINCS_MAX_ONE_BLOCK_TAIL_BYTES, h_fits_one_block);
SHRINCS_STATIC_ASSERT(SHRINCS_GRIND_TAIL_BYTES <= SHRINCS_MAX_ONE_BLOCK_TAIL_BYTES, grind_fits_one_block);

/* The tweakable hashes of one key: the engine, and the state after pk_seed. */
typedef struct shrincs_tweakable_hash {
    shrincs_hash_engine hashing;
    shrincs_sha256_state seeded_state;
} shrincs_tweakable_hash;

/* A block whose tail of `tail_length` bytes is still zero, padded as the last block of a
 * message of 64 + tail_length bytes (FIPS 180-4, section 5.1.1). */
static void shrincs_one_block_template(shrincs_block *block, size_t tail_length) {
    memset(block->bytes, 0, SHRINCS_SHA256_BLOCK_SIZE_BYTES);
    block->bytes[tail_length] = SHRINCS_PADDING_START_BYTE;
    uint64_t message_length_bits = (uint64_t)(SHRINCS_SHA256_BLOCK_SIZE_BYTES + tail_length) * SHRINCS_BITS_PER_BYTE;
    shrincs_write_be64(&block->bytes[SHRINCS_LENGTH_FIELD_OFFSET], message_length_bits);
}

/* Absorbs pk_seed || zeros(48) once (one compression). */
static void shrincs_tweakable_init(shrincs_tweakable_hash *hashes, shrincs_engine engine,
                                   const unsigned char public_seed[SHRINCS_HASH_SIZE_BYTES]) {
    shrincs_hash_engine_init(&hashes->hashing, engine);
    shrincs_block seed_block;
    memset(seed_block.bytes, 0, SHRINCS_SHA256_BLOCK_SIZE_BYTES);
    memcpy(seed_block.bytes, public_seed, SHRINCS_HASH_SIZE_BYTES);
    hashes->seeded_state = SHRINCS_INITIAL_STATE;
    shrincs_compress_block(&hashes->hashing, &hashes->seeded_state, &seed_block);
}

/* The block of F or PRF: the address, the 16-byte input, the padding. */
static void shrincs_f_block(shrincs_block *block, const shrincs_address *address,
                            const unsigned char input[SHRINCS_HASH_SIZE_BYTES]) {
    shrincs_one_block_template(block, SHRINCS_ONE_VALUE_TAIL_BYTES);
    memcpy(block->bytes, address->bytes, SHRINCS_ADDRESS_SIZE_BYTES);
    memcpy(&block->bytes[SHRINCS_F_VALUE_OFFSET], input, SHRINCS_HASH_SIZE_BYTES);
}

/* The block of H: the address, the left child, the right child, the padding. */
static void shrincs_h_block(shrincs_block *block, const shrincs_address *address,
                            const unsigned char left[SHRINCS_HASH_SIZE_BYTES],
                            const unsigned char right[SHRINCS_HASH_SIZE_BYTES]) {
    shrincs_one_block_template(block, SHRINCS_TWO_VALUES_TAIL_BYTES);
    memcpy(block->bytes, address->bytes, SHRINCS_ADDRESS_SIZE_BYTES);
    memcpy(&block->bytes[SHRINCS_ADDRESS_SIZE_BYTES], left, SHRINCS_HASH_SIZE_BYTES);
    memcpy(&block->bytes[SHRINCS_ADDRESS_SIZE_BYTES + SHRINCS_HASH_SIZE_BYTES], right, SHRINCS_HASH_SIZE_BYTES);
}

/* The block of H_grind: the first 10 address bytes, the digest, 8 zeros, the counter. */
static void shrincs_grind_block(shrincs_block *block, const shrincs_address *address,
                                const unsigned char digest[SHRINCS_SHA256_DIGEST_SIZE_BYTES], uint16_t counter) {
    shrincs_one_block_template(block, SHRINCS_GRIND_TAIL_BYTES);
    memcpy(block->bytes, address->bytes, SHRINCS_GRIND_ADDRESS_SIZE_BYTES);
    memcpy(&block->bytes[SHRINCS_GRIND_ADDRESS_SIZE_BYTES], digest, SHRINCS_SHA256_DIGEST_SIZE_BYTES);
    size_t counter_offset = SHRINCS_GRIND_TAIL_BYTES - SHRINCS_GRIND_COUNTER_SIZE_BYTES;
    block->bytes[counter_offset] = (unsigned char)(counter >> 8);
    block->bytes[counter_offset + 1u] = (unsigned char)counter;
}

/* Replaces the hash index and the value of an F block: the next step of a chain. */
static void shrincs_set_chain_step(shrincs_block *block, uint32_t hash_index,
                                   const unsigned char value[SHRINCS_HASH_SIZE_BYTES]) {
    shrincs_write_be32(&block->bytes[SHRINCS_HASH_INDEX_OFFSET], hash_index);
    memcpy(&block->bytes[SHRINCS_F_VALUE_OFFSET], value, SHRINCS_HASH_SIZE_BYTES);
}

/* The value of an F block. */
static void shrincs_chain_value(unsigned char value[SHRINCS_HASH_SIZE_BYTES], const shrincs_block *block) {
    memcpy(value, &block->bytes[SHRINCS_F_VALUE_OFFSET], SHRINCS_HASH_SIZE_BYTES);
}

/* Hashes independent one-block tails, as many at once as the engine allows. */
static void shrincs_hash_blocks_of(shrincs_tweakable_hash *hashes, const shrincs_block *blocks, size_t block_count,
                                   shrincs_hash_value *outputs, shrincs_secrecy secrecy) {
    shrincs_hash_from_state(&hashes->hashing, &hashes->seeded_state, blocks, block_count, outputs, secrecy);
}

/* The same, for values that are public. */
static void shrincs_hash_blocks(shrincs_tweakable_hash *hashes, const shrincs_block *blocks, size_t block_count,
                                shrincs_hash_value *outputs) {
    shrincs_hash_blocks_of(hashes, blocks, block_count, outputs, SHRINCS_PUBLIC_VALUES);
}

/* F and PRF: one 16-byte input. PRF takes sk_seed as its input: the block and the value are
 * wiped, since they may hold it and what it gives. */
static void shrincs_chain_hash(shrincs_tweakable_hash *hashes, unsigned char output[SHRINCS_HASH_SIZE_BYTES],
                               const shrincs_address *address, const unsigned char input[SHRINCS_HASH_SIZE_BYTES]) {
    shrincs_block block;
    shrincs_f_block(&block, address, input);
    shrincs_hash_value value;
    shrincs_hash_blocks_of(hashes, &block, 1u, &value, SHRINCS_SECRET_VALUES);
    memcpy(output, value.bytes, SHRINCS_HASH_SIZE_BYTES);
    shrincs_wipe_bytes(&block, sizeof(block));
    shrincs_wipe_bytes(&value, sizeof(value));
}

/* H: two 16-byte children, left first. */
static void shrincs_node_hash(shrincs_tweakable_hash *hashes, unsigned char output[SHRINCS_HASH_SIZE_BYTES],
                              const shrincs_address *address, const unsigned char left[SHRINCS_HASH_SIZE_BYTES],
                              const unsigned char right[SHRINCS_HASH_SIZE_BYTES]) {
    shrincs_block block;
    shrincs_h_block(&block, address, left, right);
    shrincs_hash_value value;
    shrincs_hash_blocks(hashes, &block, 1u, &value);
    memcpy(output, value.bytes, SHRINCS_HASH_SIZE_BYTES);
}

/* H_grind. */
static void shrincs_grind_hash(shrincs_tweakable_hash *hashes, unsigned char output[SHRINCS_HASH_SIZE_BYTES],
                               const shrincs_address *address,
                               const unsigned char digest[SHRINCS_SHA256_DIGEST_SIZE_BYTES], uint16_t counter) {
    shrincs_block block;
    shrincs_grind_block(&block, address, digest, counter);
    shrincs_hash_value value;
    shrincs_hash_blocks(hashes, &block, 1u, &value);
    memcpy(output, value.bytes, SHRINCS_HASH_SIZE_BYTES);
}

/* T_sl, T_sf and T_k: an input of several blocks. */
static void shrincs_compress_values(shrincs_tweakable_hash *hashes, unsigned char output[SHRINCS_HASH_SIZE_BYTES],
                                    const shrincs_address *address, const unsigned char *input, size_t input_length) {
    shrincs_sha256_stream stream;
    shrincs_stream_resume(&stream, &hashes->seeded_state, SHRINCS_SEED_BLOCK_SIZE_BYTES);
    shrincs_stream_update(&stream, &hashes->hashing, address->bytes, SHRINCS_ADDRESS_SIZE_BYTES);
    shrincs_stream_update(&stream, &hashes->hashing, input, input_length);
    unsigned char digest[SHRINCS_SHA256_DIGEST_SIZE_BYTES];
    shrincs_stream_finalize(&stream, &hashes->hashing, digest);
    memcpy(output, digest, SHRINCS_HASH_SIZE_BYTES);
}

/* The blocks after pk_seed of a T input (address, input, padding), written for lane
 * `lane` of a group-major array of `lane_count` lanes; returns their count. */
static size_t shrincs_padded_t_blocks(shrincs_block *group_major_blocks, size_t lane, size_t lane_count,
                                      const shrincs_address *address, const unsigned char *input, size_t input_length) {
    unsigned char padded[SHRINCS_MAX_T_BLOCKS * SHRINCS_SHA256_BLOCK_SIZE_BYTES];
    size_t tail_length = SHRINCS_ADDRESS_SIZE_BYTES + input_length;
    size_t block_count = SHRINCS_CEILDIV(tail_length + 9u, SHRINCS_SHA256_BLOCK_SIZE_BYTES);
    memset(padded, 0, sizeof(padded));
    memcpy(padded, address->bytes, SHRINCS_ADDRESS_SIZE_BYTES);
    memcpy(&padded[SHRINCS_ADDRESS_SIZE_BYTES], input, input_length);
    padded[tail_length] = SHRINCS_PADDING_START_BYTE;
    uint64_t message_length_bits = (uint64_t)(SHRINCS_SHA256_BLOCK_SIZE_BYTES + tail_length) * SHRINCS_BITS_PER_BYTE;
    shrincs_write_be64(&padded[block_count * SHRINCS_SHA256_BLOCK_SIZE_BYTES - SHRINCS_LENGTH_FIELD_SIZE_BYTES],
                       message_length_bits);
    for (size_t block = 0; block < block_count; block++) {
        memcpy(group_major_blocks[block * lane_count + lane].bytes, &padded[block * SHRINCS_SHA256_BLOCK_SIZE_BYTES],
               SHRINCS_SHA256_BLOCK_SIZE_BYTES);
    }
    return block_count;
}

/* `lane_count` multi-block T hashes of one input length, interleaved. */
static void shrincs_t_lanes(shrincs_tweakable_hash *hashes, const shrincs_address *addresses,
                            const unsigned char *const *inputs, size_t input_length, size_t lane_count,
                            shrincs_hash_value *outputs) {
    shrincs_block group_major_blocks[SHRINCS_MAX_T_BLOCKS * SHRINCS_MAX_LANES];
    size_t block_count = 0;
    for (size_t lane = 0; lane < lane_count; lane++) {
        block_count =
            shrincs_padded_t_blocks(group_major_blocks, lane, lane_count, &addresses[lane], inputs[lane], input_length);
    }
    shrincs_sha256_state states[SHRINCS_MAX_LANES];
    for (size_t lane = 0; lane < lane_count; lane++) {
        states[lane] = hashes->seeded_state;
    }
    shrincs_compress_lane_sequences(&hashes->hashing, states, group_major_blocks, lane_count, block_count);
    for (size_t lane = 0; lane < lane_count; lane++) {
        shrincs_truncated_digest(outputs[lane].bytes, &states[lane]);
    }
}

/* T_sl or T_sf for several keys at once, their inputs of one length (560 or 512 bytes), as
 * many keys side by side as the engine allows. */
static void shrincs_t_many(shrincs_tweakable_hash *hashes, const shrincs_address *addresses,
                           const unsigned char *const *inputs, size_t input_length, size_t key_count,
                           shrincs_hash_value *outputs) {
    for (size_t first = 0; first < key_count; first += SHRINCS_MAX_LANES) {
        size_t lane_count = key_count - first < SHRINCS_MAX_LANES ? key_count - first : SHRINCS_MAX_LANES;
        shrincs_t_lanes(hashes, &addresses[first], &inputs[first], input_length, lane_count, &outputs[first]);
    }
}

#endif

/* Copyright (c) 2026 Mounir R'Quiba. MIT license, see LICENSE. https://bitcoin2050.org */

/*
 * Incremental SHA-256 (FIPS 180-4, sections 5.1.1 and 6.2) and HMAC-SHA256 (RFC 2104), over
 * a counting engine.
 *
 * Used for the inputs longer than one block: the message digests H_msg_sl and H_msg_sf,
 * the multi-block tweakable hashes T_sl, T_sf and T_k, and the message pseudorandom
 * functions PRF_msg_sl and PRF_msg_sf (BIP 363, "Hash and Pseudorandom Functions").
 */
#ifndef SHRINCS_SHA256_STREAM_H
#define SHRINCS_SHA256_STREAM_H

#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include "wipe.h"
#include "engine.h"
#include "params.h"
#include "sha256_portable.h"

/* Section 5.1.1: the bit 1 right after the message. */
#define SHRINCS_PADDING_START_BYTE 0x80u
/* Section 5.1.1: the message length in bits, a 64-bit big-endian number. */
#define SHRINCS_LENGTH_FIELD_SIZE_BYTES 8u
/* Where the length field starts in the last block. */
#define SHRINCS_LENGTH_FIELD_OFFSET (SHRINCS_SHA256_BLOCK_SIZE_BYTES - SHRINCS_LENGTH_FIELD_SIZE_BYTES)
#define SHRINCS_BITS_PER_BYTE 8u
/* RFC 2104, section 2: the inner and outer pad bytes. */
#define SHRINCS_HMAC_INNER_PAD_BYTE 0x36u
#define SHRINCS_HMAC_OUTER_PAD_BYTE 0x5cu
/* The longest padding: a pending block of 56 to 63 bytes needs a whole extra block. */
#define SHRINCS_MAX_PADDING_SIZE_BYTES (SHRINCS_SHA256_BLOCK_SIZE_BYTES + SHRINCS_LENGTH_FIELD_SIZE_BYTES)

/* A borrowed byte string. */
typedef struct shrincs_byte_span {
    const unsigned char *bytes;
    size_t length;
} shrincs_byte_span;

/* A SHA-256 computation in progress. A stream of secret values has the working copies of its
 * compressions wiped. */
typedef struct shrincs_sha256_stream {
    shrincs_sha256_state state;
    shrincs_block pending;
    size_t pending_length_bytes;
    uint64_t absorbed_length_bytes;
    shrincs_secrecy secrecy;
} shrincs_sha256_stream;

/* A computation that has already absorbed `absorbed_length_bytes` bytes, a whole number of
 * blocks, into `state`: the cached pk_seed block of the tweakable hashes. */
static void shrincs_stream_resume(shrincs_sha256_stream *stream, const shrincs_sha256_state *state,
                                  uint64_t absorbed_length_bytes) {
    stream->state = *state;
    memset(stream->pending.bytes, 0, SHRINCS_SHA256_BLOCK_SIZE_BYTES);
    stream->pending_length_bytes = 0;
    stream->absorbed_length_bytes = absorbed_length_bytes;
    stream->secrecy = SHRINCS_PUBLIC_VALUES;
}

static void shrincs_stream_init(shrincs_sha256_stream *stream) {
    shrincs_stream_resume(stream, &SHRINCS_INITIAL_STATE, 0);
}

/* Copies the start of `data` into the pending block; returns the bytes copied. */
static size_t shrincs_stream_fill_pending(shrincs_sha256_stream *stream, const unsigned char *data, size_t length) {
    size_t free_space = SHRINCS_SHA256_BLOCK_SIZE_BYTES - stream->pending_length_bytes;
    size_t copied = length < free_space ? length : free_space;
    if (copied > 0) {
        memcpy(&stream->pending.bytes[stream->pending_length_bytes], data, copied);
    }
    stream->pending_length_bytes += copied;
    return copied;
}

/* Appends `data` to the message. Whole blocks go to the engine straight from `data`. */
static void shrincs_stream_update(shrincs_sha256_stream *stream, shrincs_hash_engine *hashing,
                                  const unsigned char *data, size_t length) {
    /* An empty part (perhaps a null pointer) changes nothing. */
    if (length == 0) {
        return;
    }
    stream->absorbed_length_bytes += (uint64_t)length;
    size_t position = 0;
    if (stream->pending_length_bytes > 0) {
        position = shrincs_stream_fill_pending(stream, data, length);
        if (stream->pending_length_bytes < SHRINCS_SHA256_BLOCK_SIZE_BYTES) {
            return;
        }
        shrincs_compress_blocks_of(hashing, &stream->state, &stream->pending, 1u, stream->secrecy);
        stream->pending_length_bytes = 0;
    }
    size_t whole_blocks = (length - position) / SHRINCS_SHA256_BLOCK_SIZE_BYTES;
    if (whole_blocks > 0) {
        shrincs_compress_blocks_of(hashing, &stream->state, (const shrincs_block *)(const void *)&data[position],
                                   whole_blocks, stream->secrecy);
        position += whole_blocks * SHRINCS_SHA256_BLOCK_SIZE_BYTES;
    }
    if (position < length) {
        shrincs_stream_fill_pending(stream, &data[position], length - position);
    }
}

/* Section 6.2.2, step 4: the digest, the state words in big-endian order. */
static void shrincs_state_to_digest(unsigned char digest[SHRINCS_SHA256_DIGEST_SIZE_BYTES],
                                    const shrincs_sha256_state *state) {
    for (size_t word = 0; word < SHRINCS_STATE_WORDS; word++) {
        uint32_t value = state->words[word];
        digest[SHRINCS_WORD_SIZE_BYTES * word] = (unsigned char)(value >> 24);
        digest[SHRINCS_WORD_SIZE_BYTES * word + 1u] = (unsigned char)(value >> 16);
        digest[SHRINCS_WORD_SIZE_BYTES * word + 2u] = (unsigned char)(value >> 8);
        digest[SHRINCS_WORD_SIZE_BYTES * word + 3u] = (unsigned char)value;
    }
}

/* Writes a 64-bit big-endian number. */
static void shrincs_write_be64(unsigned char bytes[8], uint64_t value) {
    for (unsigned i = 0; i < 8u; i++) {
        bytes[i] = (unsigned char)(value >> (8u * (7u - i)));
    }
}

/* Pads the message (section 5.1.1) and writes the digest. The stream is spent. */
static void shrincs_stream_finalize(shrincs_sha256_stream *stream, shrincs_hash_engine *hashing,
                                    unsigned char digest[SHRINCS_SHA256_DIGEST_SIZE_BYTES]) {
    uint64_t message_length_bits = stream->absorbed_length_bytes * SHRINCS_BITS_PER_BYTE;
    size_t used_in_last_block = (stream->pending_length_bytes + 1u) % SHRINCS_SHA256_BLOCK_SIZE_BYTES;
    size_t zero_length_bytes = (SHRINCS_LENGTH_FIELD_OFFSET + SHRINCS_SHA256_BLOCK_SIZE_BYTES - used_in_last_block) %
                               SHRINCS_SHA256_BLOCK_SIZE_BYTES;
    unsigned char padding[SHRINCS_MAX_PADDING_SIZE_BYTES];
    memset(padding, 0, sizeof(padding));
    padding[0] = SHRINCS_PADDING_START_BYTE;
    shrincs_write_be64(&padding[1u + zero_length_bytes], message_length_bits);
    size_t padding_length = 1u + zero_length_bytes + SHRINCS_LENGTH_FIELD_SIZE_BYTES;
    shrincs_stream_update(stream, hashing, padding, padding_length);
    shrincs_state_to_digest(digest, &stream->state);
}

/* SHA-256 of the concatenation of `parts`. */
static void shrincs_sha256_of_parts(shrincs_hash_engine *hashing, const shrincs_byte_span *parts, size_t part_count,
                                    unsigned char digest[SHRINCS_SHA256_DIGEST_SIZE_BYTES]) {
    shrincs_sha256_stream stream;
    shrincs_stream_init(&stream);
    for (size_t i = 0; i < part_count; i++) {
        shrincs_stream_update(&stream, hashing, parts[i].bytes, parts[i].length);
    }
    shrincs_stream_finalize(&stream, hashing, digest);
}

/* xor(padded_key, replicate(pad_byte, 64)). */
static void shrincs_xor_with_pad(shrincs_block *padded, const shrincs_block *zero_padded_key, unsigned pad_byte) {
    for (size_t i = 0; i < SHRINCS_SHA256_BLOCK_SIZE_BYTES; i++) {
        padded->bytes[i] = (unsigned char)(zero_padded_key->bytes[i] ^ pad_byte);
    }
}

/* HMAC-SHA256 of the concatenation of `message_parts` (RFC 2104; hmac_sha256 of the BIP),
 * under a key of at most one block given already padded to 64 bytes. Every buffer that held
 * the key is wiped. */
static void shrincs_hmac_sha256(shrincs_hash_engine *hashing, const shrincs_block *zero_padded_key,
                                const shrincs_byte_span *message_parts, size_t part_count,
                                unsigned char tag[SHRINCS_SHA256_DIGEST_SIZE_BYTES]) {
    shrincs_block inner_pad;
    shrincs_xor_with_pad(&inner_pad, zero_padded_key, SHRINCS_HMAC_INNER_PAD_BYTE);
    shrincs_sha256_stream inner;
    shrincs_stream_init(&inner);
    inner.secrecy = SHRINCS_SECRET_VALUES;
    shrincs_stream_update(&inner, hashing, inner_pad.bytes, SHRINCS_SHA256_BLOCK_SIZE_BYTES);
    for (size_t i = 0; i < part_count; i++) {
        shrincs_stream_update(&inner, hashing, message_parts[i].bytes, message_parts[i].length);
    }
    unsigned char inner_digest[SHRINCS_SHA256_DIGEST_SIZE_BYTES];
    shrincs_stream_finalize(&inner, hashing, inner_digest);
    shrincs_block outer_pad;
    shrincs_xor_with_pad(&outer_pad, zero_padded_key, SHRINCS_HMAC_OUTER_PAD_BYTE);
    shrincs_sha256_stream outer;
    shrincs_stream_init(&outer);
    outer.secrecy = SHRINCS_SECRET_VALUES;
    shrincs_stream_update(&outer, hashing, outer_pad.bytes, SHRINCS_SHA256_BLOCK_SIZE_BYTES);
    shrincs_stream_update(&outer, hashing, inner_digest, SHRINCS_SHA256_DIGEST_SIZE_BYTES);
    shrincs_stream_finalize(&outer, hashing, tag);
    shrincs_wipe_bytes(&inner_pad, sizeof(inner_pad));
    shrincs_wipe_bytes(&outer_pad, sizeof(outer_pad));
    shrincs_wipe_bytes(&inner, sizeof(inner));
    shrincs_wipe_bytes(&outer, sizeof(outer));
    shrincs_wipe_bytes(inner_digest, sizeof(inner_digest));
}

#endif

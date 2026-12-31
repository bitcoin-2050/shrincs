/* Copyright (c) 2026 Mounir R'Quiba. MIT license, see LICENSE. https://bitcoin2050.org */

/*
 * The message digests of the two paths (BIP 363, "Message Digest Functions"), and how each
 * path binds the message to the other half of the key and to the context.
 */
#ifndef SHRINCS_MESSAGE_DIGEST_H
#define SHRINCS_MESSAGE_DIGEST_H

#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include "wipe.h"
#include "engine.h"
#include "params.h"
#include "sha256_stream.h"

/* The SLH-DSA message prefix: a zero byte, then the context length (slh_dsa_sign,
 * contextualized_msg; FIPS 205, Algorithm 22, line 8). */
#define SHRINCS_PURE_SIGNATURE_DOMAIN_BYTE 0u
/* H_msg_sl ends with four zero bytes: the counter of the first MGF1-SHA-256 block. */
#define SHRINCS_MGF1_FIRST_COUNTER_SIZE_BYTES 4u
/* Bytes of an encoded FXMSS leaf position: the height byte, then the index on 8 bytes
 * (PRF_msg_sf, footnote fxmss_index_32). */
#define SHRINCS_LEAF_POSITION_SIZE_BYTES 9u
/* The byte that pads sk_prf to a block in PRF_msg_sf. */
#define SHRINCS_STATEFUL_KEY_PADDING_BYTE 0xffu
/* The parts of a bound message. */
#define SHRINCS_BOUND_MESSAGE_PARTS 4u
/* The most parts of an inner digest: the three of the digest key, the leaf position, then the
 * bound message. */
#define SHRINCS_MAX_DIGEST_PARTS (4u + SHRINCS_BOUND_MESSAGE_PARTS)

/* The message as both paths hash it: 0x00 || len(ctx) || ctx || bound_root || message, where
 * bound_root is the root of the other path. Kept in parts: never copied. */
typedef struct shrincs_bound_message {
    unsigned char prefix[2];
    shrincs_byte_span parts[SHRINCS_BOUND_MESSAGE_PARTS];
} shrincs_bound_message;

/* What both message digests hash before the message: the randomizer R, pk_seed, and the
 * root of the path that signs. */
typedef struct shrincs_digest_key {
    const unsigned char *randomizer;
    const unsigned char *public_seed;
    const unsigned char *root;
} shrincs_digest_key;

/* What slh_dsa_digest_message takes from the stateless digest. */
typedef struct shrincs_stateless_digest_fields {
    unsigned char fors_digest[SHRINCS_FORS_DIGEST_SIZE_BYTES];
    /* The bottom-layer XMSS tree, below 2^36. */
    uint64_t tree_index;
    /* The FORS key pair in that tree, below 2^9. */
    uint32_t leaf_index;
} shrincs_stateless_digest_fields;

/* Binds a message (the context is at most 255 bytes, checked by the caller). The struct
 * must not move after this call: its first part points into it. */
static void shrincs_bound_message_init(shrincs_bound_message *bound, const unsigned char *context,
                                       size_t context_length, const unsigned char *bound_root,
                                       const unsigned char *message, size_t message_length) {
    bound->prefix[0] = SHRINCS_PURE_SIGNATURE_DOMAIN_BYTE;
    bound->prefix[1] = (unsigned char)context_length;
    bound->parts[0].bytes = bound->prefix;
    bound->parts[0].length = 2u;
    bound->parts[1].bytes = context;
    bound->parts[1].length = context_length;
    bound->parts[2].bytes = bound_root;
    bound->parts[2].length = SHRINCS_HASH_SIZE_BYTES;
    bound->parts[3].bytes = message;
    bound->parts[3].length = message_length;
}

/* Writes the digest-key parts, then the extra part (or none), then the bound message's
 * parts, into `parts`; returns the count. */
static size_t shrincs_digest_parts(shrincs_byte_span *parts, const shrincs_digest_key *key, const unsigned char *extra,
                                   size_t extra_length, const shrincs_bound_message *message) {
    parts[0].bytes = key->randomizer;
    parts[0].length = SHRINCS_HASH_SIZE_BYTES;
    parts[1].bytes = key->public_seed;
    parts[1].length = SHRINCS_HASH_SIZE_BYTES;
    parts[2].bytes = key->root;
    parts[2].length = SHRINCS_HASH_SIZE_BYTES;
    size_t first_count = 3u;
    if (extra_length > 0) {
        parts[3].bytes = extra;
        parts[3].length = extra_length;
        first_count = 4u;
    }
    for (size_t i = 0; i < SHRINCS_BOUND_MESSAGE_PARTS; i++) {
        parts[first_count + i].bytes = message->parts[i].bytes;
        parts[first_count + i].length = message->parts[i].length;
    }
    return first_count + SHRINCS_BOUND_MESSAGE_PARTS;
}

/* The outer hash of both digests: sha256(R || pk_seed || inner || trailer). */
static void shrincs_outer_digest(shrincs_hash_engine *hashing, const shrincs_digest_key *key,
                                 const unsigned char inner[SHRINCS_SHA256_DIGEST_SIZE_BYTES],
                                 const unsigned char *trailer, size_t trailer_length,
                                 unsigned char digest[SHRINCS_SHA256_DIGEST_SIZE_BYTES]) {
    shrincs_byte_span parts[4];
    parts[0].bytes = key->randomizer;
    parts[0].length = SHRINCS_HASH_SIZE_BYTES;
    parts[1].bytes = key->public_seed;
    parts[1].length = SHRINCS_HASH_SIZE_BYTES;
    parts[2].bytes = inner;
    parts[2].length = SHRINCS_SHA256_DIGEST_SIZE_BYTES;
    parts[3].bytes = trailer;
    parts[3].length = trailer_length;
    shrincs_sha256_of_parts(hashing, parts, 4u, digest);
}

/* H_msg_sl(R, pk_seed, sl_root, M): sha256(R || pk_seed || sha256(R || pk_seed || sl_root || M) ||
 * zeros(4)). */
static void shrincs_stateless_message_digest(shrincs_hash_engine *hashing, const shrincs_digest_key *key,
                                             const shrincs_bound_message *message,
                                             unsigned char digest[SHRINCS_SHA256_DIGEST_SIZE_BYTES]) {
    static const unsigned char mgf1_first_counter[SHRINCS_MGF1_FIRST_COUNTER_SIZE_BYTES] = {0, 0, 0, 0};
    shrincs_byte_span parts[SHRINCS_MAX_DIGEST_PARTS];
    size_t part_count = shrincs_digest_parts(parts, key, NULL, 0, message);
    unsigned char inner[SHRINCS_SHA256_DIGEST_SIZE_BYTES];
    shrincs_sha256_of_parts(hashing, parts, part_count, inner);
    shrincs_outer_digest(hashing, key, inner, mgf1_first_counter, SHRINCS_MGF1_FIRST_COUNTER_SIZE_BYTES, digest);
}

/* H_msg_sf(R, pk_seed, sf_root, leaf_height, leaf_index, M): sha256(R || pk_seed ||
 * sha256(R || pk_seed || sf_root || leaf || M) || leaf). */
static void shrincs_stateful_message_digest(shrincs_hash_engine *hashing, const shrincs_digest_key *key,
                                            const unsigned char leaf_position[SHRINCS_LEAF_POSITION_SIZE_BYTES],
                                            const shrincs_bound_message *message,
                                            unsigned char digest[SHRINCS_SHA256_DIGEST_SIZE_BYTES]) {
    shrincs_byte_span parts[SHRINCS_MAX_DIGEST_PARTS];
    size_t part_count = shrincs_digest_parts(parts, key, leaf_position, SHRINCS_LEAF_POSITION_SIZE_BYTES, message);
    unsigned char inner[SHRINCS_SHA256_DIGEST_SIZE_BYTES];
    shrincs_sha256_of_parts(hashing, parts, part_count, inner);
    shrincs_outer_digest(hashing, key, inner, leaf_position, SHRINCS_LEAF_POSITION_SIZE_BYTES, digest);
}

/* An HMAC key block: `message_seed` then `padding_byte` to 64 bytes. */
static void shrincs_padded_prf_key(shrincs_block *key, const unsigned char message_seed[SHRINCS_HASH_SIZE_BYTES],
                                   unsigned padding_byte) {
    memset(key->bytes, (int)padding_byte, SHRINCS_SHA256_BLOCK_SIZE_BYTES);
    memcpy(key->bytes, message_seed, SHRINCS_HASH_SIZE_BYTES);
}

/* PRF_msg_sl(sk_prf, opt_rand, M): hmac_sha256(sk_prf, opt_rand || M)[:16], the key padded
 * with zeros. */
static void shrincs_stateless_randomizer(shrincs_hash_engine *hashing,
                                         unsigned char randomizer[SHRINCS_HASH_SIZE_BYTES],
                                         const unsigned char message_seed[SHRINCS_HASH_SIZE_BYTES],
                                         const unsigned char additional_randomness[SHRINCS_HASH_SIZE_BYTES],
                                         const shrincs_bound_message *message) {
    shrincs_block key;
    shrincs_padded_prf_key(&key, message_seed, 0u);
    shrincs_byte_span parts[1u + SHRINCS_BOUND_MESSAGE_PARTS];
    parts[0].bytes = additional_randomness;
    parts[0].length = SHRINCS_HASH_SIZE_BYTES;
    for (size_t i = 0; i < SHRINCS_BOUND_MESSAGE_PARTS; i++) {
        parts[1u + i] = message->parts[i];
    }
    unsigned char tag[SHRINCS_SHA256_DIGEST_SIZE_BYTES];
    shrincs_hmac_sha256(hashing, &key, parts, 1u + SHRINCS_BOUND_MESSAGE_PARTS, tag);
    memcpy(randomizer, tag, SHRINCS_HASH_SIZE_BYTES);
    shrincs_wipe_bytes(&key, sizeof(key));
    shrincs_wipe_bytes(tag, sizeof(tag));
}

/* PRF_msg_sf(sk_prf, pk_seed, leaf_height, leaf_index, M): hmac_sha256(sk_prf ||
 * replicate(0xFF, 48), pk_seed || leaf || M)[:16]; the 0xFF padding separates it from the
 * stateless path. */
static void shrincs_stateful_randomizer(shrincs_hash_engine *hashing, unsigned char randomizer[SHRINCS_HASH_SIZE_BYTES],
                                        const unsigned char message_seed[SHRINCS_HASH_SIZE_BYTES],
                                        const unsigned char public_seed[SHRINCS_HASH_SIZE_BYTES],
                                        const unsigned char leaf_position[SHRINCS_LEAF_POSITION_SIZE_BYTES],
                                        const shrincs_bound_message *message) {
    shrincs_block key;
    shrincs_padded_prf_key(&key, message_seed, SHRINCS_STATEFUL_KEY_PADDING_BYTE);
    shrincs_byte_span parts[2u + SHRINCS_BOUND_MESSAGE_PARTS];
    parts[0].bytes = public_seed;
    parts[0].length = SHRINCS_HASH_SIZE_BYTES;
    parts[1].bytes = leaf_position;
    parts[1].length = SHRINCS_LEAF_POSITION_SIZE_BYTES;
    for (size_t i = 0; i < SHRINCS_BOUND_MESSAGE_PARTS; i++) {
        parts[2u + i] = message->parts[i];
    }
    unsigned char tag[SHRINCS_SHA256_DIGEST_SIZE_BYTES];
    shrincs_hmac_sha256(hashing, &key, parts, 2u + SHRINCS_BOUND_MESSAGE_PARTS, tag);
    memcpy(randomizer, tag, SHRINCS_HASH_SIZE_BYTES);
    shrincs_wipe_bytes(&key, sizeof(key));
    shrincs_wipe_bytes(tag, sizeof(tag));
}

/* The encoded leaf position: to_bytes(leaf_height, 1) || to_bytes(leaf_index, 8). */
static void shrincs_encode_leaf_position(unsigned char position[SHRINCS_LEAF_POSITION_SIZE_BYTES], uint8_t leaf_height,
                                         uint32_t leaf_index) {
    position[0] = leaf_height;
    shrincs_write_be64(&position[1], leaf_index);
}

/* The big-endian value of `count` bytes (at most 8). */
static uint64_t shrincs_big_endian_value(const unsigned char *bytes, size_t count) {
    uint64_t value = 0;
    for (size_t i = 0; i < count; i++) {
        value = (value << 8) | bytes[i];
    }
    return value;
}

/* slh_dsa_digest_message, after H_msg_sl: splits the first 24 bytes of the digest. */
static void shrincs_split_stateless_digest(shrincs_stateless_digest_fields *fields,
                                           const unsigned char digest[SHRINCS_SHA256_DIGEST_SIZE_BYTES]) {
    memcpy(fields->fors_digest, digest, SHRINCS_FORS_DIGEST_SIZE_BYTES);
    const unsigned char *tree_index_bytes = &digest[SHRINCS_FORS_DIGEST_SIZE_BYTES];
    uint64_t tree_index = shrincs_big_endian_value(tree_index_bytes, SHRINCS_SPHX_DIGEST_TREE_INDEX_SIZE_BYTES);
    fields->tree_index = tree_index % ((uint64_t)1 << SHRINCS_SPHX_TREE_INDEX_BITS);
    const unsigned char *leaf_index_bytes = &tree_index_bytes[SHRINCS_SPHX_DIGEST_TREE_INDEX_SIZE_BYTES];
    uint64_t leaf_index = shrincs_big_endian_value(leaf_index_bytes, SHRINCS_SPHX_DIGEST_LEAF_INDEX_SIZE_BYTES);
    fields->leaf_index = (uint32_t)(leaf_index % ((uint64_t)1 << SHRINCS_SPHX_XMSS_HEIGHT));
}

#endif

/* Copyright (c) 2026 Mounir R'Quiba. MIT license, see LICENSE. https://bitcoin2050.org */

/*
 * The 22-byte addresses (ADRS) that tweak every hash of BIP 363 ("ADRS").
 *
 * Layout: a height byte and an 8-byte big-endian index (the hypertree layer and tree
 * address on the stateless path, an FXMSS node's height and index on the stateful path),
 * the type byte, then three 32-bit big-endian payload words whose meaning depends on the
 * type ("ADRS Payloads"). Unused words are zero.
 */
#ifndef SHRINCS_ADDRESS_H
#define SHRINCS_ADDRESS_H

#include <stdint.h>

#include "params.h"

/* The ADRS type byte ("ADRS Types"). */
typedef enum shrincs_address_type {
    SHRINCS_ADDRESS_WOTS_TW_HASH = 0,
    SHRINCS_ADDRESS_WOTS_TW_PUBLIC_KEY = 1,
    SHRINCS_ADDRESS_XMSS_TREE = 2,
    SHRINCS_ADDRESS_FORS_TREE = 3,
    SHRINCS_ADDRESS_FORS_ROOTS = 4,
    SHRINCS_ADDRESS_WOTS_TW_PRF = 5,
    SHRINCS_ADDRESS_FORS_PRF = 6,
    SHRINCS_ADDRESS_WOTS_C_HASH = 16,
    SHRINCS_ADDRESS_WOTS_C_PUBLIC_KEY = 17,
    SHRINCS_ADDRESS_FXMSS_TREE = 18,
    SHRINCS_ADDRESS_WOTS_C_PRF = 21,
    SHRINCS_ADDRESS_WOTS_C_GRIND = 22
} shrincs_address_type;

/* Offsets of the fields of an address. */
#define SHRINCS_ADDRESS_INDEX_OFFSET 1u
#define SHRINCS_ADDRESS_TYPE_OFFSET 9u
#define SHRINCS_ADDRESS_FIRST_WORD_OFFSET 10u
/* The second payload word: the chain index of the chain types. */
#define SHRINCS_CHAIN_INDEX_OFFSET 14u
/* The third payload word: the hash index of the chain types. */
#define SHRINCS_HASH_INDEX_OFFSET 18u
/* Bytes of a payload word, and bytes of the 64-bit index. */
#define SHRINCS_ADDRESS_WORD_SIZE_BYTES 4u
#define SHRINCS_ADDRESS_INDEX_SIZE_BYTES 8u
/* The WOTS+C PRF binds the tree structure: the shape byte at bits 24 to 31 of the first
 * payload word, the depth at bits 16 to 23. */
#define SHRINCS_STRUCTURE_SHAPE_SHIFT 24u
#define SHRINCS_STRUCTURE_DEPTH_SHIFT 16u

SHRINCS_STATIC_ASSERT(SHRINCS_HASH_INDEX_OFFSET + SHRINCS_ADDRESS_WORD_SIZE_BYTES == SHRINCS_ADDRESS_SIZE_BYTES,
                      address_layout_fills_22_bytes);
SHRINCS_STATIC_ASSERT(SHRINCS_CHAIN_INDEX_OFFSET + SHRINCS_ADDRESS_WORD_SIZE_BYTES == SHRINCS_HASH_INDEX_OFFSET,
                      address_chain_then_hash_index);

/* The common prefix: a hypertree layer and tree index, or an FXMSS node's height and index. */
typedef struct shrincs_address_prefix {
    uint8_t height;
    uint64_t index;
} shrincs_address_prefix;

/* A serialized address. */
typedef struct shrincs_address {
    unsigned char bytes[SHRINCS_ADDRESS_SIZE_BYTES];
} shrincs_address;

/* A node of a FORS key: its height, and its index across the whole forest. */
typedef struct shrincs_fors_node {
    uint32_t height;
    uint32_t index;
} shrincs_fors_node;

static void shrincs_write_be32(unsigned char bytes[SHRINCS_ADDRESS_WORD_SIZE_BYTES], uint32_t value) {
    bytes[0] = (unsigned char)(value >> 24);
    bytes[1] = (unsigned char)(value >> 16);
    bytes[2] = (unsigned char)(value >> 8);
    bytes[3] = (unsigned char)value;
}

/* Address.pack of the BIP: prefix, type, three payload words. */
static shrincs_address shrincs_address_pack(shrincs_address_prefix prefix, shrincs_address_type address_type,
                                            uint32_t first_word, uint32_t second_word, uint32_t third_word) {
    shrincs_address address;
    address.bytes[0] = prefix.height;
    for (unsigned i = 0; i < SHRINCS_ADDRESS_INDEX_SIZE_BYTES; i++) {
        address.bytes[SHRINCS_ADDRESS_INDEX_OFFSET + i] = (unsigned char)(prefix.index >> (8u * (7u - i)));
    }
    address.bytes[SHRINCS_ADDRESS_TYPE_OFFSET] = (unsigned char)address_type;
    shrincs_write_be32(&address.bytes[SHRINCS_ADDRESS_FIRST_WORD_OFFSET], first_word);
    shrincs_write_be32(&address.bytes[SHRINCS_CHAIN_INDEX_OFFSET], second_word);
    shrincs_write_be32(&address.bytes[SHRINCS_HASH_INDEX_OFFSET], third_word);
    return address;
}

static shrincs_address shrincs_address_wots_tw_hash(shrincs_address_prefix prefix, uint32_t keypair_index,
                                                    uint32_t chain_index) {
    return shrincs_address_pack(prefix, SHRINCS_ADDRESS_WOTS_TW_HASH, keypair_index, chain_index, 0);
}

static shrincs_address shrincs_address_wots_tw_public_key(shrincs_address_prefix prefix, uint32_t keypair_index) {
    return shrincs_address_pack(prefix, SHRINCS_ADDRESS_WOTS_TW_PUBLIC_KEY, keypair_index, 0, 0);
}

static shrincs_address shrincs_address_wots_tw_prf(shrincs_address_prefix prefix, uint32_t keypair_index,
                                                   uint32_t chain_index) {
    return shrincs_address_pack(prefix, SHRINCS_ADDRESS_WOTS_TW_PRF, keypair_index, chain_index, 0);
}

static shrincs_address shrincs_address_xmss_tree(shrincs_address_prefix prefix, uint32_t tree_height,
                                                 uint32_t tree_index) {
    return shrincs_address_pack(prefix, SHRINCS_ADDRESS_XMSS_TREE, 0, tree_height, tree_index);
}

static shrincs_address shrincs_address_fors_tree(shrincs_address_prefix prefix, uint32_t keypair_index,
                                                 shrincs_fors_node node) {
    return shrincs_address_pack(prefix, SHRINCS_ADDRESS_FORS_TREE, keypair_index, node.height, node.index);
}

static shrincs_address shrincs_address_fors_roots(shrincs_address_prefix prefix, uint32_t keypair_index) {
    return shrincs_address_pack(prefix, SHRINCS_ADDRESS_FORS_ROOTS, keypair_index, 0, 0);
}

static shrincs_address shrincs_address_fors_prf(shrincs_address_prefix prefix, uint32_t keypair_index,
                                                uint32_t leaf_index) {
    return shrincs_address_pack(prefix, SHRINCS_ADDRESS_FORS_PRF, keypair_index, 0, leaf_index);
}

static shrincs_address shrincs_address_wots_c_hash(shrincs_address_prefix prefix, uint32_t chain_index) {
    return shrincs_address_pack(prefix, SHRINCS_ADDRESS_WOTS_C_HASH, 0, chain_index, 0);
}

static shrincs_address shrincs_address_wots_c_public_key(shrincs_address_prefix prefix) {
    return shrincs_address_pack(prefix, SHRINCS_ADDRESS_WOTS_C_PUBLIC_KEY, 0, 0, 0);
}

/* WotsCPrf: the secret preimage of a WOTS+C chain, bound to the tree structure. */
static shrincs_address shrincs_address_wots_c_prf(shrincs_address_prefix prefix, const unsigned char structure[2],
                                                  uint32_t chain_index) {
    uint32_t structure_word = ((uint32_t)structure[0] << SHRINCS_STRUCTURE_SHAPE_SHIFT) |
                              ((uint32_t)structure[1] << SHRINCS_STRUCTURE_DEPTH_SHIFT);
    return shrincs_address_pack(prefix, SHRINCS_ADDRESS_WOTS_C_PRF, structure_word, chain_index, 0);
}

static shrincs_address shrincs_address_wots_c_grind(shrincs_address_prefix prefix) {
    return shrincs_address_pack(prefix, SHRINCS_ADDRESS_WOTS_C_GRIND, 0, 0, 0);
}

static shrincs_address shrincs_address_fxmss_tree(shrincs_address_prefix prefix) {
    return shrincs_address_pack(prefix, SHRINCS_ADDRESS_FXMSS_TREE, 0, 0, 0);
}

/* The same address with another chain index (second payload word). */
static shrincs_address shrincs_address_with_chain_index(shrincs_address address, uint32_t chain_index) {
    shrincs_write_be32(&address.bytes[SHRINCS_CHAIN_INDEX_OFFSET], chain_index);
    return address;
}

#endif

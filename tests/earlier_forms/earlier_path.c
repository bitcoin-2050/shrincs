/* Copyright (c) 2026 Mounir R'Quiba. MIT license, see LICENSE. https://bitcoin2050.org */

#include "earlier_path.h"

/* The earlier forms, beside this file: not those of src/. */
#include "verify.h"

uint64_t earlier_digest_of_two_parts(shrincs_engine engine, const unsigned char *message, size_t length, size_t cut,
                                     unsigned char digest[32]) {
    shrincs_hash_engine hashing;
    shrincs_hash_engine_init(&hashing, engine);
    shrincs_byte_span parts[2] = {{message, cut}, {&message[cut], length - cut}};
    shrincs_sha256_of_parts(&hashing, parts, 2u, digest);
    return hashing.compressions;
}

shrincs_status earlier_verify(shrincs_engine engine, const unsigned char *message, size_t message_length,
                              const unsigned char *signature, size_t signature_length, const unsigned char *context,
                              size_t context_length, const unsigned char *public_key, size_t public_key_length,
                              shrincs_verified *verified, shrincs_error_detail *detail) {
    return shrincs_verify_internal(engine, message, message_length, signature, signature_length, context,
                                   context_length, public_key, public_key_length, verified, detail);
}

uint64_t earlier_stateless_root(shrincs_engine engine, const unsigned char *body, const unsigned char public_seed[16],
                                const unsigned char fors_digest[17], uint64_t tree_index, uint32_t leaf_index,
                                unsigned char fors_public_key[16], unsigned char root[16]) {
    shrincs_tweakable_hash hashes;
    shrincs_tweakable_init(&hashes, engine, public_seed);
    shrincs_stateless_signature view;
    shrincs_decode_stateless(&view, body);
    shrincs_address_prefix bottom_tree = {0, tree_index};
    shrincs_fors_public_key_from_signature(&hashes, fors_public_key, view.fors_trees, fors_digest, bottom_tree,
                                           leaf_index);
    shrincs_hypertree_root(&hashes, root, &view, fors_public_key, tree_index, leaf_index);
    return hashes.hashing.compressions;
}

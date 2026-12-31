/* Copyright (c) 2026 Mounir R'Quiba. MIT license, see LICENSE. https://bitcoin2050.org */

/*
 * The functions of a verification as they were before some of them were written another way for the
 * machine-checked proofs. Compiled apart: both forms use the same names.
 */
#ifndef SHRINCS_EARLIER_PATH_H
#define SHRINCS_EARLIER_PATH_H

#include <stddef.h>
#include <stdint.h>

#include "../../include/shrincs.h"

/* The digest of a message given in two parts, the first `cut` bytes and the others; returns the number of
 * compressions counted. */
uint64_t earlier_digest_of_two_parts(shrincs_engine engine, const unsigned char *message, size_t length, size_t cut,
                                     unsigned char digest[32]);

/* The whole verification. */
shrincs_status earlier_verify(shrincs_engine engine, const unsigned char *message, size_t message_length,
                              const unsigned char *signature, size_t signature_length, const unsigned char *context,
                              size_t context_length, const unsigned char *public_key, size_t public_key_length,
                              shrincs_verified *verified, shrincs_error_detail *detail);

/* The FORS public key and the root that a stateless signature leads to, from its bytes after the indicator and from
 * the parts of its digest; returns the number of compressions counted. */
uint64_t earlier_stateless_root(shrincs_engine engine, const unsigned char *body, const unsigned char public_seed[16],
                                const unsigned char fors_digest[17], uint64_t tree_index, uint32_t leaf_index,
                                unsigned char fors_public_key[16], unsigned char root[16]);

#endif

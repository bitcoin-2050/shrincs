/* Copyright (c) 2026 Mounir R'Quiba. MIT license, see LICENSE. https://bitcoin2050.org */

/*
 * The SHA-256 compressions as they were before their rounds were written as functions for the
 * machine-checked proofs. Compiled apart: both forms use the same names.
 */
#ifndef SHRINCS_EARLIER_SHA256_H
#define SHRINCS_EARLIER_SHA256_H

#include <stdint.h>

#define EARLIER_STATE_WORDS 8u
#define EARLIER_BLOCK_SIZE_BYTES 64u

/* Compresses one block into one state. */
void earlier_compress_block(uint32_t state[EARLIER_STATE_WORDS], const unsigned char block[EARLIER_BLOCK_SIZE_BYTES]);

/* Compresses each block into its own state. */
void earlier_compress_two_blocks(uint32_t first_state[EARLIER_STATE_WORDS], uint32_t second_state[EARLIER_STATE_WORDS],
                                 const unsigned char first_block[EARLIER_BLOCK_SIZE_BYTES],
                                 const unsigned char second_block[EARLIER_BLOCK_SIZE_BYTES]);

#endif

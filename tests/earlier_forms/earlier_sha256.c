/* Copyright (c) 2026 Mounir R'Quiba. MIT license, see LICENSE. https://bitcoin2050.org */

#include "earlier_sha256.h"

#include <string.h>

/* The earlier form, beside this file: not the one of src/. */
#include "sha256_portable.h"

void earlier_compress_block(uint32_t state[EARLIER_STATE_WORDS], const unsigned char block[EARLIER_BLOCK_SIZE_BYTES]) {
    shrincs_sha256_state words;
    shrincs_block bytes;
    memcpy(words.words, state, sizeof(words.words));
    memcpy(bytes.bytes, block, sizeof(bytes.bytes));
    shrincs_compress_block_portable(&words, &bytes);
    memcpy(state, words.words, sizeof(words.words));
}

void earlier_compress_two_blocks(uint32_t first_state[EARLIER_STATE_WORDS], uint32_t second_state[EARLIER_STATE_WORDS],
                                 const unsigned char first_block[EARLIER_BLOCK_SIZE_BYTES],
                                 const unsigned char second_block[EARLIER_BLOCK_SIZE_BYTES]) {
    shrincs_sha256_state words[2];
    shrincs_block bytes[2];
    memcpy(words[0].words, first_state, sizeof(words[0].words));
    memcpy(words[1].words, second_state, sizeof(words[1].words));
    memcpy(bytes[0].bytes, first_block, sizeof(bytes[0].bytes));
    memcpy(bytes[1].bytes, second_block, sizeof(bytes[1].bytes));
    shrincs_compress_two_blocks_portable(&words[0], &words[1], &bytes[0], &bytes[1]);
    memcpy(first_state, words[0].words, sizeof(words[0].words));
    memcpy(second_state, words[1].words, sizeof(words[1].words));
}

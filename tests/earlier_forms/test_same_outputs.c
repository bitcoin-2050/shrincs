/* Copyright (c) 2026 Mounir R'Quiba. MIT license, see LICENSE. https://bitcoin2050.org */

/*
 * The two forms of the SHA-256 compressions side by side, on inputs drawn from a fixed seed: the
 * same inputs on every machine and at every run.
 */
#include "../../src/shrincs.c"

#include "../support/test_framework.h"
#include "../test_support.h"
#include "earlier_sha256.h"

#define DRAWN_INPUTS 20000u

static void test_neutral_one_block_gives_what_the_earlier_form_gave(test_context *context) {
    uint64_t random_state = UINT64_C(0x5348524e43531001);
    for (size_t input = 0; input < DRAWN_INPUTS; input++) {
        shrincs_sha256_state state;
        shrincs_block block;
        uint32_t earlier_state[EARLIER_STATE_WORDS];
        shrincs_test_fill_random((unsigned char *)&state, sizeof(state), &random_state);
        shrincs_test_fill_random(block.bytes, sizeof(block.bytes), &random_state);
        memcpy(earlier_state, state.words, sizeof(earlier_state));
        shrincs_compress_block_portable(&state, &block);
        earlier_compress_block(earlier_state, block.bytes);
        CHECK(context, memcmp(state.words, earlier_state, sizeof(earlier_state)) == 0);
    }
}

static void test_neutral_two_blocks_give_what_the_earlier_form_gave(test_context *context) {
    uint64_t random_state = UINT64_C(0x5348524e43531002);
    for (size_t input = 0; input < DRAWN_INPUTS; input++) {
        shrincs_sha256_state states[2];
        shrincs_block blocks[2];
        uint32_t earlier_states[2][EARLIER_STATE_WORDS];
        shrincs_test_fill_random((unsigned char *)states, sizeof(states), &random_state);
        shrincs_test_fill_random((unsigned char *)blocks, sizeof(blocks), &random_state);
        memcpy(earlier_states, states, sizeof(earlier_states));
        shrincs_compress_two_blocks_portable(&states[0], &states[1], &blocks[0], &blocks[1]);
        earlier_compress_two_blocks(earlier_states[0], earlier_states[1], blocks[0].bytes, blocks[1].bytes);
        CHECK(context, memcmp(states, earlier_states, sizeof(earlier_states)) == 0);
    }
}

int main(int argument_count, char **arguments) {
    static const test_case cases[] = {
        TEST_CASE(test_neutral_one_block_gives_what_the_earlier_form_gave),
        TEST_CASE(test_neutral_two_blocks_give_what_the_earlier_form_gave),
    };
    const char *filter = argument_count > 1 ? arguments[1] : NULL;
    return test_run_suite("earlier forms", cases, TEST_CASE_COUNT(cases), filter);
}

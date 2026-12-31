/* Copyright (c) 2026 Mounir R'Quiba. MIT license, see LICENSE. https://bitcoin2050.org */

/*
 * Fuzzes the verifier with libFuzzer, under AddressSanitizer and UndefinedBehaviorSanitizer.
 * Every input is verified on every engine of the build: the engines must give the same status,
 * the same detail and the same compression count, and the sanitizers stop the run on any memory
 * error or undefined behaviour.
 *
 * Input layout (make_seeds.py writes the signatures of the vectors this way): one byte of
 * context length, two bytes of message length (big-endian), the 48-byte public key, the
 * context, the message, then the signature. An input too short for its own lengths is ignored.
 */
#include "../src/shrincs.c"

#include <stdint.h>
#include <stdlib.h>
#include <string.h>

/* Bytes of the input's header: context length (1) and message length (2). */
#define FUZZ_HEADER_BYTES 3u
/* The longest message the target builds (the stateless signature is the longest field). */
#define FUZZ_MAX_MESSAGE_BYTES 4096u

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size);

/* The fields of one input. */
typedef struct fuzz_case {
    unsigned char public_key[SHRINCS_PUBLIC_KEY_BYTES];
    const uint8_t *context;
    size_t context_length;
    const uint8_t *message;
    size_t message_length;
    const uint8_t *signature;
    size_t signature_length;
} fuzz_case;

/* Splits an input into its fields; returns 0 when it is too short for its own lengths. */
static int fuzz_split(fuzz_case *input, const uint8_t *data, size_t size) {
    if (size < FUZZ_HEADER_BYTES + SHRINCS_PUBLIC_KEY_BYTES) {
        return 0;
    }
    input->context_length = data[0];
    input->message_length = (((size_t)data[1] << 8) | data[2]) % FUZZ_MAX_MESSAGE_BYTES;
    memcpy(input->public_key, &data[FUZZ_HEADER_BYTES], SHRINCS_PUBLIC_KEY_BYTES);
    size_t offset = FUZZ_HEADER_BYTES + SHRINCS_PUBLIC_KEY_BYTES;
    if (size - offset < input->context_length + input->message_length) {
        return 0;
    }
    input->context = &data[offset];
    offset += input->context_length;
    input->message = &data[offset];
    offset += input->message_length;
    input->signature = &data[offset];
    input->signature_length = size - offset;
    return 1;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    fuzz_case input;
    if (!fuzz_split(&input, data, size)) {
        return 0;
    }
    shrincs_verified portable_verified;
    shrincs_error_detail portable_detail;
    memset(&portable_verified, 0, sizeof(portable_verified));
    shrincs_status portable_status =
        shrincs_verify(SHRINCS_ENGINE_PORTABLE, input.message, input.message_length, input.signature,
                       input.signature_length, input.context, input.context_length, input.public_key,
                       SHRINCS_PUBLIC_KEY_BYTES, &portable_verified, &portable_detail);
    shrincs_engine fastest = shrincs_engine_fastest();
    if (fastest == SHRINCS_ENGINE_PORTABLE) {
        return 0;
    }
    shrincs_verified fast_verified;
    shrincs_error_detail fast_detail;
    memset(&fast_verified, 0, sizeof(fast_verified));
    shrincs_status fast_status = shrincs_verify(
        fastest, input.message, input.message_length, input.signature, input.signature_length, input.context,
        input.context_length, input.public_key, SHRINCS_PUBLIC_KEY_BYTES, &fast_verified, &fast_detail);
    int engines_agree =
        fast_status == portable_status && memcmp(&fast_detail, &portable_detail, sizeof(fast_detail)) == 0 &&
        fast_verified.kind == portable_verified.kind && fast_verified.leaf_height == portable_verified.leaf_height &&
        fast_verified.compressions == portable_verified.compressions;
    if (!engines_agree) {
        abort();
    }
    return 0;
}

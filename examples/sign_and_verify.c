/* Copyright (c) 2026 Mounir R'Quiba. MIT license, see LICENSE. https://bitcoin2050.org */

/*
 * Make a key, sign a message without state, check the signature, then change one bit of it.
 *
 *   cc -std=c99 -O2 -Iinclude examples/sign_and_verify.c src/shrincs.c -o sign_and_verify
 */
/* rand_s on Windows, for random_bytes.h. */
#define _CRT_RAND_S

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "random_bytes.h"
#include "shrincs.h"

static const unsigned char message[] = "a message to sign";
#define MESSAGE_LENGTH (sizeof(message) - 1u)

/* A key made of 48 random bytes, with 32 short stateful signatures (depth 31) that this example
 * does not use. */
static int make_key(shrincs_engine engine, unsigned char secret_key[SHRINCS_SECRET_KEY_BYTES],
                    unsigned char public_key[SHRINCS_PUBLIC_KEY_BYTES]) {
    unsigned char seed[SHRINCS_SEED_BYTES];
    if (!random_bytes(seed, sizeof(seed))) {
        fprintf(stderr, "the system gave no random bytes\n");
        return 0;
    }
    const unsigned char structure[SHRINCS_STRUCTURE_BYTES] = {SHRINCS_SHAPE_UNBALANCED, 31};
    shrincs_status status = shrincs_generate_keys(engine, seed, structure, secret_key, public_key, NULL, NULL);
    shrincs_wipe(seed, sizeof(seed));
    if (status != SHRINCS_OK) {
        fprintf(stderr, "the key could not be made: status %d\n", (int)status);
        return 0;
    }
    return 1;
}

/* Checks a signature with the public key alone, as anyone can. */
static shrincs_status check(shrincs_engine engine, const unsigned char *signature, size_t signature_length,
                            const unsigned char public_key[SHRINCS_PUBLIC_KEY_BYTES]) {
    return shrincs_verify(engine, message, MESSAGE_LENGTH, signature, signature_length, NULL, 0, public_key,
                          SHRINCS_PUBLIC_KEY_BYTES, NULL, NULL);
}

int main(void) {
    shrincs_engine engine = shrincs_engine_fastest();
    unsigned char secret_key[SHRINCS_SECRET_KEY_BYTES];
    unsigned char public_key[SHRINCS_PUBLIC_KEY_BYTES];
    if (!make_key(engine, secret_key, public_key)) {
        return EXIT_FAILURE;
    }

    unsigned char signature[SHRINCS_SIGNATURE_MAX_BYTES];
    size_t signature_length = 0;
    shrincs_status signed_status =
        shrincs_sign_stateless(engine, message, MESSAGE_LENGTH, NULL, 0, secret_key, sizeof(secret_key), NULL,
                               signature, sizeof(signature), &signature_length, NULL);
    shrincs_wipe(secret_key, sizeof(secret_key));
    if (signed_status != SHRINCS_OK) {
        fprintf(stderr, "the message could not be signed: status %d\n", (int)signed_status);
        return EXIT_FAILURE;
    }
    printf("signed: %zu bytes\n", signature_length);

    if (check(engine, signature, signature_length, public_key) != SHRINCS_OK) {
        fprintf(stderr, "a good signature was refused\n");
        return EXIT_FAILURE;
    }
    printf("checked: the signature is valid\n");

    signature[signature_length - 1u] ^= 1u;
    if (check(engine, signature, signature_length, public_key) != SHRINCS_STATELESS_ROOT_MISMATCH) {
        fprintf(stderr, "a changed signature was not refused as it should be\n");
        return EXIT_FAILURE;
    }
    printf("one bit changed: the signature is refused\n");
    return EXIT_SUCCESS;
}

/* Copyright (c) 2026 Mounir R'Quiba. MIT license, see LICENSE. https://bitcoin2050.org */

/* Checks a signature that is not one, and prints why it is refused. */
#include <shrincs.h>
#include <shrincs_status_text.h>
#include <stdio.h>

int main(void) {
    const unsigned char public_key[SHRINCS_PUBLIC_KEY_BYTES] = {0};
    shrincs_status status =
        shrincs_verify(shrincs_engine_fastest(), NULL, 0, NULL, 0, NULL, 0, public_key, sizeof(public_key), NULL, NULL);
    printf("%s\n", shrincs_status_text(status));
    return status == SHRINCS_MALFORMED_EMPTY ? 0 : 1;
}

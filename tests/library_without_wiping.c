/* Copyright (c) 2026 Mounir R'Quiba. MIT license, see LICENSE. https://bitcoin2050.org */

/*
 * The library with wiping and scrubbing functions that do nothing: the control of test_wiping.c. It takes the
 * place of src/wipe.h by defining its include guard first, so that the library itself holds no
 * way to switch its wiping off.
 */
#include <stddef.h>

#include "../include/shrincs.h"

#define SHRINCS_WIPE_H

static void shrincs_wipe_bytes(void *secret, size_t length_bytes) {
    (void)secret;
    (void)length_bytes;
}

#define SHRINCS_STACK_SCRUB_BYTES (46u * 1024u)

typedef shrincs_status (*shrincs_secret_work)(void *call);

static void shrincs_clear_registers(void) {
}

static shrincs_status shrincs_run_and_scrub(shrincs_secret_work work, void *call) {
    return work(call);
}

/* Without optimisation, the compiler of Microsoft fills the frame of each function as it starts, over what the one before
 * it left there. */
#ifdef _MSC_VER
#pragma runtime_checks("", off)
#endif

#include "../src/shrincs.c"

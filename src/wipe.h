/* Copyright (c) 2026 Mounir R'Quiba. MIT license, see LICENSE. https://bitcoin2050.org */

/*
 * Overwriting secrets once they are no longer needed.
 *
 * A plain memset on memory that is never read again is a dead store, which an optimising
 * compiler may remove. Calling memset through a volatile function pointer forces the
 * call: the compiler cannot know which function the pointer holds when the call runs.
 * This is standard C99, with no extension and no platform function (explicit_bzero and
 * memset_s are not available everywhere).
 *
 * What it does not reach: copies the compiler leaves in registers or spills to the stack. For
 * those, a public function that handles a secret does so in a function of its own, then scrubs the
 * stack that one used and zeroes the registers (shrincs_run_and_scrub). C does not say where frames
 * go, so the scrub is a measured practice, not a guarantee: tests/test_wiping.c searches the stack
 * after each of these functions, at five optimisation levels.
 */
#ifndef SHRINCS_WIPE_H
#define SHRINCS_WIPE_H

#include <stddef.h>
#include <string.h>

#include "../include/shrincs.h"
#include "registers.h"

typedef void *(*shrincs_memset_function)(void *destination, int fill_byte, size_t length_bytes);

/* The volatile pointer the wipes call through. */
static shrincs_memset_function const volatile shrincs_memset_through_volatile = memset;

/* Zeroes `length_bytes` bytes at `secret`, in a way the optimiser keeps. */
static void shrincs_wipe_bytes(void *secret, size_t length_bytes) {
    shrincs_memset_through_volatile(secret, 0, length_bytes);
}

/* Bytes of stack the scrub overwrites. tests/test_wiping.c checks that 8 KiB are left beyond the
 * deepest signing function: on AArch64 with Clang it reaches 36,804 bytes. Any thread that signs needs
 * more than this: SHRINCS_STACK_BYTES in the header. */
#define SHRINCS_STACK_SCRUB_BYTES (44u * 1024u)

/* Zeroes an array as large as the scrub, which sits where the frames of the functions the caller
 * called were. */
static void shrincs_scrub_stack_area(void) {
    unsigned char area[SHRINCS_STACK_SCRUB_BYTES];
    shrincs_wipe_bytes(area, sizeof(area));
}

typedef void (*shrincs_scrub_function)(void);

/* Called through a volatile pointer, so that it is never inlined into its caller: its frame must
 * start below the caller's, where the frames of the earlier calls were. */
static shrincs_scrub_function const volatile shrincs_scrub_through_volatile = shrincs_scrub_stack_area;

/* Work on a secret. `call` holds what a public function received. */
typedef shrincs_status (*shrincs_secret_work)(void *call);

/* Runs the work, then overwrites the stack it used and zeroes the registers. The work goes through a
 * volatile pointer: the compiler cannot merge it into the public function, whose own frame, where it
 * would then spill words of the key, is above what the scrub reaches. */
static shrincs_status shrincs_run_and_scrub(shrincs_secret_work work, void *call) {
    shrincs_secret_work const volatile never_inlined = work;
    shrincs_status status = never_inlined(call);
    shrincs_scrub_through_volatile();
    shrincs_clear_registers();
    return status;
}

#endif

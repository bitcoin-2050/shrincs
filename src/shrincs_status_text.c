/* Copyright (c) 2026 Mounir R'Quiba. MIT license, see LICENSE. https://bitcoin2050.org */

/* Each status of include/shrincs.h in words. src/shrincs.c does not need this file. */
#include "../include/shrincs_status_text.h"

#include <stddef.h>

/* A size of the header, as a piece of text. */
#define DIGITS_OF(number) #number
#define TEXT_OF_SIZE(size) DIGITS_OF(size)

/* The place of a text is the number of its status. The numbers that no status has hold NULL. */
static const char *const status_texts[] = {
    [SHRINCS_OK] = "no error",
    [SHRINCS_MESSAGE_TOO_LONG] = "the message is too long",
    [SHRINCS_CONTEXT_TOO_LONG] = "a context has 255 bytes at most",
    [SHRINCS_PUBLIC_KEY_LENGTH] = "a public key has " TEXT_OF_SIZE(SHRINCS_PUBLIC_KEY_BYTES) " bytes",
    [SHRINCS_SECRET_KEY_LENGTH] = "a secret key has " TEXT_OF_SIZE(SHRINCS_SECRET_KEY_BYTES) " bytes",
    [SHRINCS_INVALID_FXMSS_STRUCTURE] = "no tree has this shape and this depth",
    [SHRINCS_BUFFER_TOO_SMALL] =
        "the buffer of the signature has less than " TEXT_OF_SIZE(SHRINCS_SIGNATURE_MAX_BYTES) " bytes",
    [SHRINCS_ENGINE_UNAVAILABLE] = "this build does not have the engine asked for",
    [SHRINCS_INCONSISTENT_SECRET_KEY] =
        "the secret key does not lead to its own root: it has changed, or the computation went wrong",
    [SHRINCS_COMPUTATION_FAULT] =
        "the signature did not come out the same twice, or does not fit the trees that were kept",

    [SHRINCS_MALFORMED_EMPTY] = "the signature is empty",
    [SHRINCS_MALFORMED_STATELESS_LENGTH] =
        "a stateless signature has " TEXT_OF_SIZE(SHRINCS_SIGNATURE_MAX_BYTES) " bytes",
    [SHRINCS_MALFORMED_STATEFUL_LENGTH_OUT_OF_RANGE] = "a stateful signature has 548 to 4615 bytes",
    [SHRINCS_MALFORMED_LEAF_INDEX_OUT_OF_RANGE] = "the signature names a leaf that does not exist at its depth",
    [SHRINCS_MALFORMED_STATEFUL_LENGTH_MISMATCH] = "the signature is not as long as its first byte says",

    [SHRINCS_WOTS_C_COUNTER_REJECTED] =
        "this is not a signature of this message, in this context, by this key: its counter is wrong",
    [SHRINCS_STATEFUL_ROOT_MISMATCH] =
        "this is not a signature of this message, in this context, by this key: it leads to another stateful root",
    [SHRINCS_STATELESS_ROOT_MISMATCH] =
        "this is not a signature of this message, in this context, by this key: it leads to another stateless root",

    [SHRINCS_RESERVATION_FOR_ANOTHER_KEY] = "the reservation was made for another key",
    [SHRINCS_RESERVATION_ALREADY_USED] = "the reservation has signed already",
    [SHRINCS_STATEFUL_BUDGET_SPENT] = "the key has no stateful signature with this number: sign without state",
    [SHRINCS_WOTS_C_GRIND_EXHAUSTED] = "no counter gives the constant sum for this message",

    [SHRINCS_STATE_CORRUPT] = "the state record is damaged",
    [SHRINCS_STATE_ANOTHER_KEY] = "the state record belongs to another key",
    [SHRINCS_STATE_EXHAUSTED] = "every stateful signature of the key is used: sign without state",

    [SHRINCS_KEPT_TREES_LENGTH] = "the kept trees do not have the length that the structure of the key gives",
    [SHRINCS_KEPT_TREES_OF_ANOTHER_KEY] = "the kept trees belong to another key, or have changed",
    [SHRINCS_JOB_NOT_RUN] = "a job that was given to other threads has not run",
};

const char *shrincs_status_text(shrincs_status status) {
    /* A negative number becomes a large one, past the end of the table too. */
    size_t place = (size_t)status;
    if (place >= sizeof(status_texts) / sizeof(status_texts[0]) || status_texts[place] == NULL) {
        return "unknown status";
    }
    return status_texts[place];
}

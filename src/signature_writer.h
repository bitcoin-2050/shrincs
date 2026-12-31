/* Copyright (c) 2026 Mounir R'Quiba. MIT license, see LICENSE. https://bitcoin2050.org */

/*
 * A signature being written, field after field, into the caller's buffer, or computed a second time and
 * compared with the one that is there.
 */
#ifndef SHRINCS_SIGNATURE_WRITER_H
#define SHRINCS_SIGNATURE_WRITER_H

#include <stddef.h>
#include <string.h>

/* What is done with the fields. */
typedef enum shrincs_writer_mode {
    SHRINCS_WRITES_FIELDS,
    SHRINCS_COMPARES_FIELDS
} shrincs_writer_mode;

/* A signature in the caller's buffer, which holds the longest signature. */
typedef struct shrincs_signature_writer {
    unsigned char *bytes;
    size_t length_bytes;
    shrincs_writer_mode mode;
    /* Whether a field compared was not the one in the buffer. */
    int has_difference;
} shrincs_signature_writer;

static shrincs_signature_writer shrincs_writer_on(unsigned char *bytes, shrincs_writer_mode mode) {
    shrincs_signature_writer writer = {.bytes = bytes, .length_bytes = 0, .mode = mode, .has_difference = 0};
    return writer;
}

/* Appends `length` bytes, or compares them. Every caller goes through one signature's fields, whose
 * sum is at most the stateless size the buffer was checked to hold. */
static void shrincs_writer_append(shrincs_signature_writer *writer, const unsigned char *bytes, size_t length) {
    unsigned char *field = &writer->bytes[writer->length_bytes];
    if (writer->mode == SHRINCS_WRITES_FIELDS) {
        memcpy(field, bytes, length);
    } else if (memcmp(field, bytes, length) != 0) {
        writer->has_difference = 1;
    }
    writer->length_bytes += length;
}

#endif

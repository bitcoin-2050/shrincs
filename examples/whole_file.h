/* Copyright (c) 2026 Mounir R'Quiba. MIT license, see LICENSE. https://bitcoin2050.org */

/*
 * A whole file in memory, for the examples. A message is signed in one piece: the file must fit in memory.
 */
#ifndef EXAMPLES_WHOLE_FILE_H
#define EXAMPLES_WHOLE_FILE_H

#include <errno.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>

/* The room of the first reading, in bytes. It doubles as long as the file fills it. */
#define FIRST_ROOM_BYTES 65536u

/* What a file holds. `bytes` is NULL when it could not be read, and is yours to free. */
typedef struct whole_file {
    unsigned char *bytes;
    size_t length;
} whole_file;

/* Doubles the room. When there is no memory for it, the bytes are freed and become NULL. */
static void double_room(whole_file *content, size_t *room) {
    unsigned char *larger = *room <= SIZE_MAX / 2u ? realloc(content->bytes, *room * 2u) : NULL;
    if (larger == NULL) {
        free(content->bytes);
    }
    content->bytes = larger;
    *room *= 2u;
}

/* Reads until the end of the file. */
static whole_file read_until_the_end(FILE *file) {
    size_t room = FIRST_ROOM_BYTES;
    whole_file content = {malloc(room), 0};
    while (content.bytes != NULL) {
        content.length += fread(&content.bytes[content.length], 1u, room - content.length, file);
        if (content.length < room) {
            break;
        }
        double_room(&content, &room);
    }
    if (ferror(file)) {
        free(content.bytes);
        content.bytes = NULL;
    }
    return content;
}

/* Reads a whole file, or says why it cannot. */
static whole_file read_whole_file(const char *path) {
    whole_file content = {NULL, 0};
    FILE *file = fopen(path, "rb");
    if (file == NULL) {
        int reason = errno;
        fputs("cannot open ", stderr);
        errno = reason;
        perror(path);
        return content;
    }
    content = read_until_the_end(file);
    fclose(file);
    if (content.bytes == NULL) {
        fprintf(stderr, "cannot read %s\n", path);
    }
    return content;
}

#endif

/* Copyright (c) 2026 Mounir R'Quiba. MIT license, see LICENSE. https://bitcoin2050.org */

/*
 * Random bytes from the operating system, for the examples. The library never draws any: the
 * seed of a key must come from a generator like this one, never from rand() or a clock.
 */
#ifndef EXAMPLES_RANDOM_BYTES_H
#define EXAMPLES_RANDOM_BYTES_H

#ifdef _WIN32
/* rand_s, the system's generator, is declared only on request, made before stdlib.h is read. */
#if defined(_INC_STDLIB) && !defined(_CRT_RAND_S)
#error "write #define _CRT_RAND_S above the first #include of this program"
#endif
#define _CRT_RAND_S
#endif

#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>

/* Fills `bytes`; returns 1, or 0 when the system gave no randomness. */
static int random_bytes(unsigned char *bytes, size_t length) {
#ifdef _WIN32
    for (size_t i = 0; i < length; i++) {
        unsigned int drawn = 0;
        if (rand_s(&drawn) != 0) {
            return 0;
        }
        bytes[i] = (unsigned char)(drawn & 0xffu);
    }
    return 1;
#else
    FILE *generator = fopen("/dev/urandom", "rb");
    if (generator == NULL) {
        return 0;
    }
    /* Without this, the C library would keep random bytes it read ahead in its own buffer. */
    int is_unbuffered = setvbuf(generator, NULL, _IONBF, 0) == 0;
    size_t read_length = is_unbuffered ? fread(bytes, 1u, length, generator) : 0u;
    fclose(generator);
    return read_length == length;
#endif
}

#endif

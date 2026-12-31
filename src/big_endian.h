/* Copyright (c) 2026 Mounir R'Quiba. MIT license, see LICENSE. https://bitcoin2050.org */

/*
 * Numbers written most significant byte first, as SHA-256 (FIPS 180-4, section 3.1) and the addresses of
 * BIP 363 ("ADRS") want them.
 */
#ifndef SHRINCS_BIG_ENDIAN_H
#define SHRINCS_BIG_ENDIAN_H

#include <stdint.h>

static void shrincs_write_be32(unsigned char bytes[4], uint32_t value) {
    bytes[0] = (unsigned char)(value >> 24);
    bytes[1] = (unsigned char)(value >> 16);
    bytes[2] = (unsigned char)(value >> 8);
    bytes[3] = (unsigned char)value;
}

static void shrincs_write_be64(unsigned char bytes[8], uint64_t value) {
    for (unsigned i = 0; i < 8u; i++) {
        bytes[i] = (unsigned char)(value >> (8u * (7u - i)));
    }
}

#endif

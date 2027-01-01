/* Copyright (c) 2026 Mounir R'Quiba. MIT license, see LICENSE. https://bitcoin2050.org */

/*
 * Hexadecimal text and small text files, for the tests and the comparison program, never for the
 * library. Fixed buffers given by the caller, no allocation. A field written "-" is the empty
 * byte string, as in the vector files.
 */
#ifndef TEST_HEX_H
#define TEST_HEX_H

#include <stddef.h>
#include <stdio.h>
#include <string.h>

/* The marker of an empty field. */
#define HEX_EMPTY_FIELD "-"

/* The value of one hexadecimal digit, or -1. */
static int hex_digit_value(char digit) {
    if (digit >= '0' && digit <= '9') {
        return digit - '0';
    }
    if (digit >= 'a' && digit <= 'f') {
        return digit - 'a' + 10;
    }
    if (digit >= 'A' && digit <= 'F') {
        return digit - 'A' + 10;
    }
    return -1;
}

/* Decodes `text_length` hexadecimal characters into `bytes` (capacity `capacity`); "-" is
 * the empty string. Returns 1 and the byte length, or 0 for an odd length, a bad digit or
 * a value longer than the capacity. */
static int hex_decode(unsigned char *bytes, size_t capacity, size_t *length, const char *text, size_t text_length) {
    if (text_length == 1u && text[0] == '-') {
        *length = 0;
        return 1;
    }
    if (text_length % 2u != 0 || text_length / 2u > capacity) {
        return 0;
    }
    for (size_t i = 0; i < text_length / 2u; i++) {
        int high = hex_digit_value(text[2u * i]);
        int low = hex_digit_value(text[2u * i + 1u]);
        if (high < 0 || low < 0) {
            return 0;
        }
        bytes[i] = (unsigned char)(high * 16 + low);
    }
    *length = text_length / 2u;
    return 1;
}

/* Decodes a zero-terminated hexadecimal string. */
static int hex_decode_string(unsigned char *bytes, size_t capacity, size_t *length, const char *text) {
    return hex_decode(bytes, capacity, length, text, strlen(text));
}

/* Writes `length` bytes as lowercase hexadecimal to `stream`, or "-" when empty. */
static void hex_write(FILE *stream, const unsigned char *bytes, size_t length) {
    static const char digits[] = "0123456789abcdef";
    if (length == 0) {
        fputs(HEX_EMPTY_FIELD, stream);
        return;
    }
    for (size_t i = 0; i < length; i++) {
        fputc(digits[bytes[i] >> 4], stream);
        fputc(digits[bytes[i] & 0x0fu], stream);
    }
}

/* Turns each CR LF into LF: on Windows, Git may write the lines of a text file with both. */
static void keep_line_feeds_only(char *text) {
    char *kept = text;
    for (const char *cursor = text; *cursor != '\0'; cursor++) {
        if (cursor[0] != '\r' || cursor[1] != '\n') {
            *kept = *cursor;
            kept++;
        }
    }
    *kept = '\0';
}

/* Reads a whole file into `buffer` (capacity `capacity`), zero-terminated, its lines ended by LF.
 * Returns 1, or 0 when the file cannot be read or does not fit. */
static int read_text_file(char *buffer, size_t capacity, const char *path) {
    FILE *file = fopen(path, "rb");
    if (file == NULL) {
        return 0;
    }
    size_t length = fread(buffer, 1u, capacity - 1u, file);
    int is_complete = feof(file) != 0 && ferror(file) == 0;
    fclose(file);
    if (!is_complete) {
        return 0;
    }
    buffer[length] = '\0';
    keep_line_feeds_only(buffer);
    return 1;
}

#endif

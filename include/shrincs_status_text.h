/* Copyright (c) 2026 Mounir R'Quiba. MIT license, see LICENSE. https://bitcoin2050.org */

/*
 * The answers of the library in words, to print or to log. Add src/shrincs_status_text.c to your program; nothing
 * else needs it.
 */
#ifndef BITCOIN2050_SHRINCS_STATUS_TEXT_H
#define BITCOIN2050_SHRINCS_STATUS_TEXT_H

#include "shrincs.h"

#ifdef __cplusplus
extern "C" {
#endif

/* What an answer says, in one line of plain English without a full stop: "a secret key has 82 bytes". The text is
 * a constant of the program: never free it. It names no value of the refusal: those are in shrincs_error_detail.
 * A number that is no status gives a text too, never NULL. */
const char *shrincs_status_text(shrincs_status status);

#ifdef __cplusplus
}
#endif

#endif

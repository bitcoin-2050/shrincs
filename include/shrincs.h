/* Copyright (c) 2026 Mounir R'Quiba. MIT license, see LICENSE. https://bitcoin2050.org */

/*
 * SHRINCS, the hash-based signatures of BIP 363, version 0.2.0 (SHRINCS/shrincs-bip@dfc4508).
 *
 * A key signs in two ways. A stateful signature is short, but each one uses up a leaf of the
 * key: signing two messages with the same leaf lets anyone forge. A stateless signature is
 * 5,777 bytes and needs no memory of what was signed before.
 *
 * TO SIGN WITH A STATE, IN THIS ORDER:
 *   1. shrincs_state_reserve() writes the next counter into your 96-byte record;
 *   2. YOU store that record so that it survives a crash: write a new file, flush it, rename it
 *      over the old one, flush the directory. If any of these fails, do not sign;
 *   3. shrincs_sign_stateful() signs with the reservation.
 * A crash after step 1 then loses a leaf and never uses one twice. Never restore a record from a
 * backup, never copy it to a second machine, and let one thread at a time reserve from it. If you
 * are not sure of a record, sign without state. The record shows damage, not forgery: whoever can
 * write your file can write an older counter with a right checksum. Protect it like the key.
 *
 * What holds for every function:
 * - nothing is allocated, no file is read or written, no global variable is kept: every buffer
 *   is yours, and calls on different buffers can run in different threads;
 * - the answer is SHRINCS_OK or the reason of the refusal, whose values go into `detail` (which
 *   may be NULL). After a refusal, only `detail` and `signature_length` (set to 0) are written,
 *   unless a comment says otherwise;
 * - a message or a context may be NULL when its length is 0. No other pointer may be NULL unless
 *   a comment says so. A context has at most 255 bytes;
 * - signing is written so that its time does not depend on the secret key;
 * - every function that reads the secret key erases its copies of it, and overwrites the 46 KiB of
 *   stack below it before it returns: give SHRINCS_STACK_BYTES to the thread that calls them. Built by
 *   GCC or Clang for AArch64 or x86-64, it also zeroes the registers it worked in, and so does
 *   shrincs_wipe, with which you erase your own buffers. The copies your program makes, and memory
 *   the system writes to swap, are out of reach of any library.
 */
#ifndef BITCOIN2050_SHRINCS_H
#define BITCOIN2050_SHRINCS_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* The version of this library. */
#define SHRINCS_VERSION_MAJOR 1
#define SHRINCS_VERSION_MINOR 0
#define SHRINCS_VERSION_PATCH 1

/* Sizes in bytes. */
#define SHRINCS_PUBLIC_KEY_BYTES 48
#define SHRINCS_SECRET_KEY_BYTES 82
/* What a key is made from: 48 bytes of the operating system's random generator. The BIP also allows
 * a seed derived from a secret key with a KDF or a PRF, when nobody without that secret can tell it
 * from random bytes. */
#define SHRINCS_SEED_BYTES 48
/* The shape and the depth of the tree of stateful signatures. */
#define SHRINCS_STRUCTURE_BYTES 2
#define SHRINCS_OPTIONAL_RANDOMNESS_BYTES 16
/* The longest signature, a stateless one. A stateful one has 548 to 4,615 bytes. */
#define SHRINCS_SIGNATURE_MAX_BYTES 5777
#define SHRINCS_STATE_RECORD_BYTES 96

/* The stack of a thread that makes keys, signs or runs jobs, when you choose it: 64 KiB. The library goes 47 KiB
 * deep. The rest is for what is there before it: your own functions, and on Linux what the C library keeps in the
 * stack that you asked for, the thread-local variables of the program among it. A system can ask for more, 128 KiB for
 * Linux on 64-bit ARM: take the larger of this and PTHREAD_STACK_MIN. */
#ifndef _WIN32
#define SHRINCS_STACK_BYTES 65536
/* The same for a thread that calls the library and runs some of its jobs itself: 80 KiB. */
#define SHRINCS_STACK_WITH_JOBS_BYTES 81920
#else
/* Windows counts by 64 KiB and keeps 12 KiB of each stack for its guard: 64 KiB would leave too little to your
 * own functions. */
#define SHRINCS_STACK_BYTES 131072
#define SHRINCS_STACK_WITH_JOBS_BYTES 131072
#endif

/* The first byte of a structure. The second is the depth. */
/* Depth 1 to 255, depth + 1 signatures; the first ones are the shortest. */
#define SHRINCS_SHAPE_UNBALANCED 0
/* Depth 1 to 32, 2^depth signatures, all of the same size. Making the key, and each stateful
 * signature, cost about 522 * 2^depth SHA-256 compressions. */
#define SHRINCS_SHAPE_BALANCED 1

/* The answer of a function, and the fields of the detail it fills. */
typedef enum shrincs_status {
    SHRINCS_OK = 0,
    /* A message of more than 2^61 - 384 bytes: length_bytes. */
    SHRINCS_MESSAGE_TOO_LONG = 1,
    /* A context of more than 255 bytes: length_bytes. */
    SHRINCS_CONTEXT_TOO_LONG = 2,
    /* A public key that is not 48 bytes long: length_bytes. */
    SHRINCS_PUBLIC_KEY_LENGTH = 3,
    /* A secret key that is not 82 bytes long: length_bytes. */
    SHRINCS_SECRET_KEY_LENGTH = 4,
    /* An unknown shape, or a depth the shape does not allow: shape_byte, depth. */
    SHRINCS_INVALID_FXMSS_STRUCTURE = 5,
    /* A signature buffer of less than SHRINCS_SIGNATURE_MAX_BYTES. */
    SHRINCS_BUFFER_TOO_SMALL = 6,
    /* This build does not have the engine asked for. */
    SHRINCS_ENGINE_UNAVAILABLE = 7,
    /* The secret key is not the one its own seed and structure give: a root does not match. */
    SHRINCS_INCONSISTENT_SECRET_KEY = 8,
    /* A signature without state, computed twice, did not come out the same, or the trees that you kept did not lead
     * to the root of the key: nothing of it is given. */
    SHRINCS_COMPUTATION_FAULT = 9,

    /* Signatures that cannot be read. */
    SHRINCS_MALFORMED_EMPTY = 10,
    /* length_bytes. */
    SHRINCS_MALFORMED_STATELESS_LENGTH = 11,
    /* length_bytes. */
    SHRINCS_MALFORMED_STATEFUL_LENGTH_OUT_OF_RANGE = 12,
    /* leaf_depth, leaf_index. */
    SHRINCS_MALFORMED_LEAF_INDEX_OUT_OF_RANGE = 13,
    /* length_bytes, expected_length_bytes. */
    SHRINCS_MALFORMED_STATEFUL_LENGTH_MISMATCH = 14,

    /* Signatures that can be read and are not valid. */
    /* The WOTS+C counter does not give the constant sum: counter. */
    SHRINCS_WOTS_C_COUNTER_REJECTED = 20,
    SHRINCS_STATEFUL_ROOT_MISMATCH = 21,
    SHRINCS_STATELESS_ROOT_MISMATCH = 22,

    /* Refusals of stateful signing. */
    /* The reservation comes from the record of another key. */
    SHRINCS_RESERVATION_FOR_ANOTHER_KEY = 30,
    /* The reservation has already signed. */
    SHRINCS_RESERVATION_ALREADY_USED = 31,
    /* The reserved counter is past the last leaf: counter. */
    SHRINCS_STATEFUL_BUDGET_SPENT = 32,
    /* No WOTS+C counter fits this message; the BIP shows that this does not happen in practice.
     * The reservation is spent. */
    SHRINCS_WOTS_C_GRIND_EXHAUSTED = 33,

    /* Refusals of a state record, which is left as it was. */
    SHRINCS_STATE_CORRUPT = 40,
    SHRINCS_STATE_ANOTHER_KEY = 41,
    /* Every stateful signature of the key is used: budget. */
    SHRINCS_STATE_EXHAUSTED = 42,

    /* Refusals of the help that you give (shrincs_help). */
    /* The kept trees do not have the length that shrincs_kept_trees_bytes() gives for the structure of the key, or
     * it gives 0: length_bytes, expected_length_bytes. */
    SHRINCS_KEPT_TREES_LENGTH = 50,
    /* The kept trees do not end with the roots of the key. */
    SHRINCS_KEPT_TREES_OF_ANOTHER_KEY = 51,
    /* `run_jobs` returned, and one of the jobs had not run. A reservation is then spent. */
    SHRINCS_JOB_NOT_RUN = 52
} shrincs_status;

/* The values of a refusal. The fields its status does not name are 0. */
typedef struct shrincs_error_detail {
    uint64_t length_bytes;
    uint64_t expected_length_bytes;
    uint64_t counter;
    uint64_t budget;
    uint32_t leaf_index;
    uint8_t leaf_depth;
    uint8_t shape_byte;
    uint8_t depth;
} shrincs_error_detail;

/* What computes SHA-256. It changes the speed and nothing else. */
typedef enum shrincs_engine {
    /* Plain C, everywhere. */
    SHRINCS_ENGINE_PORTABLE = 0,
    /* The SHA-2 instructions of ARMv8, in a build with SHRINCS_ARM_SHA2=1. Give it only when
     * shrincs_engine_fastest() answered it: a processor without these instructions would stop the
     * program. */
    SHRINCS_ENGINE_ARM_SHA2 = 1,
    /* The SHA instructions of x86-64 (SHA-NI), in a build with SHRINCS_X86_SHA_NI=1. The same
     * condition holds. */
    SHRINCS_ENGINE_X86_SHA_NI = 2,
    /* Eight hashes at once on the AVX2 instructions of x86-64, for the processors that lack those above, in a
     * build with SHRINCS_X86_AVX2=1. The same condition holds. */
    SHRINCS_ENGINE_X86_AVX2 = 3
} shrincs_engine;

/* The fastest engine of this build on this processor. It asks the operating system or the processor:
 * call it once and keep the answer. */
shrincs_engine shrincs_engine_fastest(void);

/* Help that you may give to the functions whose names end with _with_help. It changes the time that they take and
 * nothing else: the keys and the signatures are the same bytes. Every part of it is optional, and a structure of
 * zeros, like NULL, gives none. */
typedef struct shrincs_help {
    /* The trees that shrincs_keep_trees() computed for this key: a signature reads there what it would compute.
     * They need no secrecy, and no trust either: a signature is given only after a climb to the root of the key, so
     * that a changed node costs a stateful signature its leaf, and never gives a wrong signature. */
    const unsigned char *kept_trees;
    size_t kept_trees_length;
    /* Runs job(job_context, 0) to job(job_context, job_count - 1), each once, in any order and on any threads, and
     * returns when all of them have ended. The library starts no thread of its own: without this function, the jobs
     * run one after the other on the thread that calls. A function that signs without state calls it twice.
     *
     * A job reads the secret key. Before it returns, it erases its copies, the stack that it used and the registers,
     * as the other functions do: give SHRINCS_STACK_BYTES to each thread that runs jobs, and
     * SHRINCS_STACK_WITH_JOBS_BYTES to the one that calls the library when it runs some of them itself. */
    void (*run_jobs)(void *run_context, size_t job_count, void (*job)(void *job_context, size_t number),
                     void *job_context);
    void *run_context;
} shrincs_help;

/* Makes the secret and public keys of a seed and a structure. `compressions` (may be NULL)
 * receives the number of SHA-256 compressions. */
shrincs_status shrincs_generate_keys(shrincs_engine engine, const unsigned char seed[SHRINCS_SEED_BYTES],
                                     const unsigned char structure[SHRINCS_STRUCTURE_BYTES],
                                     unsigned char secret_key[SHRINCS_SECRET_KEY_BYTES],
                                     unsigned char public_key[SHRINCS_PUBLIC_KEY_BYTES], uint64_t *compressions,
                                     shrincs_error_detail *detail);

/* The same with help, which may be NULL. Only `run_jobs` serves here. */
shrincs_status shrincs_generate_keys_with_help(shrincs_engine engine, const unsigned char seed[SHRINCS_SEED_BYTES],
                                               const unsigned char structure[SHRINCS_STRUCTURE_BYTES],
                                               const shrincs_help *help,
                                               unsigned char secret_key[SHRINCS_SECRET_KEY_BYTES],
                                               unsigned char public_key[SHRINCS_PUBLIC_KEY_BYTES],
                                               uint64_t *compressions, shrincs_error_detail *detail);

/* The public key a secret key holds. */
shrincs_status shrincs_public_key_from_secret_key(const unsigned char *secret_key, size_t secret_key_length,
                                                  unsigned char public_key[SHRINCS_PUBLIC_KEY_BYTES],
                                                  shrincs_error_detail *detail);

/* Makes the key again from its own seed and compares: `is_consistent` receives 1 or 0. The BIP
 * requires this check on every key you import. It costs as much as making the key. It sees any change
 * but one: no root depends on bytes 16 to 31, the secret that signatures draw their randomness from, so
 * a change there gives 1. The public key is then the same, and the leaves used are still used.
 *
 * The key itself says how much work that is: for one that comes from a file or from somebody, take
 * shrincs_secret_key_is_consistent_with(). */
shrincs_status shrincs_secret_key_is_consistent(shrincs_engine engine, const unsigned char *secret_key,
                                                size_t secret_key_length, int *is_consistent,
                                                shrincs_error_detail *detail);

/* The same for a key that must have this structure, as those of your program have. With another one,
 * `is_consistent` receives 0 at once. One bit changed in a file makes a balanced tree of depth 26 out of
 * one of depth 10: its 67 million leaves would take minutes, and those of depth 32 hours. `structure`
 * may be NULL, for any structure. */
shrincs_status shrincs_secret_key_is_consistent_with(shrincs_engine engine,
                                                     const unsigned char structure[SHRINCS_STRUCTURE_BYTES],
                                                     const unsigned char *secret_key, size_t secret_key_length,
                                                     int *is_consistent, shrincs_error_detail *detail);

/* The bytes that the trees of a key of this structure take: 24,560 for an unbalanced tree of depth 255. It is 0 for a
 * structure whose trees are not kept: one that no key has, or a balanced tree deeper than 16 (2 MiB). */
size_t shrincs_kept_trees_bytes(const unsigned char structure[SHRINCS_STRUCTURE_BYTES]);

/* Computes the trees of a key into `trees`, for the signatures to come: a stateful one then costs microseconds
 * instead of a whole tree. `trees_length` is what shrincs_kept_trees_bytes() gives. Only `run_jobs` serves in `help`,
 * which may be NULL.
 *
 * It costs as much as making the key, and checks it as shrincs_secret_key_is_consistent() does: with a root that is
 * not the one the key holds, it answers SHRINCS_INCONSISTENT_SECRET_KEY and leaves zeros in `trees`. */
shrincs_status shrincs_keep_trees(shrincs_engine engine, const unsigned char *secret_key, size_t secret_key_length,
                                  const shrincs_help *help, unsigned char *trees, size_t trees_length,
                                  shrincs_error_detail *detail);

/* Signs without state. The signature is good for the public key that this secret key holds.
 * `optional_randomness` is NULL, and the same message then gives the same signature, or 16 random bytes,
 * which make side-channel attacks harder.
 *
 * It computes the signature twice, from the key and the message in your memory, and answers
 * SHRINCS_COMPUTATION_FAULT if the two differ, or SHRINCS_INCONSISTENT_SECRET_KEY if they are the same and
 * do not lead to the stateless root of the key, which has then changed. Either way it leaves zeros in
 * `signature`. A computation that goes wrong once, by accident or
 * because someone disturbs the processor, can make a key inside the signature sign two values, and that
 * can be enough to forge; such a signature still verifies (BIP 363, "Computation Faults"). So the
 * buffer of the signature must not overlap those of the message, the context and the key. */
shrincs_status shrincs_sign_stateless(shrincs_engine engine, const unsigned char *message, size_t message_length,
                                      const unsigned char *context, size_t context_length,
                                      const unsigned char *secret_key, size_t secret_key_length,
                                      const unsigned char *optional_randomness, unsigned char *signature,
                                      size_t signature_capacity, size_t *signature_length,
                                      shrincs_error_detail *detail);

/* The same with help, which may be NULL. When a job of the second computation has not run, `signature` is left with
 * zeros too. */
shrincs_status shrincs_sign_stateless_with_help(shrincs_engine engine, const unsigned char *message,
                                                size_t message_length, const unsigned char *context,
                                                size_t context_length, const unsigned char *secret_key,
                                                size_t secret_key_length, const unsigned char *optional_randomness,
                                                const shrincs_help *help, unsigned char *signature,
                                                size_t signature_capacity, size_t *signature_length,
                                                shrincs_error_detail *detail);

/* The right to make one stateful signature. Only shrincs_state_reserve() makes one: never copy it,
 * never fill it yourself. A signature spends the reservation at the address that it was given, and the
 * library remembers nothing else: a copy made before would sign a second message with the same leaf, and
 * anyone could then forge.
 *
 * A program in another language gives it SHRINCS_RESERVATION_BYTES bytes, at an address that is a multiple
 * of SHRINCS_RESERVATION_ALIGNMENT. */
typedef struct shrincs_reservation {
    uint64_t counter;
    unsigned char public_key[SHRINCS_PUBLIC_KEY_BYTES];
} shrincs_reservation;
#define SHRINCS_RESERVATION_BYTES 56
#define SHRINCS_RESERVATION_ALIGNMENT 8

/* The state record of a key that has never signed. Create it once, with the key, and store it
 * before the first signature: a second record for the same key would use its leaves again.
 *
 * It checks the key first, as shrincs_secret_key_is_consistent() does and at the same cost, and
 * answers SHRINCS_INCONSISTENT_SECRET_KEY if a root does not match: a key with a changed root would
 * get a new record, and sign again with the leaves the true key has used. */
shrincs_status shrincs_state_record_create(shrincs_engine engine, const unsigned char *secret_key,
                                           size_t secret_key_length, unsigned char record[SHRINCS_STATE_RECORD_BYTES],
                                           shrincs_error_detail *detail);

/* Checks the record, moves its counter forward and gives the reservation of the old one. Store
 * the record before you sign: see the top of this file. */
shrincs_status shrincs_state_reserve(unsigned char record[SHRINCS_STATE_RECORD_BYTES], const unsigned char *secret_key,
                                     size_t secret_key_length, shrincs_reservation *reservation,
                                     shrincs_error_detail *detail);

/* Signs with a reservation, and spends it: a second signature with the same one is refused, but not with
 * a copy made before, which nothing here can see. A refusal of the inputs (lengths, key, buffer) leaves the
 * reservation usable. After any other one it is spent, and its leaf is lost: reserve the next one. The
 * signature is good for the public key that this secret key holds.
 *
 * Before it gives the signature, it verifies it, as shrincs_verify() does for anyone: with your message, read
 * again, and the public key of the reservation. If it is refused, because the key has changed or the
 * computation went wrong, the answer is SHRINCS_INCONSISTENT_SECRET_KEY, `signature` is left with zeros, and
 * the reservation is spent. So the buffer of the signature must not overlap those of the message, the context
 * and the key. */
shrincs_status shrincs_sign_stateful(shrincs_engine engine, const unsigned char *message, size_t message_length,
                                     const unsigned char *context, size_t context_length,
                                     const unsigned char *secret_key, size_t secret_key_length,
                                     shrincs_reservation *reservation, unsigned char *signature,
                                     size_t signature_capacity, size_t *signature_length, shrincs_error_detail *detail);

/* The same with help, which may be NULL. Kept trees of another length or of another key are refused before the
 * reservation is spent. A job that has not run is seen after: SHRINCS_JOB_NOT_RUN spends it. */
shrincs_status shrincs_sign_stateful_with_help(shrincs_engine engine, const unsigned char *message,
                                               size_t message_length, const unsigned char *context,
                                               size_t context_length, const unsigned char *secret_key,
                                               size_t secret_key_length, shrincs_reservation *reservation,
                                               const shrincs_help *help, unsigned char *signature,
                                               size_t signature_capacity, size_t *signature_length,
                                               shrincs_error_detail *detail);

typedef enum shrincs_signature_kind {
    SHRINCS_KIND_STATEFUL = 0,
    SHRINCS_KIND_STATELESS = 1
} shrincs_signature_kind;

/* What an accepted signature is, and what checking it cost. */
typedef struct shrincs_verified {
    shrincs_signature_kind kind;
    /* 255 minus the depth of the leaf, for a stateful signature; 0 for a stateless one. */
    uint8_t leaf_height;
    /* SHA-256 compressions run: one more than the BIP's "Verify Cost", which takes the block of
     * pk_seed as already absorbed. */
    uint64_t compressions;
} shrincs_verified;

/* Checks a signature of either kind. The signature and the public key may be any bytes of any
 * length. `verified` may be NULL. */
shrincs_status shrincs_verify(shrincs_engine engine, const unsigned char *message, size_t message_length,
                              const unsigned char *signature, size_t signature_length, const unsigned char *context,
                              size_t context_length, const unsigned char *public_key, size_t public_key_length,
                              shrincs_verified *verified, shrincs_error_detail *detail);

/* Overwrites a secret with zeros, in a way the compiler does not remove. */
void shrincs_wipe(void *secret, size_t length);

#ifdef __cplusplus
}
#endif

#endif

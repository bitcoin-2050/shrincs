/* Copyright (c) 2026 Mounir R'Quiba. MIT license, see LICENSE. https://bitcoin2050.org */

/*
 * A signer that keeps its state on disk: write the state, then sign.
 *
 *   stateful_signer <folder> <message>
 *
 * The first run makes the folder, if there is none, and a key in it. Each run then uses up one leaf of the key:
 *   1. take the lock, so that two signers never read the same record;
 *   2. reserve the next leaf in the record;
 *   3. store the record so that it survives a crash or a power cut, and give the lock back;
 *   4. only then, sign.
 * When step 3 fails, nothing is signed. The leaf is lost, which costs one signature; signing twice
 * with it would cost the key.
 *
 * reserve_next_leaf() does the first three steps, and holds between threads as between programs: copy
 * it whole, with durable_files.h. The key is stored in clear, readable by its owner only: a real signer
 * encrypts it.
 */
/* The BSDs hide flock from a program that asks for POSIX by name. */
#if !defined(__FreeBSD__) && !defined(__NetBSD__) && !defined(__OpenBSD__)
#define _POSIX_C_SOURCE 200809L
#endif
/* F_FULLFSYNC on macOS. */
#define _DARWIN_C_SOURCE
/* rand_s on Windows, for random_bytes.h. */
#define _CRT_RAND_S

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "durable_files.h"
#include "random_bytes.h"
#include "shrincs.h"

/* The depth of the key's tree: 256 signatures, the first ones the shortest. */
#define TREE_DEPTH 255u

/* The files of a signer. */
typedef struct signer_paths {
    char folder[PATH_CAPACITY];
    char lock[PATH_CAPACITY];
    char key[PATH_CAPACITY];
    char state[PATH_CAPACITY];
    char temporary[PATH_CAPACITY];
} signer_paths;

/* An empty name is the current folder: joined as it is, it would name the root of the disk. */
static int fill_paths(signer_paths *paths, const char *given_folder) {
    const char *folder = given_folder[0] != '\0' ? given_folder : ".";
    int is_folder_short = snprintf(paths->folder, PATH_CAPACITY, "%s", folder) < (int)PATH_CAPACITY;
    if (is_folder_short && join_path(paths->lock, folder, "lock") && join_path(paths->key, folder, "secret_key") &&
        join_path(paths->state, folder, "state") && join_path(paths->temporary, folder, "temporary")) {
        return 1;
    }
    fprintf(stderr, "the path of the folder is too long\n");
    return 0;
}

/* Replaces a file of the signer in one step that a crash cannot cut in two. */
static int store_durably(const signer_paths *paths, const char *path, const unsigned char *bytes, size_t length) {
    const file_place place = {path, paths->temporary, paths->folder, PRIVATE_MODE, REPLACED};
    return replace_file(&place, bytes, length);
}

/* Waits for the lock of the signer, and returns the open file that holds it, or -1. Two threads that held it at the
 * same time would read the same record, and sign with the same leaf. */
static int take_lock(const signer_paths *paths) {
    return lock_file(paths->lock);
}

/* Makes a key and its record. The record is stored first: a key without a record would be a key
 * whose used leaves nobody knows. A record that is there already is never replaced. */
static int create_signer(const signer_paths *paths, shrincs_engine engine) {
    if (!is_absent(paths->state)) {
        fprintf(stderr, "there is a state already, and its key is missing: %s\n", paths->state);
        return 0;
    }
    unsigned char seed[SHRINCS_SEED_BYTES];
    if (!random_bytes(seed, sizeof(seed))) {
        fprintf(stderr, "the system gave no random bytes\n");
        return 0;
    }
    const unsigned char structure[SHRINCS_STRUCTURE_BYTES] = {SHRINCS_SHAPE_UNBALANCED, TREE_DEPTH};
    unsigned char secret_key[SHRINCS_SECRET_KEY_BYTES];
    unsigned char public_key[SHRINCS_PUBLIC_KEY_BYTES];
    unsigned char record[SHRINCS_STATE_RECORD_BYTES];
    shrincs_status status = shrincs_generate_keys(engine, seed, structure, secret_key, public_key, NULL, NULL);
    shrincs_wipe(seed, sizeof(seed));
    if (status == SHRINCS_OK) {
        status = shrincs_state_record_create(engine, secret_key, sizeof(secret_key), record, NULL);
    }
    if (status != SHRINCS_OK) {
        shrincs_wipe(secret_key, sizeof(secret_key));
        fprintf(stderr, "the key could not be made: status %d\n", (int)status);
        return 0;
    }
    int is_stored = store_durably(paths, paths->state, record, sizeof(record)) &&
                    store_durably(paths, paths->key, secret_key, sizeof(secret_key));
    shrincs_wipe(secret_key, sizeof(secret_key));
    return is_stored;
}

/* Reserves the next leaf and stores the record. Returns 1 only when the record is safe on the
 * disk: the caller signs in that case and in no other. */
static int reserve_and_store(const signer_paths *paths, const unsigned char secret_key[SHRINCS_SECRET_KEY_BYTES],
                             shrincs_reservation *reservation) {
    /* A symbolic link or a hard one: each name would have a lock of its own, and soon a counter of its own. */
    if (has_another_name(paths->state)) {
        fprintf(stderr, "%s is a link: two links to one state would give the same leaf twice\n", paths->state);
        return 0;
    }
    unsigned char record[SHRINCS_STATE_RECORD_BYTES];
    if (!read_exactly(paths->state, record, sizeof(record))) {
        return 0;
    }
    shrincs_status status = shrincs_state_reserve(record, secret_key, SHRINCS_SECRET_KEY_BYTES, reservation, NULL);
    if (status == SHRINCS_STATE_EXHAUSTED) {
        fprintf(stderr, "every stateful signature of this key is used: sign without state from now on\n");
        return 0;
    }
    if (status != SHRINCS_OK) {
        fprintf(stderr, "the state is damaged or belongs to another key (status %d): do not sign with it\n",
                (int)status);
        return 0;
    }
    return store_durably(paths, paths->state, record, sizeof(record));
}

/* The next leaf of the signer, for this caller alone, with the secret key. The first call makes the key.
 * Returns 1 only when the record is safe on the disk. */
static int reserve_next_leaf(const signer_paths *paths, shrincs_engine engine,
                             unsigned char secret_key[SHRINCS_SECRET_KEY_BYTES], shrincs_reservation *reservation) {
    if (is_absent(paths->folder) && !make_private_folder(paths->folder) && is_absent(paths->folder)) {
        return 0;
    }
    int lock = take_lock(paths);
    if (lock < 0) {
        return 0;
    }
    int is_first_run = is_absent(paths->key);
    int is_reserved = (!is_first_run || create_signer(paths, engine)) &&
                      read_exactly(paths->key, secret_key, SHRINCS_SECRET_KEY_BYTES) &&
                      reserve_and_store(paths, secret_key, reservation);
    /* The leaf is out of the record on the disk: the next signer can have the lock. */
    unlock_file(lock);
    return is_reserved;
}

static void print_hexadecimal(const char *label, const unsigned char *bytes, size_t length) {
    printf("%s ", label);
    for (size_t i = 0; i < length; i++) {
        printf("%02x", bytes[i]);
    }
    printf("\n");
}

/* Signs with a reservation whose record is stored, checks the signature and prints it. */
static int sign_and_print(shrincs_engine engine, const unsigned char secret_key[SHRINCS_SECRET_KEY_BYTES],
                          shrincs_reservation *reservation, const char *message) {
    const unsigned char *message_bytes = (const unsigned char *)message;
    size_t message_length = strlen(message);
    unsigned long long leaf_number = (unsigned long long)reservation->counter;
    unsigned char public_key[SHRINCS_PUBLIC_KEY_BYTES];
    memcpy(public_key, reservation->public_key, sizeof(public_key));
    unsigned char signature[SHRINCS_SIGNATURE_MAX_BYTES];
    size_t signature_length = 0;
    shrincs_status status =
        shrincs_sign_stateful(engine, message_bytes, message_length, NULL, 0, secret_key, SHRINCS_SECRET_KEY_BYTES,
                              reservation, signature, sizeof(signature), &signature_length, NULL);
    if (status == SHRINCS_OK) {
        status = shrincs_verify(engine, message_bytes, message_length, signature, signature_length, NULL, 0, public_key,
                                sizeof(public_key), NULL, NULL);
    }
    if (status != SHRINCS_OK) {
        fprintf(stderr, "the message could not be signed: status %d\n", (int)status);
        return 0;
    }
    printf("leaf %llu, %zu bytes\n", leaf_number, signature_length);
    print_hexadecimal("public_key", public_key, sizeof(public_key));
    print_hexadecimal("signature", signature, signature_length);
    return 1;
}

int main(int argument_count, char **arguments) {
    if (argument_count != 3) {
        fprintf(stderr, "usage: stateful_signer <folder> <message>\n");
        return EXIT_FAILURE;
    }
    signer_paths paths;
    if (!fill_paths(&paths, arguments[1])) {
        return EXIT_FAILURE;
    }
    shrincs_engine engine = shrincs_engine_fastest();
    unsigned char secret_key[SHRINCS_SECRET_KEY_BYTES];
    shrincs_reservation reservation;
    int is_signed = reserve_next_leaf(&paths, engine, secret_key, &reservation) &&
                    sign_and_print(engine, secret_key, &reservation, arguments[2]);
    shrincs_wipe(secret_key, sizeof(secret_key));
    return is_signed ? EXIT_SUCCESS : EXIT_FAILURE;
}

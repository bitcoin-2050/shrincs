/* Copyright (c) 2026 Mounir R'Quiba. MIT license, see LICENSE. https://bitcoin2050.org */

/*
 * Make a key and keep it, then sign files with it.
 *
 *   sign_file new-key <folder>              makes the folder, with a new key in it
 *   sign_file sign <folder> <file>          writes <file>.signature, unless there is one
 *   sign_file sign-short <folder> <file>    the same, ten times shorter at first, with a state
 *
 * The folder holds `public_key`, to give to everyone, `secret_key`, and `state`, the counter of the short
 * signatures. `sign` never looks at the state: there is nothing to remember, and a copy of the key does no harm.
 *
 * `sign-short` takes one more leaf from the state each time, even for the same file. The state is made once, with
 * the key, and never again: a second one would give the same leaves twice, and anyone could then forge. When it is
 * gone, damaged or used up, the file is signed without state. A file `state.lost` says so from then on, and no
 * state is read again: one that somebody finds later and puts back is an old one.
 *
 * So keep a copy of `secret_key`, never of `state`: a key put back from a backup signs without state.
 *
 * The key is stored in clear, readable by its owner only.
 *
 *   cc -std=c99 -O2 -Iinclude examples/sign_file.c src/shrincs.c src/shrincs_status_text.c -o sign_file
 */
/* The BSDs hide flock from a program that asks for POSIX by name. */
#if !defined(__FreeBSD__) && !defined(__NetBSD__) && !defined(__OpenBSD__)
#define _POSIX_C_SOURCE 200809L
#endif
/* F_FULLFSYNC on macOS. */
#define _DARWIN_C_SOURCE
/* rand_s on Windows, for random_bytes.h. */
#define _CRT_RAND_S

#include <stdlib.h>
#include <string.h>

#include "durable_files.h"
#include "file_context.h"
#include "private_file.h"
#include "random_bytes.h"
#include "whole_file.h"

#include "shrincs.h"
#include "shrincs_status_text.h"

/* What the name of a signature ends with, after that of its file. */
#define SIGNATURE_ENDING ".signature"
/* The structure of every key of this program: 256 short signatures, the first ones the shortest. */
static const unsigned char KEY_STRUCTURE[SHRINCS_STRUCTURE_BYTES] = {SHRINCS_SHAPE_UNBALANCED, 255u};

/* The files of a key. */
typedef struct key_files {
    const char *folder;
    char secret_key[PATH_CAPACITY];
    char public_key[PATH_CAPACITY];
    char state[PATH_CAPACITY];
    /* There once the state was lost: the key signs without one for ever. */
    char lost_state[PATH_CAPACITY];
    char lock[PATH_CAPACITY];
} key_files;

typedef struct file_signature {
    unsigned char bytes[SHRINCS_SIGNATURE_MAX_BYTES];
    size_t length;
} file_signature;

/* How a file is signed. */
typedef enum signature_kind {
    WITHOUT_STATE,
    SHORT_WITH_A_STATE
} signature_kind;

/* What signs a file. */
typedef struct signer {
    shrincs_engine engine;
    unsigned char secret_key[SHRINCS_SECRET_KEY_BYTES];
} signer;

static int refused(const char *what, shrincs_status status) {
    fprintf(stderr, "%s: %s\n", what, shrincs_status_text(status));
    return 0;
}

static int fill_key_files(key_files *files, const char *folder) {
    files->folder = folder;
    if (folder[0] != '\0' && join_path(files->secret_key, folder, "secret_key") &&
        join_path(files->public_key, folder, "public_key") && join_path(files->state, folder, "state") &&
        join_path(files->lost_state, folder, "state.lost") && join_path(files->lock, folder, "lock")) {
        return 1;
    }
    fprintf(stderr, "the path of the folder is empty or too long\n");
    return 0;
}

/* The secret key goes last: a folder without it is a key that was never finished, and that signed nothing. */
static int store_key(const key_files *files, const signer *new_signer, const unsigned char *public_key,
                     const unsigned char *record) {
    return store_file(files->public_key, public_key, SHRINCS_PUBLIC_KEY_BYTES, PUBLIC_MODE) &&
           store_file(files->state, record, SHRINCS_STATE_RECORD_BYTES, PRIVATE_MODE) &&
           store_file(files->secret_key, new_signer->secret_key, SHRINCS_SECRET_KEY_BYTES, PRIVATE_MODE);
}

/* Makes a key and the only state it will ever have. The folder must be new: no key is ever replaced. */
static int make_key(const key_files *files) {
    if (!make_private_folder(files->folder)) {
        return 0;
    }
    unsigned char seed[SHRINCS_SEED_BYTES];
    if (!random_bytes(seed, sizeof(seed))) {
        fprintf(stderr, "the system gave no random bytes\n");
        return 0;
    }
    unsigned char public_key[SHRINCS_PUBLIC_KEY_BYTES];
    unsigned char record[SHRINCS_STATE_RECORD_BYTES];
    signer new_signer = {shrincs_engine_fastest(), {0}};
    shrincs_status status =
        shrincs_generate_keys(new_signer.engine, seed, KEY_STRUCTURE, new_signer.secret_key, public_key, NULL, NULL);
    shrincs_wipe(seed, sizeof(seed));
    if (status == SHRINCS_OK) {
        status = shrincs_state_record_create(new_signer.engine, new_signer.secret_key, SHRINCS_SECRET_KEY_BYTES, record,
                                             NULL);
    }
    int is_stored = 0;
    if (status == SHRINCS_OK) {
        is_stored = store_key(files, &new_signer, public_key, record);
    } else {
        refused("the key could not be made", status);
    }
    shrincs_wipe(&new_signer, sizeof(new_signer));
    return is_stored;
}

/* Reads the secret key, and checks that it is still the one that was made. */
static int read_signer(const key_files *files, signer *file_signer) {
    file_signer->engine = shrincs_engine_fastest();
    if (!is_for_its_owner_alone(files->secret_key) ||
        !read_exactly(files->secret_key, file_signer->secret_key, SHRINCS_SECRET_KEY_BYTES)) {
        return 0;
    }
    int is_consistent = 0;
    shrincs_status status = shrincs_secret_key_is_consistent_with(
        file_signer->engine, KEY_STRUCTURE, file_signer->secret_key, SHRINCS_SECRET_KEY_BYTES, &is_consistent, NULL);
    if (status == SHRINCS_OK && !is_consistent) {
        status = SHRINCS_INCONSISTENT_SECRET_KEY;
    }
    if (status != SHRINCS_OK) {
        return refused(files->secret_key, status);
    }
    return 1;
}

/* Reads the state and takes its next leaf, in memory alone. */
static int next_leaf(const key_files *files, const signer *file_signer, unsigned char *record,
                     shrincs_reservation *reservation) {
    if (has_another_name(files->state)) {
        fprintf(stderr, "%s is a link: two links to one state would give the same leaf twice\n", files->state);
        return 0;
    }
    if (!read_exactly(files->state, record, SHRINCS_STATE_RECORD_BYTES)) {
        return 0;
    }
    shrincs_status status =
        shrincs_state_reserve(record, file_signer->secret_key, SHRINCS_SECRET_KEY_BYTES, reservation, NULL);
    return status == SHRINCS_OK || refused(files->state, status);
}

/* Takes the next leaf, and answers 1 only when the state that no longer has it is safe on the disk. At the least
 * doubt it answers 0: the file is then signed without state. */
static int take_leaf(const key_files *files, const signer *file_signer, shrincs_reservation *reservation) {
    unsigned char record[SHRINCS_STATE_RECORD_BYTES];
    if (!is_absent(files->lost_state)) {
        return 0;
    }
    if (!next_leaf(files, file_signer, record, reservation)) {
        /* Said before anything is signed. If it cannot be said, this file has no leaf all the same. */
        store_file(files->lost_state, NULL, 0, PRIVATE_MODE);
        return 0;
    }
    return store_file(files->state, record, sizeof(record), PRIVATE_MODE);
}

/* Signs with the next leaf when a short signature is asked for and there is one to take, or without state. */
static shrincs_status sign_bytes(const key_files *files, const signer *file_signer, const whole_file *file,
                                 signature_kind kind, file_signature *signature) {
    if (kind == SHORT_WITH_A_STATE) {
        shrincs_reservation reservation;
        if (take_leaf(files, file_signer, &reservation)) {
            return shrincs_sign_stateful(file_signer->engine, file->bytes, file->length, file_context,
                                         sizeof(file_context), file_signer->secret_key, SHRINCS_SECRET_KEY_BYTES,
                                         &reservation, signature->bytes, sizeof(signature->bytes), &signature->length,
                                         NULL);
        }
        fprintf(stderr, "no leaf to take from the state: signing without it\n");
    }
    return shrincs_sign_stateless(file_signer->engine, file->bytes, file->length, file_context, sizeof(file_context),
                                  file_signer->secret_key, SHRINCS_SECRET_KEY_BYTES,
                                  NULL, /* the same file always gives the same signature */
                                  signature->bytes, sizeof(signature->bytes), &signature->length, NULL);
}

static int sign_and_store(const key_files *files, const char *path, signature_kind kind, const char *signature_path) {
    signer file_signer;
    whole_file file = read_whole_file(path);
    if (file.bytes == NULL) {
        return 0;
    }
    file_signature signature = {{0}, 0};
    int is_signed = 0;
    if (read_signer(files, &file_signer)) {
        shrincs_status status = sign_bytes(files, &file_signer, &file, kind, &signature);
        is_signed = status == SHRINCS_OK || refused("the file could not be signed", status);
    }
    shrincs_wipe(&file_signer, sizeof(file_signer));
    free(file.bytes);
    /* Another key may have signed the same file since has_no_signature_yet(). */
    if (!is_signed || !store_new_file(signature_path, signature.bytes, signature.length, PUBLIC_MODE)) {
        return 0;
    }
    printf("%s: %zu bytes\n", signature_path, signature.length);
    return 1;
}

/* Whether the file can be given a signature. One that is there is never replaced: it may be the only one left of what
 * was signed before. */
static int has_no_signature_yet(const char *signature_path) {
    if (is_absent(signature_path)) {
        return 1;
    }
    if (!is_there(signature_path)) {
        return failed("cannot look at", signature_path);
    }
    fprintf(stderr, "%s is already there: move it away to sign this file again\n", signature_path);
    return 0;
}

/* Signs a file while it holds the lock of the key: two programs at once would read the same state. It first removes
 * what a program killed in the middle of a signature left in this folder. */
static int sign_file(const key_files *files, const char *path, signature_kind kind) {
    char signature_path[PATH_CAPACITY];
    char folder[PATH_CAPACITY];
    int path_length = snprintf(signature_path, sizeof(signature_path), "%s" SIGNATURE_ENDING, path);
    if (path_length < 0 || (size_t)path_length >= sizeof(signature_path)) {
        fprintf(stderr, "this path is too long: %s\n", path);
        return 0;
    }
    int lock = lock_file(files->lock);
    if (lock < 0) {
        return 0;
    }
    folder_of_path(folder, signature_path);
    remove_unfinished(folder, SIGNATURE_ENDING);
    int is_signed = has_no_signature_yet(signature_path) && sign_and_store(files, path, kind, signature_path);
    unlock_file(lock);
    return is_signed;
}

int main(int argument_count, char **arguments) {
    key_files files;
    int is_done = 0;
    if (argument_count == 3 && strcmp(arguments[1], "new-key") == 0) {
        is_done = fill_key_files(&files, arguments[2]) && make_key(&files);
        if (is_done) {
            printf("%s: give it to those who check your signatures\n", files.public_key);
        }
    } else if (argument_count == 4 && strcmp(arguments[1], "sign") == 0) {
        is_done = fill_key_files(&files, arguments[2]) && sign_file(&files, arguments[3], WITHOUT_STATE);
    } else if (argument_count == 4 && strcmp(arguments[1], "sign-short") == 0) {
        is_done = fill_key_files(&files, arguments[2]) && sign_file(&files, arguments[3], SHORT_WITH_A_STATE);
    } else {
        fprintf(stderr, "usage: sign_file new-key <folder>\n       sign_file sign <folder> <file>\n"
                        "       sign_file sign-short <folder> <file>\n");
    }
    return is_done ? EXIT_SUCCESS : EXIT_FAILURE;
}

# Copyright (c) 2026 Mounir R'Quiba. MIT license, see LICENSE. https://bitcoin2050.org
"""Makes one bit wrong, in SHA-256 or in the secret key, and says what comes out of each kind of signature.

Usage: python3 -I tests/one_wrong_bit.py <empty folder> [number of wrong bits, 600 unless you say otherwise]

The library computes a signature without a state twice, and gives it only if both are the same. This shows why:
computed once, most of the wrong bits give a wrong signature that shrincs_verify() accepts. A signature with a state is
computed once, then verified: here each hash that it takes comes out wrong in turn, one bit in each of its eight words.
The number of wrong bits is that of the first kind.

The change is made in a copy of the library, in the folder given: the library itself has no way to compute wrong. The
program ends with an error if one wrong signature is given, or if none would have been without the second computation or
without the verification. It takes a few minutes. CC chooses the compiler.

A wrong bit in the key is another matter: two computations start from it, and agree. The program changes each bit of the
82 bytes of a key in turn, and shows what two computations that agree would give, then what the library gives, without a
state and with one. It ends with an error if a signature is given that the public key held by the changed key does not
accept.
"""

import itertools
import os
import pathlib
import shlex
import shutil
import subprocess
import sys

LIBRARY = pathlib.Path(__file__).resolve().parent.parent
WRONG_BITS = 600

# Where the engine in plain C ends every compression.
ENGINE = "src/sha256_portable.h"
START_OF_THE_END = "SHRINCS_ALWAYS_INLINE void shrincs_add_working("
END_OF_A_COMPRESSION = "    state->words[7] += working[7];\n}\n"

COUNTER = """/* One bit of the output of one chosen compression comes out wrong. */
#define NO_WRONG_BIT UINT64_MAX
static uint64_t compressions_before_the_wrong_one = NO_WRONG_BIT;
static uint64_t compressions_seen;
static unsigned int wrong_bit;

static void make_a_bit_wrong(shrincs_sha256_state *state) {
    compressions_seen++;
    if (compressions_before_the_wrong_one == NO_WRONG_BIT) {
        return;
    }
    if (compressions_before_the_wrong_one > 0) {
        compressions_before_the_wrong_one--;
        return;
    }
    state->words[wrong_bit / 32u] ^= (uint32_t)1 << (wrong_bit % 32u);
    compressions_before_the_wrong_one = NO_WRONG_BIT;
}

"""

TRIAL = r"""#include "shrincs.c"

#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>

/* The bits of a hash value, and those of a whole output of SHA-256. */
#define VALUE_BITS 128u
#define WORD_BITS 32u
#define WORD_COUNT 8u
/* Several blocks of SHA-256: the message of a signature with a state is hashed twice by the signer. */
#define LONG_MESSAGE_BYTES 1000u

static unsigned char secret_key[SHRINCS_SECRET_KEY_BYTES];
static unsigned char public_key[SHRINCS_PUBLIC_KEY_BYTES];
static const unsigned char any_message[LONG_MESSAGE_BYTES] = {0};

static uint64_t next(uint64_t *random) {
    *random ^= *random << 13;
    *random ^= *random >> 7;
    *random ^= *random << 17;
    return *random;
}

/* A key whose tree has this depth, from a seed that is always the same. */
static int make_key(unsigned char depth) {
    const unsigned char structure[SHRINCS_STRUCTURE_BYTES] = {SHRINCS_SHAPE_UNBALANCED, depth};
    static const unsigned char seed[SHRINCS_SEED_BYTES] = {42};
    return shrincs_generate_keys(SHRINCS_ENGINE_PORTABLE, seed, structure, secret_key, public_key, NULL, NULL) ==
           SHRINCS_OK;
}

static int is_accepted(const unsigned char *message, size_t message_length, const unsigned char *signature,
                       size_t signature_length) {
    return shrincs_verify(SHRINCS_ENGINE_PORTABLE, message, message_length, signature, signature_length, NULL, 0,
                          public_key, sizeof(public_key), NULL, NULL) == SHRINCS_OK;
}

/* ---- Without a state. */

static shrincs_status computed_twice(shrincs_engine engine, const unsigned char *message, unsigned char *signature) {
    size_t length = 0;
    return shrincs_sign_stateless(engine, message, sizeof(uint64_t), NULL, 0, secret_key, sizeof(secret_key), NULL,
                                  signature, SHRINCS_SL_SIGNATURE_SIZE_BYTES, &length, NULL);
}

/* One computation, whatever its last root: `top` says whether it is that of the key. */
static shrincs_status computed_with_any_root(shrincs_engine engine, const unsigned char *message,
                                             unsigned char *signature, shrincs_known_top *top) {
    size_t length = 0;
    shrincs_error_detail detail;
    shrincs_signing signing;
    memset(&detail, 0, sizeof(detail));
    memset(&signing, 0, sizeof(signing));
    top->is_known = 0;
    signing.engine = engine;
    signing.message = message;
    signing.message_length = sizeof(uint64_t);
    signing.secret_key = secret_key;
    signing.secret_key_length = sizeof(secret_key);
    signing.top = top;
    signing.signature = signature;
    signing.signature_capacity = SHRINCS_SL_SIGNATURE_SIZE_BYTES;
    signing.signature_length = &length;
    signing.detail = &detail;
    shrincs_signature_writer written = shrincs_writer_on(signature, SHRINCS_WRITES_FIELDS);
    return shrincs_compute_stateless(&signing, &written);
}

/* What a signer would give that computes once: refused only when the last root is not that of the key. */
static shrincs_status computed_once(const unsigned char *message, unsigned char *signature) {
    shrincs_known_top top;
    shrincs_status status = computed_with_any_root(SHRINCS_ENGINE_PORTABLE, message, signature, &top);
    return status == SHRINCS_OK && !top.is_known ? SHRINCS_COMPUTATION_FAULT : status;
}

static int is_accepted_without_state(const unsigned char *message, const unsigned char *signature) {
    return is_accepted(message, sizeof(uint64_t), signature, SHRINCS_SL_SIGNATURE_SIZE_BYTES);
}

/* Prints the wrong signatures accepted when computed once, then those given when computed twice. */
static int try_wrong_bits_without_a_state(unsigned long wrong_bits, uint64_t seed) {
    static unsigned char right[SHRINCS_SL_SIGNATURE_SIZE_BYTES];
    static unsigned char given[SHRINCS_SL_SIGNATURE_SIZE_BYTES];
    /* As many for any message, but for a few. */
    if (!make_key(1u)) {
        return EXIT_FAILURE;
    }
    compressions_seen = 0;
    if (computed_twice(SHRINCS_ENGINE_PORTABLE, any_message, right) != SHRINCS_OK) {
        return EXIT_FAILURE;
    }
    const uint64_t compressions_of_both = compressions_seen;
    uint64_t random = seed * UINT64_C(0x9e3779b97f4a7c15);
    unsigned int wrong_and_accepted = 0;
    unsigned int wrong_and_given = 0;
    for (unsigned long tried = 0; tried < wrong_bits; tried++) {
        unsigned char message[sizeof(uint64_t)];
        uint64_t drawn = next(&random);
        memcpy(message, &drawn, sizeof(message));
        compressions_seen = 0;
        if (computed_once(message, right) != SHRINCS_OK) {
            return EXIT_FAILURE;
        }
        wrong_bit = (unsigned int)(next(&random) % VALUE_BITS);

        compressions_before_the_wrong_one = next(&random) % compressions_seen;
        shrincs_status status = computed_once(message, given);
        compressions_before_the_wrong_one = NO_WRONG_BIT;
        int is_wrong = memcmp(given, right, sizeof(given)) != 0;
        wrong_and_accepted +=
            (unsigned int)(status == SHRINCS_OK && is_wrong && is_accepted_without_state(message, given));

        compressions_before_the_wrong_one = next(&random) % compressions_of_both;
        status = computed_twice(SHRINCS_ENGINE_PORTABLE, message, given);
        compressions_before_the_wrong_one = NO_WRONG_BIT;
        wrong_and_given += (unsigned int)(status == SHRINCS_OK && memcmp(given, right, sizeof(given)) != 0);
    }
    printf("%u %u\n", wrong_and_accepted, wrong_and_given);
    return EXIT_SUCCESS;
}

/* ---- With a state. */

typedef struct stateful_signature {
    unsigned char bytes[SHRINCS_SIGNATURE_MAX_BYTES];
    size_t length;
} stateful_signature;

/* The first leaf of the key signs. */
static shrincs_status signed_with_a_state(stateful_signature *signature) {
    shrincs_reservation reservation = {0, {0}};
    memcpy(reservation.public_key, public_key, sizeof(public_key));
    return shrincs_sign_stateful(SHRINCS_ENGINE_PORTABLE, any_message, LONG_MESSAGE_BYTES, NULL, 0, secret_key,
                                 sizeof(secret_key), &reservation, signature->bytes, sizeof(signature->bytes),
                                 &signature->length, NULL);
}

/* What the signer writes, before it is verified. */
static shrincs_status written_with_a_state(stateful_signature *signature) {
    shrincs_secret_key key;
    shrincs_error_detail detail;
    shrincs_fxmss_leaf leaf;
    shrincs_bound_message bound;
    memset(&detail, 0, sizeof(detail));
    if (shrincs_secret_key_read(&key, secret_key, sizeof(secret_key), &detail) != SHRINCS_OK ||
        !shrincs_leaf_for_counter(&leaf, key.structure, 0)) {
        return SHRINCS_INCONSISTENT_SECRET_KEY;
    }
    shrincs_bound_message_init(&bound, NULL, 0, key.stateless_root, any_message, LONG_MESSAGE_BYTES);
    shrincs_signature_writer writer = shrincs_writer_on(signature->bytes, SHRINCS_WRITES_FIELDS);
    shrincs_status status =
        shrincs_write_stateful(SHRINCS_ENGINE_PORTABLE, &key, leaf, &bound, NULL, NULL, &writer);
    signature->length = writer.length_bytes;
    return status;
}

typedef shrincs_status (*stateful_signer)(stateful_signature *signature);

/* One bit wrong in this compression: whether the signer gives a signature that nobody accepts. */
static int gives_a_wrong_signature(stateful_signer sign, uint64_t compression) {
    static stateful_signature signature;
    compressions_before_the_wrong_one = compression;
    shrincs_status status = sign(&signature);
    compressions_before_the_wrong_one = NO_WRONG_BIT;
    return status == SHRINCS_OK &&
           !is_accepted(any_message, LONG_MESSAGE_BYTES, signature.bytes, signature.length);
}

/* Every compression of a signature in turn, one part out of `parts` here, and one bit in each word of its output.
 * Prints how many were tried, the wrong signatures that the signer writes, and those that it gives. */
static int try_wrong_bits_with_a_state(uint64_t part, uint64_t parts) {
    static stateful_signature right;
    if (!make_key(3u)) {
        return EXIT_FAILURE;
    }
    compressions_seen = 0;
    if (signed_with_a_state(&right) != SHRINCS_OK) {
        return EXIT_FAILURE;
    }
    const uint64_t compressions_of_one = compressions_seen;
    uint64_t random = (part + 1u) * UINT64_C(0x9e3779b97f4a7c15);
    unsigned int tried = 0;
    unsigned int wrong_and_written = 0;
    unsigned int wrong_and_given = 0;
    for (uint64_t compression = part; compression < compressions_of_one; compression += parts) {
        for (unsigned int word = 0; word < WORD_COUNT; word++) {
            wrong_bit = WORD_BITS * word + (unsigned int)(next(&random) % WORD_BITS);
            wrong_and_written += (unsigned int)gives_a_wrong_signature(written_with_a_state, compression);
            wrong_and_given += (unsigned int)gives_a_wrong_signature(signed_with_a_state, compression);
            tried++;
        }
    }
    printf("%u %u %u\n", tried, wrong_and_written, wrong_and_given);
    return EXIT_SUCCESS;
}

/* ---- A wrong bit in the key. */

/* What was given for a changed key, and who accepts it: the names are in OUTCOMES, at the end of one_wrong_bit.py. */
typedef enum given_signature {
    REFUSED_AS_CHANGED,
    REFUSED_AS_NO_STRUCTURE,
    REFUSED_BY_THE_STATE,
    GOOD_SIGNATURE,
    GOOD_FOR_THE_CHANGED_KEY_ALONE,
    WRONG_SIGNATURE
} given_signature;

static given_signature judged(shrincs_status status, const unsigned char *signature, size_t signature_length,
                              const unsigned char *true_public_key) {
    if (status == SHRINCS_INVALID_FXMSS_STRUCTURE) {
        return REFUSED_AS_NO_STRUCTURE;
    }
    if (status != SHRINCS_OK) {
        return REFUSED_AS_CHANGED;
    }
    shrincs_public_key_from_secret_key(secret_key, SHRINCS_SECRET_KEY_BYTES, public_key, NULL);
    if (!is_accepted(any_message, sizeof(uint64_t), signature, signature_length)) {
        return WRONG_SIGNATURE;
    }
    memcpy(public_key, true_public_key, sizeof(public_key));
    return is_accepted(any_message, sizeof(uint64_t), signature, signature_length) ? GOOD_SIGNATURE
                                                                                  : GOOD_FOR_THE_CHANGED_KEY_ALONE;
}

/* What a signer would give that compares two computations, and nothing else. */
static shrincs_status compared_only(shrincs_engine engine, unsigned char *signature) {
    static unsigned char again[SHRINCS_SL_SIGNATURE_SIZE_BYTES];
    shrincs_known_top unused_top;
    shrincs_status status = computed_with_any_root(engine, any_message, signature, &unused_top);
    if (status == SHRINCS_OK) {
        status = computed_with_any_root(engine, any_message, again, &unused_top);
    }
    int is_the_same = memcmp(signature, again, sizeof(again)) == 0;
    return status == SHRINCS_OK && !is_the_same ? SHRINCS_COMPUTATION_FAULT : status;
}

/* What the changed key gives with the state of the true one. */
static given_signature given_with_the_state(shrincs_engine engine, const unsigned char *true_record,
                                            const unsigned char *true_public_key) {
    static stateful_signature signature;
    unsigned char record[SHRINCS_STATE_RECORD_BYTES];
    shrincs_reservation reservation;
    memcpy(record, true_record, sizeof(record));
    shrincs_status status = shrincs_state_reserve(record, secret_key, sizeof(secret_key), &reservation, NULL);
    if (status == SHRINCS_STATE_ANOTHER_KEY) {
        return REFUSED_BY_THE_STATE;
    }
    if (status == SHRINCS_OK) {
        status = shrincs_sign_stateful(engine, any_message, sizeof(uint64_t), NULL, 0, secret_key, sizeof(secret_key),
                                       &reservation, signature.bytes, sizeof(signature.bytes), &signature.length, NULL);
    }
    return judged(status, signature.bytes, signature.length, true_public_key);
}

/* Each bit of the key in turn, one part of the bytes out of `parts` here. Prints the byte, what two computations that
 * agree give, what the library gives without a state, and with one. */
static int try_wrong_bits_in_the_key(size_t part, size_t parts) {
    static unsigned char signature[SHRINCS_SL_SIGNATURE_SIZE_BYTES];
    const shrincs_engine engine = shrincs_engine_fastest();
    unsigned char true_public_key[SHRINCS_PUBLIC_KEY_BYTES];
    unsigned char record[SHRINCS_STATE_RECORD_BYTES];
    if (!make_key(3u) ||
        shrincs_state_record_create(engine, secret_key, sizeof(secret_key), record, NULL) != SHRINCS_OK) {
        return EXIT_FAILURE;
    }
    memcpy(true_public_key, public_key, sizeof(true_public_key));
    for (size_t offset = part; offset < SHRINCS_SECRET_KEY_BYTES; offset += parts) {
        for (unsigned int bit = 0; bit < 8u; bit++) {
            secret_key[offset] ^= (unsigned char)(1u << bit);
            shrincs_status status = compared_only(engine, signature);
            given_signature compared = judged(status, signature, sizeof(signature), true_public_key);
            status = computed_twice(engine, any_message, signature);
            given_signature given = judged(status, signature, sizeof(signature), true_public_key);
            given_signature given_with_a_state = given_with_the_state(engine, record, true_public_key);
            secret_key[offset] ^= (unsigned char)(1u << bit);
            printf("%u %u %u %u\n", (unsigned int)offset, (unsigned int)compared, (unsigned int)given,
                   (unsigned int)given_with_a_state);
        }
    }
    return EXIT_SUCCESS;
}

/* one_wrong_bit without-state <number of wrong bits> <seed>, or one_wrong_bit with-state|key <part> <parts>. */
int main(int argument_count, char **arguments) {
    if (argument_count != 4) {
        return EXIT_FAILURE;
    }
    unsigned long first = strtoul(arguments[2], NULL, 10);
    unsigned long second = strtoul(arguments[3], NULL, 10);
    if (strcmp(arguments[1], "without-state") == 0) {
        return try_wrong_bits_without_a_state(first, second);
    }
    if (strcmp(arguments[1], "with-state") == 0) {
        return try_wrong_bits_with_a_state(first, second);
    }
    return try_wrong_bits_in_the_key(first, second);
}
"""

# The names of `given_signature`, in its order.
OUTCOMES = (
    "refused, the key has changed",
    "refused, no tree has this structure",
    "refused by the state",
    "a good signature",
    "good for the public key that the changed key holds",
    "a WRONG signature",
)
WRONG = OUTCOMES.index("a WRONG signature")
# The kinds of answer for a byte of the key.
COMPARED, GIVEN, GIVEN_WITH_A_STATE = range(3)


def replace_once(text, old, new):
    if text.count(old) != 1:
        raise SystemExit(f"{ENGINE} no longer holds, once, the text to change:\n{old}")
    return text.replace(old, new)


def built_program(folder):
    """The trial, compiled with a copy of the library that can make a bit wrong."""
    for name in ("include", "src"):
        shutil.copytree(LIBRARY / name, folder / name)
    engine = (folder / ENGINE).read_text(encoding="utf-8")
    engine = replace_once(engine, END_OF_A_COMPRESSION, END_OF_A_COMPRESSION[:-2] + "    make_a_bit_wrong(state);\n}\n")
    (folder / ENGINE).write_text(replace_once(engine, START_OF_THE_END, COUNTER + START_OF_THE_END), encoding="utf-8")
    (folder / "one_wrong_bit.c").write_text(TRIAL, encoding="utf-8")
    program = folder / "one_wrong_bit"
    compiler = shlex.split(os.environ.get("CC", "cc"))
    # The engines on instructions only make the trials of the key shorter: a bit comes out wrong in plain C alone.
    engines = ("-DSHRINCS_ARM_SHA2=1", "-DSHRINCS_X86_SHA_NI=1", "-DSHRINCS_X86_AVX2=1")
    subprocess.run([*compiler, "-std=c99", "-O2", *engines, "-Iinclude", "-Isrc", "one_wrong_bit.c",
                    "src/shrincs_status_text.c", "-o", program], cwd=folder, check=True)
    return program


def outputs_of(program, trials):
    """Runs the program with each of these arguments, all at once, and gives the numbers of each line they print."""
    running = [subprocess.Popen([program, *map(str, trial)], stdout=subprocess.PIPE, text=True) for trial in trials]
    lines = []
    for trial in running:
        output, _ = trial.communicate()
        if trial.returncode != 0:
            raise SystemExit("the trial could not sign without any wrong bit")
        lines += [[int(word) for word in line.split()] for line in output.splitlines()]
    return lines


def try_without_a_state(program, wrong_bits, parts):
    shares = [wrong_bits // parts + (part < wrong_bits % parts) for part in range(parts)]
    counts = outputs_of(program, [("without-state", share, part + 1) for part, share in enumerate(shares)])
    accepted_once, given_twice = (sum(column) for column in zip(*counts))
    print(f"{wrong_bits} signatures, one wrong bit in each")
    print(f"computed once: {accepted_once} wrong signatures that shrincs_verify() accepts")
    print(f"computed twice: {given_twice} wrong signatures given", flush=True)
    if given_twice > 0 or accepted_once == 0:
        raise SystemExit("the second computation does not do what the README says")


def try_with_a_state(program, parts):
    counts = outputs_of(program, [("with-state", part, parts) for part in range(parts)])
    tried, written, given = (sum(column) for column in zip(*counts))
    print(f"with a state: {tried} signatures, one wrong bit in each, in every hash in turn")
    print(f"before they are verified: {written} wrong signatures")
    print(f"verified, as the library does: {given} wrong signatures given", flush=True)
    if given > 0 or written == 0:
        raise SystemExit("the verification of a signature with a state does not do what the README says")


def try_in_the_key(program, parts):
    """Each byte with what its eight bits give, the bytes that give the same being put together."""
    outcomes = {}
    for offset, *of_a_bit in outputs_of(program, [("key", part, parts) for part in range(parts)]):
        of_the_byte = outcomes.setdefault(offset, [set(), set(), set()])
        for kind, outcome in zip(of_the_byte, of_a_bit):
            kind.add(outcome)
    print("one wrong bit in the key: its byte; what two computations that agree give; what the library gives; "
          "with a state")
    for texts, run in itertools.groupby(sorted(outcomes), key=lambda offset: [
            " or ".join(OUTCOMES[outcome] for outcome in sorted(kind)) for kind in outcomes[offset]]):
        offsets = list(run)
        place = f"{offsets[0]:2} to {offsets[-1]:2}" if len(offsets) > 1 else f"{offsets[0]:8}"
        print(f"{place}: {'; '.join(texts)}")
    if not any(WRONG in kinds[COMPARED] for kinds in outcomes.values()):
        raise SystemExit("no wrong bit in the key gave a wrong signature: this trial shows nothing")
    if any(WRONG in kinds[GIVEN] | kinds[GIVEN_WITH_A_STATE] for kinds in outcomes.values()):
        raise SystemExit("a signature is given that the key itself does not accept")


def main():
    if len(sys.argv) not in (2, 3):
        raise SystemExit(__doc__)
    folder = pathlib.Path(sys.argv[1]).resolve()
    folder.mkdir(parents=True, exist_ok=True)
    if any(folder.iterdir()):
        raise SystemExit(f"{folder} is not empty")
    wrong_bits = int(sys.argv[2]) if len(sys.argv) == 3 else WRONG_BITS
    parts = os.cpu_count() or 1
    program = built_program(folder)
    try_without_a_state(program, wrong_bits, min(parts, wrong_bits))
    try_with_a_state(program, parts)
    try_in_the_key(program, parts)


if __name__ == "__main__":
    main()

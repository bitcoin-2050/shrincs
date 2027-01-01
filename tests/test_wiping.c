/* Copyright (c) 2026 Mounir R'Quiba. MIT license, see LICENSE. https://bitcoin2050.org */

/*
 * What the library leaves of a secret on the stack and in the registers after it returns.
 *
 * Each function runs in a thread whose stack is a buffer of this program, painted beforehand, or on Windows in a
 * fiber. Once it has ended, that stack is searched, below where the function started, for the seeds of the key, for the
 * HMAC keys made from them, and for chain values the signature does not reveal: whole values, or any 4 bytes in
 * a row of one. The registers are copied as the function returns, and searched in the same way.
 *
 * The same program is built a second time on a library whose wiping function does nothing
 * (library_without_wiping.c). There the search must find the secrets: otherwise it proves nothing.
 * Both are built at several optimisation levels, since it is the optimiser that removes writes
 * nobody reads.
 *
 * Four bytes in a row of a secret are enough to fail the test: a compiler spills words one by one, and
 * a register may hold only one.
 */
#ifdef _WIN32
#include "support/fiber_stack.h"
#else
#include <pthread.h>
#endif
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include "../include/shrincs.h"
#include "../src/chains.h"
#include "../src/engine.h"
#include "../src/fxmss_sign.h"
#include "../src/message_digest.h"
#include "../src/sha256_stream.h"
#include "../src/params.h"
#include "../src/structure.h"
#include "../src/tweakable.h"
#include "../src/wots_keys.h"
#include "support/registers.h"
#include "support/test_framework.h"

/* The stack of the thread, and the alignment every system accepts for it. */
#define STACK_BYTES (1024u * 1024u)
/* What must be left between the deepest work and the end of what is overwritten. */
#define SMALLEST_MARGIN_BYTES (8u * 1024u)
/* What the stacks that shrincs.h asks for must leave to the rest: the functions of the caller, what the C library of
 * Linux keeps there (4 KiB on x86-64, and the thread-local variables of the program), a signal that comes meanwhile. */
#define LEFT_TO_THE_CALLER_BYTES (16u * 1024u)
#define STACK_ALIGNMENT 65536u
#define PAINT_BYTE 0xa5u
/* Kept between the start of the thread and the library, so that what the system runs when the
 * thread ends does not overwrite the library's own frames. */
#define MARGIN_BYTES 32768u
/* The shortest piece of a secret the search looks for: a word of SHA-256. */
#define WORD_BYTES 4u
/* The key of most of the tests, which takes little time to make. */
static const unsigned char SMALL_TREE[SHRINCS_STRUCTURE_BYTES] = {SHRINCS_SHAPE_UNBALANCED, 3u};
/* The deepest unbalanced tree, and a balanced one cut into sixteen parts: a deeper one takes no more stack. */
static const unsigned char LARGE_TREES[2][SHRINCS_STRUCTURE_BYTES] = {{SHRINCS_SHAPE_UNBALANCED, 255u},
                                                                      {SHRINCS_SHAPE_BALANCED, 7u}};
/* The bytes of the kept trees of the first one, the largest. */
#define KEPT_TREES_CAPACITY 24560u
/* The engines of one processor: plain C, its instructions for SHA-256, AVX2. */
#define MOST_ENGINES 3u
/* Where the stateless root starts in a secret key: after its three seeds. */
#define STATELESS_ROOT_OFFSET SHRINCS_SEED_BYTES
#define MAX_NEEDLES 80u

/* A value that must not be left behind. */
typedef struct needle {
    const char *name;
    unsigned char bytes[SHRINCS_HASH_SIZE_BYTES];
} needle;

/* The kept trees of the key, which are no secret. */
static unsigned char kept_trees[KEPT_TREES_CAPACITY];

/* What the functions work on. It lives outside the painted stack. */
typedef struct subject {
    shrincs_engine engine;
    unsigned char seed[SHRINCS_SEED_BYTES];
    unsigned char structure[SHRINCS_STRUCTURE_BYTES];
    unsigned char secret_key[SHRINCS_SECRET_KEY_BYTES];
    unsigned char public_key[SHRINCS_PUBLIC_KEY_BYTES];
    unsigned char record[SHRINCS_STATE_RECORD_BYTES];
    shrincs_reservation reservation;
    unsigned char signature[SHRINCS_SIGNATURE_MAX_BYTES];
    size_t signature_length;
    int is_consistent;
    shrincs_status status;
    needle needles[MAX_NEEDLES];
    size_t needle_count;
} subject;

typedef void (*library_call)(subject *work);

static void call_generate_keys(subject *work) {
    work->status = shrincs_generate_keys(work->engine, work->seed, work->structure, work->secret_key, work->public_key,
                                         NULL, NULL);
}

static void call_sign_stateful(subject *work) {
    work->status = shrincs_sign_stateful(work->engine, work->seed, 0, NULL, 0, work->secret_key,
                                         SHRINCS_SECRET_KEY_BYTES, &work->reservation, work->signature,
                                         sizeof(work->signature), &work->signature_length, NULL);
}

static void call_sign_stateless(subject *work) {
    work->status =
        shrincs_sign_stateless(work->engine, work->seed, 0, NULL, 0, work->secret_key, SHRINCS_SECRET_KEY_BYTES, NULL,
                               work->signature, sizeof(work->signature), &work->signature_length, NULL);
}

/* With another stateless root, both computations have run when the signature is refused: as much work on the seeds as
 * one that is given. */
static void call_refused_sign_stateless(subject *work) {
    work->secret_key[STATELESS_ROOT_OFFSET] ^= 1u;
    call_sign_stateless(work);
    work->status = work->status == SHRINCS_INCONSISTENT_SECRET_KEY ? SHRINCS_OK : SHRINCS_COMPUTATION_FAULT;
}

static void call_public_key(subject *work) {
    work->status =
        shrincs_public_key_from_secret_key(work->secret_key, SHRINCS_SECRET_KEY_BYTES, work->public_key, NULL);
}

static void call_consistency_check(subject *work) {
    work->status = shrincs_secret_key_is_consistent(work->engine, work->secret_key, SHRINCS_SECRET_KEY_BYTES,
                                                    &work->is_consistent, NULL);
}

static void call_state_record_create(subject *work) {
    work->status =
        shrincs_state_record_create(work->engine, work->secret_key, SHRINCS_SECRET_KEY_BYTES, work->record, NULL);
}

static void call_state_reserve(subject *work) {
    work->status =
        shrincs_state_reserve(work->record, work->secret_key, SHRINCS_SECRET_KEY_BYTES, &work->reservation, NULL);
}

static void call_consistency_check_with(subject *work) {
    work->status = shrincs_secret_key_is_consistent_with(work->engine, work->structure, work->secret_key,
                                                         SHRINCS_SECRET_KEY_BYTES, &work->is_consistent, NULL);
}

static void call_keep_trees(subject *work) {
    work->status = shrincs_keep_trees(work->engine, work->secret_key, SHRINCS_SECRET_KEY_BYTES, NULL, kept_trees,
                                      shrincs_kept_trees_bytes(work->structure), NULL);
}

static shrincs_help help_with_trees(const subject *work) {
    shrincs_help help = {.kept_trees = kept_trees, .kept_trees_length = shrincs_kept_trees_bytes(work->structure)};
    return help;
}

static void call_sign_stateful_with_trees(subject *work) {
    const shrincs_help help = help_with_trees(work);
    work->status = shrincs_sign_stateful_with_help(work->engine, work->seed, 0, NULL, 0, work->secret_key,
                                                   SHRINCS_SECRET_KEY_BYTES, &work->reservation, &help, work->signature,
                                                   sizeof(work->signature), &work->signature_length, NULL);
}

static void call_sign_stateless_with_trees(subject *work) {
    const shrincs_help help = help_with_trees(work);
    work->status = shrincs_sign_stateless_with_help(work->engine, work->seed, 0, NULL, 0, work->secret_key,
                                                    SHRINCS_SECRET_KEY_BYTES, NULL, &help, work->signature,
                                                    sizeof(work->signature), &work->signature_length, NULL);
}

static void add_needle(subject *work, const char *name, const unsigned char bytes[SHRINCS_HASH_SIZE_BYTES]) {
    if (work->needle_count < MAX_NEEDLES) {
        work->needles[work->needle_count].name = name;
        memcpy(work->needles[work->needle_count].bytes, bytes, SHRINCS_HASH_SIZE_BYTES);
        work->needle_count++;
    }
}

/* The SHA-256 state after the first block of an HMAC: whoever holds it computes the HMAC without
 * the key. Its 32 bytes, as two needles. Both keys of the library are padded to a block, with zeros
 * for the stateless path and with 0xff for the stateful one (src/message_digest.h). */
static void add_midstate_needles(subject *work, const unsigned char message_seed[SHRINCS_HASH_SIZE_BYTES],
                                 unsigned pad_byte, const char *name) {
    static const unsigned key_padding_bytes[2] = {0u, SHRINCS_STATEFUL_KEY_PADDING_BYTE};
    for (size_t padding = 0; padding < 2u; padding++) {
        shrincs_block key;
        memset(key.bytes, (int)key_padding_bytes[padding], sizeof(key.bytes));
        memcpy(key.bytes, message_seed, SHRINCS_HASH_SIZE_BYTES);
        shrincs_block padded_key;
        for (size_t i = 0; i < SHRINCS_SHA256_BLOCK_SIZE_BYTES; i++) {
            padded_key.bytes[i] = (unsigned char)(key.bytes[i] ^ pad_byte);
        }
        shrincs_sha256_state state = SHRINCS_INITIAL_STATE;
        shrincs_compress_block_portable(&state, &padded_key);
        unsigned char digest[SHRINCS_SHA256_DIGEST_SIZE_BYTES];
        shrincs_state_to_digest(digest, &state);
        add_needle(work, name, digest);
        add_needle(work, name, &digest[SHRINCS_HASH_SIZE_BYTES]);
    }
}

/* The seeds, and the first bytes of the two HMAC keys made from sk_prf (RFC 2104). */
static void add_key_needles(subject *work) {
    const unsigned char *message_seed = &work->seed[SHRINCS_HASH_SIZE_BYTES];
    add_needle(work, "sk_seed", work->seed);
    add_needle(work, "sk_prf", message_seed);
    unsigned char padded[SHRINCS_HASH_SIZE_BYTES];
    for (size_t i = 0; i < SHRINCS_HASH_SIZE_BYTES; i++) {
        padded[i] = (unsigned char)(message_seed[i] ^ SHRINCS_HMAC_INNER_PAD_BYTE);
    }
    add_needle(work, "HMAC inner key", padded);
    for (size_t i = 0; i < SHRINCS_HASH_SIZE_BYTES; i++) {
        padded[i] = (unsigned char)(message_seed[i] ^ SHRINCS_HMAC_OUTER_PAD_BYTE);
    }
    add_needle(work, "HMAC outer key", padded);
    add_midstate_needles(work, message_seed, SHRINCS_HMAC_INNER_PAD_BYTE, "HMAC inner state");
    add_midstate_needles(work, message_seed, SHRINCS_HMAC_OUTER_PAD_BYTE, "HMAC outer state");
}

/* The secret starts of the 32 chains of the leaf that counter 0 signs with. */
static void add_chain_needles(subject *work) {
    shrincs_tweakable_hash hashes;
    shrincs_tweakable_init(&hashes, SHRINCS_ENGINE_PORTABLE, &work->seed[2u * SHRINCS_HASH_SIZE_BYTES]);
    const shrincs_structure structure = {work->structure[0], work->structure[1]};
    shrincs_fxmss_leaf leaf = {0, 0};
    (void)shrincs_leaf_for_counter(&leaf, structure, 0);
    shrincs_address_prefix first_leaf = {leaf.height, leaf.index};
    shrincs_wots_key key = shrincs_fxmss_leaf_key(first_leaf, work->structure);
    shrincs_hash_value preimages[SHRINCS_WOTS_C_CHAIN_COUNT];
    shrincs_secret_preimages(&hashes, work->seed, &key, 1u, preimages);
    for (size_t chain = 0; chain < SHRINCS_WOTS_C_CHAIN_COUNT; chain++) {
        add_needle(work, "start of a WOTS+C chain", preimages[chain].bytes);
    }
}

/* Whether the signature shows the value: a chain signed at index 0 reveals its start. */
static int is_revealed(const subject *work, const needle *value) {
    for (size_t i = 0; i + SHRINCS_HASH_SIZE_BYTES <= work->signature_length; i++) {
        if (memcmp(&work->signature[i], value->bytes, SHRINCS_HASH_SIZE_BYTES) == 0) {
            return 1;
        }
    }
    return 0;
}

/* The engines that this processor can run. */
static size_t engines_of_this_processor(shrincs_engine engines[MOST_ENGINES]) {
    size_t count = 0;
    engines[count++] = SHRINCS_ENGINE_PORTABLE;
    if (shrincs_engine_fastest() != SHRINCS_ENGINE_PORTABLE) {
        engines[count++] = shrincs_engine_fastest();
    }
#if SHRINCS_HAS_AVX2_LANES
    /* The library takes the SHA instructions where they are, and AVX2 is there too. */
    if (shrincs_engine_fastest() != SHRINCS_ENGINE_X86_AVX2 && shrincs_avx2_lanes_detected()) {
        engines[count++] = SHRINCS_ENGINE_X86_AVX2;
    }
#endif
    return count;
}

/* Prepares a key, a record and a reservation, and lists what must not be left behind. */
static void prepare(test_context *context, subject *work, shrincs_engine engine,
                    const unsigned char structure[SHRINCS_STRUCTURE_BYTES]) {
    memset(work, 0, sizeof(*work));
    work->engine = engine;
    for (size_t i = 0; i < SHRINCS_SEED_BYTES; i++) {
        /* Bytes that repeat nowhere, so that a match is never a coincidence. */
        work->seed[i] = (unsigned char)(0x31u + 0x4du * i);
    }
    memcpy(work->structure, structure, SHRINCS_STRUCTURE_BYTES);
    call_generate_keys(work);
    CHECK_INTEGER(context, work->status, SHRINCS_OK);
    call_state_record_create(work);
    CHECK_INTEGER(context, work->status, SHRINCS_OK);
    call_state_reserve(work);
    CHECK_INTEGER(context, work->status, SHRINCS_OK);
    add_key_needles(work);
    add_chain_needles(work);
}

/* What the thread runs, and where its stack stood when it called the library. */
typedef struct thread_work {
    library_call call;
    subject *work;
    uintptr_t call_depth;
    unsigned char registers[REGISTERS_BYTES];
    int has_its_margin;
} thread_work;

static void run_library_call(void *argument) {
    const thread_work *work = (const thread_work *)argument;
    work->call(work->work);
}

static void run_below_a_margin(void *argument) {
    volatile unsigned char margin[MARGIN_BYTES];
    for (size_t i = 0; i < MARGIN_BYTES; i++) {
        margin[i] = PAINT_BYTE;
    }
    thread_work *work = (thread_work *)argument;
    work->call_depth = (uintptr_t)&margin[0];
    /* The call starts without what the thread got from the one that made it in the other registers too. */
    shrincs_clear_registers();
    call_and_read_registers(run_library_call, work, work->registers);
    /* Only what is below the margin is searched: a call that wrote above where it started is refused. Nothing is called
     * here, which would write over what the call left. */
    int is_intact = 1;
    for (size_t i = 0; i < MARGIN_BYTES; i++) {
        if (margin[i] != PAINT_BYTE) {
            is_intact = 0;
        }
    }
    work->has_its_margin = is_intact;
}

/* What the thread runs first. It is born with the registers of the one that made it, where this program may have a
 * secret: they are saved here, above what is searched, and the rest starts without them. */
static void *start_the_thread(void *argument) {
    unsigned char unused[REGISTERS_BYTES];
    call_and_read_registers(run_below_a_margin, argument, unused);
    return NULL;
}

#ifdef _WIN32

static void run_in_a_fiber(void *argument) {
    (void)start_the_thread(argument);
}

/* Runs the call on a painted stack; returns the stack, or NULL when no fiber could be made or when the call wrote above
 * where it started. The description receives the address the call started below, and the registers as it left them. */
static const unsigned char *run_on_painted_stack(thread_work *described) {
    const unsigned char *stack = run_on_a_fiber(run_in_a_fiber, described, STACK_BYTES, (int)PAINT_BYTE);
    return described->has_its_margin ? stack : NULL;
}

#else

/* The memory of the stack, aligned by hand. */
static unsigned char *painted_stack(void) {
    static unsigned char memory[STACK_BYTES + STACK_ALIGNMENT];
    uintptr_t misalignment = (uintptr_t)memory % STACK_ALIGNMENT;
    unsigned char *stack = &memory[misalignment == 0 ? 0u : STACK_ALIGNMENT - misalignment];
    memset(stack, (int)PAINT_BYTE, STACK_BYTES);
    return stack;
}

/* Runs the call on the painted stack; returns the stack, or NULL when the thread could not run or when the call wrote
 * above where it started. The description receives the address the call started below, and the registers as it left
 * them. */
static const unsigned char *run_on_painted_stack(thread_work *described) {
    unsigned char *stack = painted_stack();
    pthread_attr_t attributes;
    pthread_t thread;
    if (pthread_attr_init(&attributes) != 0) {
        return NULL;
    }
    int has_run = pthread_attr_setstack(&attributes, stack, STACK_BYTES) == 0 &&
                  pthread_create(&thread, &attributes, start_the_thread, described) == 0 &&
                  pthread_join(thread, NULL) == 0;
    pthread_attr_destroy(&attributes);
    return has_run && described->has_its_margin ? stack : NULL;
}

#endif

/* The first byte that the call wrote: the stack grows down, and the paint stays where it never reached. */
static size_t first_written_byte(const unsigned char *stack) {
    size_t lowest = 0;
    while (lowest < STACK_BYTES && stack[lowest] == PAINT_BYTE) {
        lowest++;
    }
    return lowest;
}

/* How deep the call went below `call_depth`. */
static size_t used_stack_bytes(const unsigned char *stack, uintptr_t call_depth) {
    uintptr_t deepest = (uintptr_t)&stack[first_written_byte(stack)];
    return deepest < call_depth ? (size_t)(call_depth - deepest) : 0u;
}

/* The places where a word of a value can start. */
#define WORD_PLACES (SHRINCS_HASH_SIZE_BYTES - WORD_BYTES + 1u)

/* How many times any word of the value, at any offset, is in the memory. The words are compared as numbers: without
 * optimisation, a call to memcmp for each of them takes most of the time of the tests. */
static size_t count_words(const unsigned char *memory, size_t memory_bytes, const unsigned char *value) {
    uint32_t words[WORD_PLACES];
    for (size_t start = 0; start < WORD_PLACES; start++) {
        memcpy(&words[start], &value[start], WORD_BYTES);
    }
    size_t found = 0;
    for (size_t position = 0; position + WORD_BYTES <= memory_bytes; position++) {
        uint32_t word_there = 0;
        memcpy(&word_there, &memory[position], WORD_BYTES);
        for (size_t start = 0; start < WORD_PLACES; start++) {
            if (words[start] == word_there) {
                found++;
                break;
            }
        }
    }
    return found;
}

/* The value as SHA-256 reads it: big-endian words, which a little-endian machine spills reversed. */
static void reverse_words(unsigned char reversed[SHRINCS_HASH_SIZE_BYTES],
                          const unsigned char value[SHRINCS_HASH_SIZE_BYTES]) {
    for (size_t i = 0; i < SHRINCS_HASH_SIZE_BYTES; i++) {
        size_t word_start = i - i % WORD_BYTES;
        reversed[i] = value[word_start + WORD_BYTES - 1u - i % WORD_BYTES];
    }
}

/* How many words of secrets are in the memory, `place` being its name. */
static size_t search(const unsigned char *memory, size_t memory_bytes, const char *place, const subject *work,
                     const char *call_name) {
    size_t words = 0;
    for (size_t i = 0; i < work->needle_count; i++) {
        const needle *secret = &work->needles[i];
        if (is_revealed(work, secret)) {
            continue;
        }
        unsigned char reversed[SHRINCS_HASH_SIZE_BYTES];
        reverse_words(reversed, secret->bytes);
        size_t found = count_words(memory, memory_bytes, secret->bytes) + count_words(memory, memory_bytes, reversed);
        if (found > 0) {
            printf("    %s left %s %s, %zu words\n", call_name, secret->name, place, found);
        }
        words += found;
    }
    return words;
}

/* How many words of secrets are in what the call wrote on the stack. What is above where it started belongs to the
 * system and to this file: with glibc, the descriptor of the thread, into which pthread_create copies bytes of its own
 * frame that nothing has set, and there the search before this one may have had a word of a secret. Below what the call
 * wrote there is only paint, and searching it would take most of the time. */
static size_t search_the_stack(const unsigned char *stack, const thread_work *described, const char *call_name) {
    return search(&stack[first_written_byte(stack)], used_stack_bytes(stack, described->call_depth), "on the stack",
                  described->work, call_name);
}

/* How many are in the registers as the call left them. */
static size_t search_the_registers(const thread_work *described, const char *call_name) {
    return search(described->registers, sizeof(described->registers), "in the registers", described->work, call_name);
}

/*
 * Every public function that reads the secret key scrubs the stack before it returns. The scrub
 * covers the computation when the computation goes no deeper than the scrub's size, with a margin for
 * another compiler, and the scrub then reaches that size: the stack that shrincs.h asks for must still
 * have room for the caller. The first is checked by the control, whose library does not scrub; the second
 * by the library itself. Both measures start above the frame of the public
 * function, which only makes them stricter.
 */
static void check_stack_depth(test_context *context, size_t used_bytes) {
#ifdef SHRINCS_TEST_WITHOUT_WIPING
    CHECK(context, used_bytes + SMALLEST_MARGIN_BYTES <= SHRINCS_STACK_SCRUB_BYTES);
#else
    CHECK(context, used_bytes >= SHRINCS_STACK_SCRUB_BYTES);
    CHECK(context, used_bytes + LEFT_TO_THE_CALLER_BYTES <= SHRINCS_STACK_BYTES);
#endif
}

/* The words of secrets that a call left, on every engine. */
typedef struct words_left {
    size_t on_the_stack;
    size_t in_the_registers;
} words_left;

/* Runs one call on what was prepared for it, and adds the words of secrets that it left. */
static void search_after(test_context *context, library_call call, const char *call_name, subject *work,
                         words_left *left) {
    thread_work described = {.call = call, .work = work};
    const unsigned char *stack = run_on_painted_stack(&described);
    CHECK(context, stack != NULL);
    CHECK_INTEGER(context, work->status, SHRINCS_OK);
    if (stack == NULL) {
        return;
    }
    size_t used_bytes = used_stack_bytes(stack, described.call_depth);
    printf("    %s, engine %d: %zu bytes of stack used\n", call_name, (int)work->engine, used_bytes);
    check_stack_depth(context, used_bytes);
    left->on_the_stack += search_the_stack(stack, &described, call_name);
    left->in_the_registers += search_the_registers(&described, call_name);
}

static words_left words_left_by(test_context *context, library_call call, const char *call_name) {
    static subject work;
    shrincs_engine engines[MOST_ENGINES];
    size_t engine_count = engines_of_this_processor(engines);
    words_left left = {0, 0};
    for (size_t engine = 0; engine < engine_count; engine++) {
        prepare(context, &work, engines[engine], SMALL_TREE);
        search_after(context, call, call_name, &work, &left);
    }
    return left;
}

/* The same for the functions whose work depends on the tree, on a large tree of each shape. */
static words_left words_left_by_large_trees(test_context *context) {
    static const struct {
        library_call call;
        const char *name;
    } calls[] = {
        {call_generate_keys, "shrincs_generate_keys"},
        {call_consistency_check_with, "shrincs_secret_key_is_consistent_with"},
        {call_keep_trees, "shrincs_keep_trees"},
        {call_sign_stateful, "shrincs_sign_stateful"},
        {call_sign_stateful_with_trees, "shrincs_sign_stateful, trees kept"},
        {call_sign_stateless_with_trees, "shrincs_sign_stateless, trees kept"},
    };
    static subject prepared, work;
    shrincs_engine engines[MOST_ENGINES];
    size_t engine_count = engines_of_this_processor(engines);
    words_left left = {0, 0};
    for (size_t i = 0; i < 2u * engine_count; i++) {
        prepare(context, &prepared, engines[i / 2u], LARGE_TREES[i % 2u]);
        CHECK(context, shrincs_kept_trees_bytes(prepared.structure) <= sizeof(kept_trees));
        call_keep_trees(&prepared);
        CHECK_INTEGER(context, prepared.status, SHRINCS_OK);
        printf("    a tree of shape %d and depth %d\n", prepared.structure[0], prepared.structure[1]);
        for (size_t call = 0; call < sizeof(calls) / sizeof(calls[0]); call++) {
            work = prepared;
            search_after(context, calls[call].call, calls[call].name, &work, &left);
        }
    }
    return left;
}

/* ---- Jobs, which run on the threads of the caller: each erases what it leaves there. */

/* The jobs of a batch that run on a painted stack: a FORS tree or the first part of the top tree, a part of a layer or
 * of the stateful tree, and the last one. The others run as they come: searching takes most of the time. */
#define FIRST_JOB 0u
#define LATER_JOB 16u

/* One job, as a call of the library that the thread makes. */
typedef struct job_to_run {
    void (*job)(void *job_context, size_t number);
    void *job_context;
    size_t number;
} job_to_run;

static job_to_run next_job;

static void call_next_job(subject *work) {
    (void)work;
    next_job.job(next_job.job_context, next_job.number);
}

/* What the jobs of a call left. */
typedef struct searched_jobs {
    test_context *context;
    subject *work;
    words_left left;
    size_t searched_count;
} searched_jobs;

static void run_and_search_jobs(void *run_context, size_t job_count, void (*job)(void *job_context, size_t number),
                                void *job_context) {
    searched_jobs *jobs = run_context;
    for (size_t number = 0; number < job_count; number++) {
        if (number != FIRST_JOB && number != LATER_JOB && number != job_count - 1u) {
            job(job_context, number);
            continue;
        }
        job_to_run searched = {job, job_context, number};
        next_job = searched;
        thread_work described = {.call = call_next_job, .work = jobs->work};
        const unsigned char *stack = run_on_painted_stack(&described);
        CHECK(jobs->context, stack != NULL);
        if (stack == NULL) {
            return;
        }
        size_t used_bytes = used_stack_bytes(stack, described.call_depth);
        check_stack_depth(jobs->context, used_bytes);
        jobs->left.on_the_stack += search_the_stack(stack, &described, "a job");
        jobs->left.in_the_registers += search_the_registers(&described, "a job");
        jobs->searched_count++;
    }
}

/* The words of secrets that the jobs of the three functions left, on every engine. */
static words_left words_left_by_jobs(test_context *context) {
    static subject work;
    shrincs_engine engines[MOST_ENGINES];
    size_t engine_count = engines_of_this_processor(engines);
    searched_jobs jobs = {.context = context, .work = &work};
    const shrincs_help help = {.run_jobs = run_and_search_jobs, .run_context = &jobs};
    for (size_t engine = 0; engine < engine_count; engine++) {
        prepare(context, &work, engines[engine], SMALL_TREE);
        CHECK_INTEGER(context,
                      shrincs_generate_keys_with_help(work.engine, work.seed, work.structure, &help, work.secret_key,
                                                      work.public_key, NULL, NULL),
                      SHRINCS_OK);
        CHECK_INTEGER(context,
                      shrincs_sign_stateful_with_help(work.engine, work.seed, 0, NULL, 0, work.secret_key,
                                                      SHRINCS_SECRET_KEY_BYTES, &work.reservation, &help,
                                                      work.signature, sizeof(work.signature), &work.signature_length,
                                                      NULL),
                      SHRINCS_OK);
        work.signature_length = 0;
        CHECK_INTEGER(context,
                      shrincs_sign_stateless_with_help(work.engine, work.seed, 0, NULL, 0, work.secret_key,
                                                       SHRINCS_SECRET_KEY_BYTES, NULL, &help, work.signature,
                                                       sizeof(work.signature), &work.signature_length, NULL),
                      SHRINCS_OK);
    }
    CHECK(context, jobs.searched_count >= 9u * engine_count);
    return jobs.left;
}

/* A runner on the thread that called the library. */
static void run_jobs_here(void *run_context, size_t job_count, void (*job)(void *job_context, size_t number),
                          void *job_context) {
    (void)run_context;
    for (size_t number = 0; number < job_count; number++) {
        job(job_context, number);
    }
}

static void call_sign_stateless_with_jobs_here(subject *work) {
    const shrincs_help help = {.run_jobs = run_jobs_here};
    work->status = shrincs_sign_stateless_with_help(work->engine, work->seed, 0, NULL, 0, work->secret_key,
                                                    SHRINCS_SECRET_KEY_BYTES, NULL, &help, work->signature,
                                                    sizeof(work->signature), &work->signature_length, NULL);
}

static void call_generate_keys_with_jobs_here(subject *work) {
    const shrincs_help help = {.run_jobs = run_jobs_here};
    work->status = shrincs_generate_keys_with_help(work->engine, work->seed, work->structure, &help, work->secret_key,
                                                   work->public_key, NULL, NULL);
}

/* The deepest that a call goes on a thread that also runs its jobs. */
static size_t depth_with_jobs_here(test_context *context, library_call call) {
    static subject work;
    prepare(context, &work, SHRINCS_ENGINE_PORTABLE, SMALL_TREE);
    thread_work described = {.call = call, .work = &work};
    const unsigned char *stack = run_on_painted_stack(&described);
    CHECK(context, stack != NULL);
    CHECK_INTEGER(context, work.status, SHRINCS_OK);
    return stack == NULL ? SIZE_MAX : used_stack_bytes(stack, described.call_depth);
}

static void test_neutral_a_thread_that_runs_its_own_jobs_has_the_stack_that_it_needs(test_context *context) {
    size_t signing_bytes = depth_with_jobs_here(context, call_sign_stateless_with_jobs_here);
    size_t making_bytes = depth_with_jobs_here(context, call_generate_keys_with_jobs_here);
    printf("    with its jobs on one thread: %zu bytes of stack to sign, %zu to make a key\n", signing_bytes,
           making_bytes);
    CHECK(context, signing_bytes + LEFT_TO_THE_CALLER_BYTES <= SHRINCS_STACK_WITH_JOBS_BYTES);
    CHECK(context, making_bytes + LEFT_TO_THE_CALLER_BYTES <= SHRINCS_STACK_WITH_JOBS_BYTES);
}

/* Leaves sk_prf in one vector register, and in x18 where a function may change it, as a computation that does not
 * zero them would. On x86-64 it is at both ends of the register: memset itself zeroes the high part with one
 * instruction, and the low one shows that something else has zeroed the registers. */
static void leave_a_secret_in_a_register(subject *work) {
#if defined(__GNUC__) && defined(__aarch64__)
    const unsigned char *message_seed = &work->seed[SHRINCS_HASH_SIZE_BYTES];
#if !SHRINCS_X18_IS_RESERVED
    __asm__ volatile("ldr x18, [%0]" : : "r"(message_seed) : "x18");
#endif
    __asm__ volatile("ldr q21, [%0]" : : "r"(message_seed) : "v21");
#elif defined(__GNUC__) && defined(__x86_64__)
    const unsigned char *secret = &work->seed[SHRINCS_HASH_SIZE_BYTES];
    switch (shrincs_widest_registers()) {
    case SHRINCS_SSE_REGISTERS:
        __asm__ volatile("movups (%0), %%xmm9" : : "r"(secret) : "xmm9");
        break;
    case SHRINCS_AVX_REGISTERS:
        __asm__ volatile("vmovups (%0), %%xmm9\n\t"
                         "vinsertf128 $1, (%0), %%ymm9, %%ymm9"
                         :
                         : "r"(secret)
                         : "xmm9");
        break;
    case SHRINCS_AVX512_REGISTERS:
        __asm__ volatile("vinserti32x4 $0, (%0), %%zmm21, %%zmm21\n\t"
                         "vinserti32x4 $3, (%0), %%zmm21, %%zmm21"
                         :
                         : "r"(secret)
                         : "memory");
        break;
    }
#endif
    work->status = SHRINCS_OK;
}

/* The search of the registers sees a secret that is there. */
static size_t words_found_in_a_register(test_context *context) {
    static subject work;
    prepare(context, &work, SHRINCS_ENGINE_PORTABLE, SMALL_TREE);
    thread_work described = {.call = leave_a_secret_in_a_register, .work = &work};
    CHECK(context, run_on_painted_stack(&described) != NULL);
    return search_the_registers(&described, "the control");
}

static void test_passing_a_secret_left_in_a_register_is_found(test_context *context) {
    CHECK_INTEGER(context, words_found_in_a_register(context) > 0, TEST_READS_REGISTERS);
}

/* More of the stack than pthread_create uses. */
#define HELD_BYTES (16u * 1024u)

/* Leaves sk_prf all over the stack below the function that calls this one, where the next one has its frame. */
static void leave_a_secret_on_the_stack(const subject *work) {
    unsigned char area[HELD_BYTES];
    volatile unsigned char *held = area;
    for (size_t i = 0; i < HELD_BYTES; i++) {
        held[i] = work->seed[SHRINCS_HASH_SIZE_BYTES + i % SHRINCS_HASH_SIZE_BYTES];
    }
}

/* Called through a volatile pointer, so that the area is never in the frame of its caller. */
static void (*const volatile leave_a_secret_below)(const subject *work) = leave_a_secret_on_the_stack;

static void call_nothing(subject *work) {
    work->status = SHRINCS_OK;
}

/* What the thread that makes the other one has on its stack and in its registers is not what the call leaves. */
static void test_neutral_a_call_that_does_nothing_leaves_nothing_of_what_the_test_holds(test_context *context) {
    static subject work;
    prepare(context, &work, SHRINCS_ENGINE_PORTABLE, SMALL_TREE);
    leave_a_secret_below(&work);
    leave_a_secret_in_a_register(&work);
    thread_work described = {.call = call_nothing, .work = &work};
    const unsigned char *stack = run_on_painted_stack(&described);
    CHECK(context, stack != NULL);
    if (stack == NULL) {
        return;
    }
    CHECK_INTEGER(context, search_the_stack(stack, &described, "nothing"), 0);
    CHECK_INTEGER(context, search_the_registers(&described, "nothing"), 0);
}

#if TEST_READS_REGISTERS

/* What the test holds in its own registers is not what a function leaves: the function starts without it. */
static void test_neutral_a_function_starts_without_what_the_test_holds_in_its_registers(test_context *context) {
    uint64_t found[KEPT_REGISTER_WORDS];
    memset(found, 0xff, sizeof(found));
    unsigned char registers[REGISTERS_BYTES];
    fill_kept_registers(UINT64_C(0x5ec2e75ec2e75ec2));
    call_and_read_registers(note_kept_registers, found, registers);
    for (size_t i = 0; i < KEPT_REGISTER_WORDS; i++) {
        CHECK(context, found[i] == 0);
    }
}

#endif

/* A secret read just before the caller wipes its own buffer is not left in a register either. */
static void read_a_secret_then_wipe(subject *work) {
    leave_a_secret_in_a_register(work);
    unsigned char unused[1] = {0};
    shrincs_wipe(unused, sizeof(unused));
}

#ifndef SHRINCS_TEST_WITHOUT_WIPING

static void check_nothing_left(test_context *context, library_call call, const char *call_name) {
    words_left left = words_left_by(context, call, call_name);
    CHECK_INTEGER(context, left.on_the_stack, 0);
    CHECK_INTEGER(context, left.in_the_registers, 0);
}

static void test_derived_making_a_key_leaves_no_secret(test_context *context) {
    check_nothing_left(context, call_generate_keys, "shrincs_generate_keys");
}

static void test_derived_signing_with_a_state_leaves_no_secret(test_context *context) {
    check_nothing_left(context, call_sign_stateful, "shrincs_sign_stateful");
}

static void test_derived_signing_without_state_leaves_no_secret(test_context *context) {
    check_nothing_left(context, call_sign_stateless, "shrincs_sign_stateless");
}

static void test_derived_a_refused_signature_leaves_no_secret(test_context *context) {
    check_nothing_left(context, call_refused_sign_stateless, "shrincs_sign_stateless, refused");
}

static void test_derived_wiping_a_buffer_zeroes_the_registers(test_context *context) {
    static subject work;
    prepare(context, &work, SHRINCS_ENGINE_PORTABLE, SMALL_TREE);
    thread_work described = {.call = read_a_secret_then_wipe, .work = &work};
    CHECK(context, run_on_painted_stack(&described) != NULL);
    CHECK_INTEGER(context, search_the_registers(&described, "shrincs_wipe"), 0);
}

static void test_derived_reading_a_key_leaves_no_secret(test_context *context) {
    check_nothing_left(context, call_public_key, "shrincs_public_key_from_secret_key");
    check_nothing_left(context, call_consistency_check, "shrincs_secret_key_is_consistent");
    check_nothing_left(context, call_state_record_create, "shrincs_state_record_create");
    check_nothing_left(context, call_state_reserve, "shrincs_state_reserve");
}

static void test_derived_every_shape_of_tree_leaves_no_secret(test_context *context) {
    words_left left = words_left_by_large_trees(context);
    CHECK_INTEGER(context, left.on_the_stack, 0);
    CHECK_INTEGER(context, left.in_the_registers, 0);
}

static void test_derived_jobs_leave_no_secret_on_the_threads_of_the_caller(test_context *context) {
    words_left left = words_left_by_jobs(context);
    CHECK_INTEGER(context, left.on_the_stack, 0);
    CHECK_INTEGER(context, left.in_the_registers, 0);
}

#else

static void test_breaking_without_wiping_the_secrets_stay_on_the_threads_of_the_caller(test_context *context) {
    CHECK(context, words_left_by_jobs(context).on_the_stack > 0);
}

/* This also measures how deep the largest trees go: words_left_by_large_trees refuses a call deeper than the scrub. */
static void test_breaking_without_wiping_the_secrets_of_every_shape_of_tree_are_found(test_context *context) {
    CHECK(context, words_left_by_large_trees(context).on_the_stack > 0);
}

/* The three functions that hash the secrets. The others only copy them, and the optimiser may drop
 * a copy nobody reads: finding nothing there says nothing. */
static void test_breaking_without_wiping_the_same_search_finds_the_secrets(test_context *context) {
    CHECK(context, words_left_by(context, call_generate_keys, "shrincs_generate_keys").on_the_stack > 0);
    CHECK(context, words_left_by(context, call_sign_stateful, "shrincs_sign_stateful").on_the_stack > 0);
    CHECK(context, words_left_by(context, call_sign_stateless, "shrincs_sign_stateless").on_the_stack > 0);
    CHECK(context,
          words_left_by(context, call_refused_sign_stateless, "shrincs_sign_stateless, refused").on_the_stack > 0);
}

/* words_left_by refuses a call that goes deeper than what the library writes over: these are the other functions that
 * read the secret key. */
static void test_breaking_without_wiping_a_call_deeper_than_the_scrub_is_refused(test_context *context) {
    words_left_by(context, call_public_key, "shrincs_public_key_from_secret_key");
    words_left_by(context, call_consistency_check, "shrincs_secret_key_is_consistent");
    words_left_by(context, call_state_record_create, "shrincs_state_record_create");
    words_left_by(context, call_state_reserve, "shrincs_state_reserve");
}

static void test_breaking_without_wiping_a_secret_stays_in_a_register(test_context *context) {
    static subject work;
    prepare(context, &work, SHRINCS_ENGINE_PORTABLE, SMALL_TREE);
    thread_work described = {.call = read_a_secret_then_wipe, .work = &work};
    CHECK(context, run_on_painted_stack(&described) != NULL);
    CHECK_INTEGER(context, search_the_registers(&described, "shrincs_wipe") > 0, TEST_READS_REGISTERS);
}

#endif

int main(int argument_count, char **arguments) {
    static const test_case cases[] = {
        TEST_CASE(test_passing_a_secret_left_in_a_register_is_found),
        TEST_CASE(test_neutral_a_call_that_does_nothing_leaves_nothing_of_what_the_test_holds),
#if TEST_READS_REGISTERS
        TEST_CASE(test_neutral_a_function_starts_without_what_the_test_holds_in_its_registers),
#endif
        TEST_CASE(test_neutral_a_thread_that_runs_its_own_jobs_has_the_stack_that_it_needs),
#ifndef SHRINCS_TEST_WITHOUT_WIPING
        TEST_CASE(test_derived_making_a_key_leaves_no_secret),
        TEST_CASE(test_derived_signing_with_a_state_leaves_no_secret),
        TEST_CASE(test_derived_signing_without_state_leaves_no_secret),
        TEST_CASE(test_derived_a_refused_signature_leaves_no_secret),
        TEST_CASE(test_derived_reading_a_key_leaves_no_secret),
        TEST_CASE(test_derived_wiping_a_buffer_zeroes_the_registers),
        TEST_CASE(test_derived_every_shape_of_tree_leaves_no_secret),
        TEST_CASE(test_derived_jobs_leave_no_secret_on_the_threads_of_the_caller),
#else
        TEST_CASE(test_breaking_without_wiping_a_secret_stays_in_a_register),
        TEST_CASE(test_breaking_without_wiping_the_same_search_finds_the_secrets),
        TEST_CASE(test_breaking_without_wiping_a_call_deeper_than_the_scrub_is_refused),
        TEST_CASE(test_breaking_without_wiping_the_secrets_of_every_shape_of_tree_are_found),
        TEST_CASE(test_breaking_without_wiping_the_secrets_stay_on_the_threads_of_the_caller),
#endif
    };
    const char *filter = argument_count > 1 ? arguments[1] : NULL;
    return test_run_suite("wiping", cases, TEST_CASE_COUNT(cases), filter);
}

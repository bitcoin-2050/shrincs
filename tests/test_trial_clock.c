/* Copyright (c) 2026 Mounir R'Quiba. MIT license, see LICENSE. https://bitcoin2050.org */

/* What the constant-time trial stands on: the clock that it reads, the rounds that give each place its secrets, and the
 * test that raises the alarm. A branch costs a few nanoseconds: a clock that counts in microseconds hides it. */
#include "../benchmarks/dudect.h"
#include "support/test_framework.h"

#include <string.h>

#define TEST_SEED UINT64_C(0x2026122500310031)
#define TEST_ROUNDS 400u
#define TEST_MEASUREMENTS (TEST_ROUNDS * DUDECT_PLACE_COUNT)
/* Times that spread over 16 ns, as those of a real machine do. */
#define TEST_BASE_TIME_NS 100.0
#define TEST_TIME_SPREAD_NS 16u

typedef enum test_drawing {
    EACH_ROUND,
    ONCE
} test_drawing;

/* What makes some measurements longer. */
typedef struct test_delays {
    double of_the_random_class_ns;
    /* Added at one place out of two, drawn at random. */
    double of_a_slow_place_ns;
} test_delays;

/* The result of times made up here, with places whose contents are drawn before each round, or once for all. */
static dudect_result result_of(const test_delays *delays, test_drawing drawing) {
    static double times_ns[TEST_MEASUREMENTS];
    static unsigned char classes[TEST_MEASUREMENTS];
    uint64_t random_state = TEST_SEED;
    double place_delays_ns[DUDECT_PLACE_COUNT];
    for (size_t place = 0; place < DUDECT_PLACE_COUNT; place++) {
        place_delays_ns[place] = (double)(dudect_next_random(&random_state) & 1u) * delays->of_a_slow_place_ns;
    }
    dudect_content contents[DUDECT_PLACE_COUNT];
    dudect_draw_round(contents, &random_state);
    for (size_t i = 0; i < TEST_MEASUREMENTS; i++) {
        size_t place = i % DUDECT_PLACE_COUNT;
        if (place == 0 && drawing == EACH_ROUND) {
            dudect_draw_round(contents, &random_state);
        }
        double noise_ns = (double)(dudect_next_random(&random_state) % TEST_TIME_SPREAD_NS);
        double class_delay_ns =
            contents[place].secret_class == DUDECT_RANDOM_CLASS ? delays->of_the_random_class_ns : 0.0;
        times_ns[i] = TEST_BASE_TIME_NS + noise_ns + place_delays_ns[place] + class_delay_ns;
        classes[i] = (unsigned char)contents[place].secret_class;
    }
    return dudect_compare_classes(times_ns, classes, TEST_MEASUREMENTS);
}

/* What the trial did with each place. */
typedef struct place_record {
    size_t secrets_put[DUDECT_CLASS_COUNT];
    size_t calls;
} place_record;

static void record_secret(void *operation_context, size_t place, const dudect_content *content) {
    place_record *records = (place_record *)operation_context;
    records[place].secrets_put[content->secret_class]++;
}

static void record_call(void *operation_context, size_t place) {
    place_record *records = (place_record *)operation_context;
    records[place].calls++;
}

static void test_passing_each_place_is_timed_once_in_each_round(test_context *context) {
    place_record records[DUDECT_PLACE_COUNT];
    memset(records, 0, sizeof(records));
    const dudect_case recorded = {"", 0, record_secret, record_call, records};
    uint64_t random_state = TEST_SEED;
    (void)dudect_measure(&recorded, TEST_MEASUREMENTS, &random_state);
    for (size_t place = 0; place < DUDECT_PLACE_COUNT; place++) {
        CHECK(context, records[place].calls == TEST_ROUNDS);
        CHECK(context,
              records[place].secrets_put[DUDECT_FIXED_CLASS] + records[place].secrets_put[DUDECT_RANDOM_CLASS] ==
                  TEST_ROUNDS);
    }
}

static void test_breaking_a_class_that_takes_longer_raises_the_alarm(test_context *context) {
    const test_delays delays = {0.5, 0.0};
    const dudect_result result = result_of(&delays, EACH_ROUND);
    CHECK(context, dudect_is_alarming(&result));
}

/* Why each round draws anew: with one draw for all the rounds, the classes do not share the slow places evenly. */
static void test_breaking_slow_places_raise_the_alarm_when_their_class_never_changes(test_context *context) {
    const test_delays delays = {0.0, 4.0};
    const dudect_result result = result_of(&delays, ONCE);
    CHECK(context, dudect_is_alarming(&result));
}

static void test_neutral_slow_places_raise_no_alarm(test_context *context) {
    const test_delays delays = {0.0, 4.0};
    const dudect_result result = result_of(&delays, EACH_ROUND);
    CHECK(context, !dudect_is_alarming(&result));
}

static void test_neutral_two_classes_that_take_the_same_time_raise_no_alarm(test_context *context) {
    const test_delays delays = {0.0, 0.0};
    const dudect_result result = result_of(&delays, EACH_ROUND);
    CHECK(context, !dudect_is_alarming(&result));
}

/* The other way round, from the place to the class: each one holds both, about as often. */
static void test_inverse_each_place_holds_both_classes_in_turn(test_context *context) {
    size_t random_rounds[DUDECT_PLACE_COUNT] = {0};
    uint64_t random_state = TEST_SEED;
    for (size_t round = 0; round < TEST_ROUNDS; round++) {
        dudect_content contents[DUDECT_PLACE_COUNT];
        dudect_draw_round(contents, &random_state);
        for (size_t place = 0; place < DUDECT_PLACE_COUNT; place++) {
            random_rounds[place] += contents[place].secret_class == DUDECT_RANDOM_CLASS ? 1u : 0u;
            CHECK(context, contents[place].random_secret < DUDECT_RANDOM_SECRET_COUNT);
        }
    }
    for (size_t place = 0; place < DUDECT_PLACE_COUNT; place++) {
        CHECK(context, random_rounds[place] > TEST_ROUNDS * 2u / 5u && random_rounds[place] < TEST_ROUNDS * 3u / 5u);
    }
}

static void test_derived_the_clock_is_as_fine_as_the_trial_wants(test_context *context) {
    CHECK(context, timing_clock_step_ns() <= DUDECT_COARSEST_CLOCK_STEP_NS);
}

static void test_derived_the_same_seed_draws_the_same_round(test_context *context) {
    dudect_content rounds[3][DUDECT_PLACE_COUNT];
    uint64_t random_state = TEST_SEED;
    dudect_draw_round(rounds[0], &random_state);
    dudect_draw_round(rounds[1], &random_state);
    random_state = TEST_SEED;
    dudect_draw_round(rounds[2], &random_state);
    size_t places_repeated = 0;
    for (size_t place = 0; place < DUDECT_PLACE_COUNT; place++) {
        CHECK(context, rounds[2][place].secret_class == rounds[0][place].secret_class);
        CHECK(context, rounds[2][place].random_secret == rounds[0][place].random_secret);
        places_repeated += rounds[1][place].random_secret == rounds[0][place].random_secret ? 1u : 0u;
    }
    CHECK(context, places_repeated < DUDECT_PLACE_COUNT / 2u);
}

int main(int argument_count, char **arguments) {
    static const test_case cases[] = {
        TEST_CASE(test_passing_each_place_is_timed_once_in_each_round),
        TEST_CASE(test_breaking_a_class_that_takes_longer_raises_the_alarm),
        TEST_CASE(test_breaking_slow_places_raise_the_alarm_when_their_class_never_changes),
        TEST_CASE(test_neutral_slow_places_raise_no_alarm),
        TEST_CASE(test_neutral_two_classes_that_take_the_same_time_raise_no_alarm),
        TEST_CASE(test_inverse_each_place_holds_both_classes_in_turn),
        TEST_CASE(test_derived_the_clock_is_as_fine_as_the_trial_wants),
        TEST_CASE(test_derived_the_same_seed_draws_the_same_round),
    };
    const char *filter = argument_count > 1 ? arguments[1] : NULL;
    return test_run_suite("trial_clock", cases, TEST_CASE_COUNT(cases), filter);
}

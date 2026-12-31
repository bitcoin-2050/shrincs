/* Copyright (c) 2026 Mounir R'Quiba. MIT license, see LICENSE. https://bitcoin2050.org */

/*
 * A stack that can be read once a function is over, on Windows: that of a fiber, which stays in memory as the function
 * left it. A thread of Windows takes its stack away when it ends, and nobody can choose where that stack is.
 */
#ifndef FIBER_STACK_H
#define FIBER_STACK_H

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>

#include <stddef.h>
#include <string.h>

/* The end of the stack, where the fiber stands while it is painted. */
#define FIBER_OWN_BYTES (16u * 1024u)

typedef struct fiber_work {
    void (*function)(void *argument);
    void *argument;
    /* The fiber that waits for this one. */
    void *caller;
    unsigned char *end_of_stack;
} fiber_work;

static void CALLBACK fiber_main(void *argument) {
    fiber_work *work = (fiber_work *)argument;
    ULONG_PTR lowest = 0;
    ULONG_PTR end = 0;
    GetCurrentThreadStackLimits(&lowest, &end);
    work->end_of_stack = (unsigned char *)end;
    /* The caller paints the stack meanwhile. */
    SwitchToFiber(work->caller);
    work->function(work->argument);
    /* A fiber that returns ends the whole thread. */
    SwitchToFiber(work->caller);
}

/* Paints the last `length_bytes` of the stack of a new fiber, then runs the function on it. Returns where these bytes
 * start: they stay until the next call. NULL when no fiber could be made. */
static unsigned char *run_on_a_fiber(void (*function)(void *argument), void *argument, size_t length_bytes, int paint) {
    static void *fiber = NULL;
    fiber_work work = {function, argument, NULL, NULL};
    if (fiber != NULL) {
        DeleteFiber(fiber);
    }
    /* Twice the length, in memory from the start: the page that Windows guards is not in what is painted. */
    fiber = CreateFiberEx(2u * length_bytes, 2u * length_bytes, 0, fiber_main, &work);
    work.caller = IsThreadAFiber() ? GetCurrentFiber() : ConvertThreadToFiber(NULL);
    if (fiber == NULL || work.caller == NULL) {
        return NULL;
    }
    SwitchToFiber(fiber);
    unsigned char *stack = work.end_of_stack - length_bytes;
    memset(stack, paint, length_bytes - FIBER_OWN_BYTES);
    SwitchToFiber(fiber);
    return stack;
}

#endif

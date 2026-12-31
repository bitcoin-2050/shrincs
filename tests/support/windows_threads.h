/* Copyright (c) 2026 Mounir R'Quiba. MIT license, see LICENSE. https://bitcoin2050.org */

/*
 * The functions of POSIX threads that the tests call, on the threads of Windows: the tests are the same on every
 * system.
 */
#ifndef WINDOWS_THREADS_H
#define WINDOWS_THREADS_H

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>

#include <stddef.h>

/* The system refuses no size: it rounds it up to its own step of 64 KiB. */
#define PTHREAD_STACK_MIN 1

typedef CRITICAL_SECTION pthread_mutex_t;

typedef struct pthread_attr_t {
    size_t stack_bytes;
} pthread_attr_t;

/* A thread, and what it runs. The caller keeps it where it is until the thread is over. */
typedef struct pthread_t {
    HANDLE handle;
    void *(*work)(void *argument);
    void *argument;
} pthread_t;

static inline int pthread_mutex_init(pthread_mutex_t *lock, const void *attributes) {
    (void)attributes;
    InitializeCriticalSection(lock);
    return 0;
}

static inline void pthread_mutex_lock(pthread_mutex_t *lock) {
    EnterCriticalSection(lock);
}

static inline void pthread_mutex_unlock(pthread_mutex_t *lock) {
    LeaveCriticalSection(lock);
}

static inline void pthread_mutex_destroy(pthread_mutex_t *lock) {
    DeleteCriticalSection(lock);
}

static inline int pthread_attr_init(pthread_attr_t *attributes) {
    attributes->stack_bytes = 0;
    return 0;
}

static inline int pthread_attr_setstacksize(pthread_attr_t *attributes, size_t stack_bytes) {
    attributes->stack_bytes = stack_bytes;
    return 0;
}

static inline void pthread_attr_destroy(pthread_attr_t *attributes) {
    (void)attributes;
}

static DWORD WINAPI windows_thread_main(void *argument) {
    pthread_t *thread = (pthread_t *)argument;
    (void)thread->work(thread->argument);
    return 0;
}

/* Without attributes, the thread has the stack that the system gives to all. */
static inline int pthread_create(pthread_t *thread, const pthread_attr_t *attributes, void *(*work)(void *argument),
                                 void *argument) {
    thread->work = work;
    thread->argument = argument;
    size_t stack_bytes = attributes == NULL ? 0 : attributes->stack_bytes;
    thread->handle =
        CreateThread(NULL, stack_bytes, windows_thread_main, thread, STACK_SIZE_PARAM_IS_A_RESERVATION, NULL);
    return thread->handle == NULL ? -1 : 0;
}

static inline int pthread_join(pthread_t thread, void **answer) {
    (void)answer;
    int is_over = WaitForSingleObject(thread.handle, INFINITE) == WAIT_OBJECT_0;
    return CloseHandle(thread.handle) && is_over ? 0 : -1;
}

#endif

/* Copyright (c) 2026 Mounir R'Quiba. MIT license, see LICENSE. https://bitcoin2050.org */

/*
 * The vector registers that a program may use on this x86-64 processor: those it has, and that the system keeps when it
 * passes from one program to another. Asked before they are zeroed (registers.h), and before the engine on AVX2 is
 * chosen (sha256_avx2_lanes.h).
 */
#ifndef SHRINCS_VECTOR_REGISTERS_H
#define SHRINCS_VECTOR_REGISTERS_H

#if defined(__GNUC__) && defined(__x86_64__)

#include <cpuid.h>
#include <stddef.h>
#include <stdint.h>

/* CPUID bits, and the state components of XCR0 (Intel SDM, volume 2, "CPUID" and "XGETBV"). The system
 * says in XCR0 which registers it saves: the others cannot be used. */
#define SHRINCS_CPUID_ECX_OSXSAVE (1u << 27)
#define SHRINCS_CPUID_ECX_AVX (1u << 28)
#define SHRINCS_CPUID_EBX_AVX512F (1u << 16)
#define SHRINCS_XCR0_AVX_STATE 0x06u
#define SHRINCS_XCR0_AVX512_STATE 0xe6u

/* The widest vector registers in use. */
typedef enum shrincs_vector_registers {
    SHRINCS_SSE_REGISTERS,
    SHRINCS_AVX_REGISTERS,
    SHRINCS_AVX512_REGISTERS
} shrincs_vector_registers;

static shrincs_vector_registers shrincs_widest_registers(void) {
    unsigned int eax = 0;
    unsigned int ebx = 0;
    unsigned int ecx = 0;
    unsigned int edx = 0;
    if (!__get_cpuid(1u, &eax, &ebx, &ecx, &edx)) {
        return SHRINCS_SSE_REGISTERS;
    }
    if ((ecx & SHRINCS_CPUID_ECX_OSXSAVE) == 0 || (ecx & SHRINCS_CPUID_ECX_AVX) == 0) {
        return SHRINCS_SSE_REGISTERS;
    }
    uint32_t saved_states = 0;
    uint32_t high_half = 0;
    __asm__ volatile("xgetbv" : "=a"(saved_states), "=d"(high_half) : "c"(0));
    (void)high_half;
    if ((saved_states & SHRINCS_XCR0_AVX_STATE) != SHRINCS_XCR0_AVX_STATE) {
        return SHRINCS_SSE_REGISTERS;
    }
    if ((saved_states & SHRINCS_XCR0_AVX512_STATE) != SHRINCS_XCR0_AVX512_STATE ||
        (unsigned int)__get_cpuid_max(0, NULL) < 7u) { /* an int in the headers of older Clangs */
        return SHRINCS_AVX_REGISTERS;
    }
    __cpuid_count(7u, 0, eax, ebx, ecx, edx);
    return (ebx & SHRINCS_CPUID_EBX_AVX512F) != 0 ? SHRINCS_AVX512_REGISTERS : SHRINCS_AVX_REGISTERS;
}

#endif

#endif

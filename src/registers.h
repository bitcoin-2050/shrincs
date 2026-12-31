/* Copyright (c) 2026 Mounir R'Quiba. MIT license, see LICENSE. https://bitcoin2050.org */

/*
 * Zeroing the registers a computation on secrets used.
 *
 * A function gives back the registers its caller owns, and leaves in the others whatever it worked on. The
 * caller may then write them to its own stack: `printf`, for one, saves the vector registers before it knows
 * whether it needs them. C cannot name a register, so this is assembly, for GCC and Clang on AArch64 and
 * x86-64: the registers that the calling convention lets a function change, all of them.
 *
 * On x86-64, the memcpy of the C library may use wider registers than the library was compiled for. Those the
 * processor has are found at run time and zeroed too.
 *
 * With another compiler or processor nothing is zeroed here, and SHRINCS_CLEARS_REGISTERS is 0.
 */
#ifndef SHRINCS_REGISTERS_H
#define SHRINCS_REGISTERS_H

#if defined(__GNUC__) && defined(__aarch64__)

#define SHRINCS_CLEARS_REGISTERS 1

/* x18 is one more register for a function to work in, on Linux for one, but on the systems that keep it for
 * themselves and in a build that keeps the return addresses in a stack it points to. A build made with
 * -ffixed-x18 defines SHRINCS_X18_IS_RESERVED to 1. */
#if !defined(SHRINCS_X18_IS_RESERVED)
#if defined(__APPLE__) || defined(__ANDROID__) || defined(__Fuchsia__) || defined(_WIN32)
#define SHRINCS_X18_IS_RESERVED 1
#elif defined(__has_feature)
#if __has_feature(shadow_call_stack)
#define SHRINCS_X18_IS_RESERVED 1
#endif
#endif
#endif
#if !defined(SHRINCS_X18_IS_RESERVED)
#define SHRINCS_X18_IS_RESERVED 0
#endif

#if SHRINCS_X18_IS_RESERVED
#define SHRINCS_ZERO_X18_IF_FREE ""
#define SHRINCS_X18_IF_FREE
#else
#define SHRINCS_ZERO_X18_IF_FREE "mov x18, xzr\n\t"
#define SHRINCS_X18_IF_FREE "x18",
#endif

/* x0 to x17, x18 where it is free, v0 to v7 and v16 to v31. A write to the 128 bits of a vector register also
 * zeroes what SVE adds above them. Of v8 to v15, a function gives back the low half, and the high half is zeroed
 * by the load that restores it. */
static void shrincs_clear_registers(void) {
    __asm__ volatile("mov x0, xzr\n\t"
                     "mov x1, xzr\n\t"
                     "mov x2, xzr\n\t"
                     "mov x3, xzr\n\t"
                     "mov x4, xzr\n\t"
                     "mov x5, xzr\n\t"
                     "mov x6, xzr\n\t"
                     "mov x7, xzr\n\t"
                     "mov x8, xzr\n\t"
                     "mov x9, xzr\n\t"
                     "mov x10, xzr\n\t"
                     "mov x11, xzr\n\t"
                     "mov x12, xzr\n\t"
                     "mov x13, xzr\n\t"
                     "mov x14, xzr\n\t"
                     "mov x15, xzr\n\t"
                     "mov x16, xzr\n\t"
                     "mov x17, xzr\n\t" SHRINCS_ZERO_X18_IF_FREE "movi v0.2d, #0\n\t"
                     "movi v1.2d, #0\n\t"
                     "movi v2.2d, #0\n\t"
                     "movi v3.2d, #0\n\t"
                     "movi v4.2d, #0\n\t"
                     "movi v5.2d, #0\n\t"
                     "movi v6.2d, #0\n\t"
                     "movi v7.2d, #0\n\t"
                     "movi v16.2d, #0\n\t"
                     "movi v17.2d, #0\n\t"
                     "movi v18.2d, #0\n\t"
                     "movi v19.2d, #0\n\t"
                     "movi v20.2d, #0\n\t"
                     "movi v21.2d, #0\n\t"
                     "movi v22.2d, #0\n\t"
                     "movi v23.2d, #0\n\t"
                     "movi v24.2d, #0\n\t"
                     "movi v25.2d, #0\n\t"
                     "movi v26.2d, #0\n\t"
                     "movi v27.2d, #0\n\t"
                     "movi v28.2d, #0\n\t"
                     "movi v29.2d, #0\n\t"
                     "movi v30.2d, #0\n\t"
                     "movi v31.2d, #0\n\t"
                     :
                     :
                     : "x0", "x1", "x2", "x3", "x4", "x5", "x6", "x7", "x8", "x9", "x10", "x11", "x12", "x13", "x14",
                       "x15", "x16", "x17", SHRINCS_X18_IF_FREE "v0", "v1", "v2", "v3", "v4", "v5", "v6", "v7", "v16",
                       "v17", "v18", "v19", "v20", "v21", "v22", "v23", "v24", "v25", "v26", "v27", "v28", "v29", "v30",
                       "v31");
}

#elif defined(__GNUC__) && defined(__x86_64__)

#define SHRINCS_CLEARS_REGISTERS 1

#include "vector_registers.h"

/* zmm16 to zmm31, which only AVX-512 has. A library compiled without it cannot name them as changed, and has
 * nothing in them. */
static void shrincs_clear_avx512_registers(void) {
    __asm__ volatile("vpxorq %%zmm16, %%zmm16, %%zmm16\n\t"
                     "vpxorq %%zmm17, %%zmm17, %%zmm17\n\t"
                     "vpxorq %%zmm18, %%zmm18, %%zmm18\n\t"
                     "vpxorq %%zmm19, %%zmm19, %%zmm19\n\t"
                     "vpxorq %%zmm20, %%zmm20, %%zmm20\n\t"
                     "vpxorq %%zmm21, %%zmm21, %%zmm21\n\t"
                     "vpxorq %%zmm22, %%zmm22, %%zmm22\n\t"
                     "vpxorq %%zmm23, %%zmm23, %%zmm23\n\t"
                     "vpxorq %%zmm24, %%zmm24, %%zmm24\n\t"
                     "vpxorq %%zmm25, %%zmm25, %%zmm25\n\t"
                     "vpxorq %%zmm26, %%zmm26, %%zmm26\n\t"
                     "vpxorq %%zmm27, %%zmm27, %%zmm27\n\t"
                     "vpxorq %%zmm28, %%zmm28, %%zmm28\n\t"
                     "vpxorq %%zmm29, %%zmm29, %%zmm29\n\t"
                     "vpxorq %%zmm30, %%zmm30, %%zmm30\n\t"
                     "vpxorq %%zmm31, %%zmm31, %%zmm31\n\t"
                     :
                     :
                     :
#if defined(__AVX512F__)
                     "xmm16", "xmm17", "xmm18", "xmm19", "xmm20", "xmm21", "xmm22", "xmm23", "xmm24", "xmm25", "xmm26",
                     "xmm27", "xmm28", "xmm29", "xmm30", "xmm31"
#else
                     "memory"
#endif
    );
}

/* rax, rcx, rdx, rsi, rdi, r8 to r11, and every vector register the processor has, at its full width. */
static void shrincs_clear_registers(void) {
    shrincs_vector_registers widest = shrincs_widest_registers();
    if (widest == SHRINCS_AVX512_REGISTERS) {
        shrincs_clear_avx512_registers();
    }
    if (widest != SHRINCS_SSE_REGISTERS) {
        __asm__ volatile("vzeroall"
                         :
                         :
                         : "xmm0", "xmm1", "xmm2", "xmm3", "xmm4", "xmm5", "xmm6", "xmm7", "xmm8", "xmm9", "xmm10",
                           "xmm11", "xmm12", "xmm13", "xmm14", "xmm15");
    }
    __asm__ volatile("pxor %%xmm0, %%xmm0\n\t"
                     "pxor %%xmm1, %%xmm1\n\t"
                     "pxor %%xmm2, %%xmm2\n\t"
                     "pxor %%xmm3, %%xmm3\n\t"
                     "pxor %%xmm4, %%xmm4\n\t"
                     "pxor %%xmm5, %%xmm5\n\t"
                     "pxor %%xmm6, %%xmm6\n\t"
                     "pxor %%xmm7, %%xmm7\n\t"
                     "pxor %%xmm8, %%xmm8\n\t"
                     "pxor %%xmm9, %%xmm9\n\t"
                     "pxor %%xmm10, %%xmm10\n\t"
                     "pxor %%xmm11, %%xmm11\n\t"
                     "pxor %%xmm12, %%xmm12\n\t"
                     "pxor %%xmm13, %%xmm13\n\t"
                     "pxor %%xmm14, %%xmm14\n\t"
                     "pxor %%xmm15, %%xmm15\n\t"
                     "xorl %%eax, %%eax\n\t"
                     "xorl %%ecx, %%ecx\n\t"
                     "xorl %%edx, %%edx\n\t"
                     "xorl %%esi, %%esi\n\t"
                     "xorl %%edi, %%edi\n\t"
                     "xorl %%r8d, %%r8d\n\t"
                     "xorl %%r9d, %%r9d\n\t"
                     "xorl %%r10d, %%r10d\n\t"
                     "xorl %%r11d, %%r11d\n\t"
                     :
                     :
                     : "rax", "rcx", "rdx", "rsi", "rdi", "r8", "r9", "r10", "r11", "xmm0", "xmm1", "xmm2", "xmm3",
                       "xmm4", "xmm5", "xmm6", "xmm7", "xmm8", "xmm9", "xmm10", "xmm11", "xmm12", "xmm13", "xmm14",
                       "xmm15", "cc");
}

#else

#define SHRINCS_CLEARS_REGISTERS 0

static void shrincs_clear_registers(void) {
}

#endif

#endif

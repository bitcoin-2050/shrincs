/* Copyright (c) 2026 Mounir R'Quiba. MIT license, see LICENSE. https://bitcoin2050.org */

/*
 * What a function leaves in the registers of the processor.
 *
 * C cannot see a register, so the call and the reading are one piece of assembly: nothing runs between
 * the return of the function and the copy. The registers read are all those a function may change,
 * those it must give back included.
 *
 * Those it must give back start from zero: a function writes them to its stack first, and a thread is born with what
 * they held in the one that made it, a secret of the test for one. What the compiler has in some of them waits in the
 * first bytes of `registers`, which the reading then writes over.
 */
#ifndef SHRINCS_TEST_REGISTERS_H
#define SHRINCS_TEST_REGISTERS_H

#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include "../../src/registers.h"

typedef void (*observed_call)(void *argument);

#if defined(__GNUC__) && defined(__aarch64__)

#define TEST_READS_REGISTERS 1
/* x0 to x18, then v0 to v31. */
#define REGISTERS_BYTES (19u * 8u + 32u * 16u)

static void call_and_read_registers(observed_call call, void *argument, unsigned char registers[REGISTERS_BYTES]) {
    register observed_call function __asm__("x9") = call;
    register void *first_argument __asm__("x0") = argument;
    register unsigned char *destination __asm__("x20") = registers;
    __asm__ volatile("stp x19, x29, [x20]\n\t"
                     "mov x19, xzr\n\t"
                     "mov x21, xzr\n\t"
                     "mov x22, xzr\n\t"
                     "mov x23, xzr\n\t"
                     "mov x24, xzr\n\t"
                     "mov x25, xzr\n\t"
                     "mov x26, xzr\n\t"
                     "mov x27, xzr\n\t"
                     "mov x28, xzr\n\t"
                     "mov x29, xzr\n\t"
                     "movi v8.2d, #0\n\t"
                     "movi v9.2d, #0\n\t"
                     "movi v10.2d, #0\n\t"
                     "movi v11.2d, #0\n\t"
                     "movi v12.2d, #0\n\t"
                     "movi v13.2d, #0\n\t"
                     "movi v14.2d, #0\n\t"
                     "movi v15.2d, #0\n\t"
                     "blr x9\n\t"
                     "ldp x19, x29, [x20]\n\t"
                     "stp x0, x1, [x20], #16\n\t"
                     "stp x2, x3, [x20], #16\n\t"
                     "stp x4, x5, [x20], #16\n\t"
                     "stp x6, x7, [x20], #16\n\t"
                     "stp x8, x9, [x20], #16\n\t"
                     "stp x10, x11, [x20], #16\n\t"
                     "stp x12, x13, [x20], #16\n\t"
                     "stp x14, x15, [x20], #16\n\t"
                     "stp x16, x17, [x20], #16\n\t"
                     "str x18, [x20], #8\n\t"
                     "st1 {v0.16b, v1.16b, v2.16b, v3.16b}, [x20], #64\n\t"
                     "st1 {v4.16b, v5.16b, v6.16b, v7.16b}, [x20], #64\n\t"
                     "st1 {v8.16b, v9.16b, v10.16b, v11.16b}, [x20], #64\n\t"
                     "st1 {v12.16b, v13.16b, v14.16b, v15.16b}, [x20], #64\n\t"
                     "st1 {v16.16b, v17.16b, v18.16b, v19.16b}, [x20], #64\n\t"
                     "st1 {v20.16b, v21.16b, v22.16b, v23.16b}, [x20], #64\n\t"
                     "st1 {v24.16b, v25.16b, v26.16b, v27.16b}, [x20], #64\n\t"
                     "st1 {v28.16b, v29.16b, v30.16b, v31.16b}, [x20], #64\n\t"
                     : "+r"(function), "+r"(first_argument), "+r"(destination)
                     :
                     : "x1", "x2", "x3", "x4", "x5", "x6", "x7", "x8", "x10", "x11", "x12", "x13", "x14", "x15", "x16",
                       "x17", SHRINCS_X18_IF_FREE "x21", "x22", "x23", "x24", "x25", "x26", "x27", "x28", "x30", "v0",
                       "v1", "v2", "v3", "v4", "v5", "v6", "v7", "v8", "v9", "v10", "v11", "v12", "v13", "v14", "v15",
                       "v16", "v17", "v18", "v19", "v20", "v21", "v22", "v23", "v24", "v25", "v26", "v27", "v28", "v29",
                       "v30", "v31", "cc", "memory");
}

/* Those that a function must give back, but the ones that this file and the compiler use. */
#define KEPT_REGISTER_WORDS 16u

/* Leaves a word in each of them, as a test that has a secret in its hands may: in the function that calls this one. */
static inline __attribute__((always_inline)) void fill_kept_registers(uint64_t word) {
    __asm__ volatile("mov x21, %0\n\t"
                     "mov x22, %0\n\t"
                     "mov x23, %0\n\t"
                     "mov x24, %0\n\t"
                     "mov x25, %0\n\t"
                     "mov x26, %0\n\t"
                     "mov x27, %0\n\t"
                     "mov x28, %0\n\t"
                     "fmov d8, %0\n\t"
                     "fmov d9, %0\n\t"
                     "fmov d10, %0\n\t"
                     "fmov d11, %0\n\t"
                     "fmov d12, %0\n\t"
                     "fmov d13, %0\n\t"
                     "fmov d14, %0\n\t"
                     "fmov d15, %0\n\t"
                     :
                     : "r"(word)
                     : "x21", "x22", "x23", "x24", "x25", "x26", "x27", "x28", "v8", "v9", "v10", "v11", "v12", "v13",
                       "v14", "v15");
}

/* Writes what a function finds in them when it starts to the words of `argument`. */
static inline void note_kept_registers(void *argument) {
    __asm__ volatile("stp x21, x22, [%0]\n\t"
                     "stp x23, x24, [%0, #16]\n\t"
                     "stp x25, x26, [%0, #32]\n\t"
                     "stp x27, x28, [%0, #48]\n\t"
                     "stp d8, d9, [%0, #64]\n\t"
                     "stp d10, d11, [%0, #80]\n\t"
                     "stp d12, d13, [%0, #96]\n\t"
                     "stp d14, d15, [%0, #112]\n\t"
                     :
                     : "r"(argument)
                     : "memory");
}

#elif defined(__GNUC__) && defined(__x86_64__)

#define TEST_READS_REGISTERS 1
/* rax, rcx, rdx, rsi, rdi and r8 to r11; xmm0 to xmm15; where the processor has them, the high halves of
 * ymm0 to ymm15, then zmm16 to zmm31. */
#define REGISTERS_BYTES (9u * 8u + 16u * 16u + 16u * 16u + 16u * 64u)

/* The call goes below the 128 bytes that a function may use under its stack pointer. */
static void call_and_read_registers(observed_call call, void *argument, unsigned char registers[REGISTERS_BYTES]) {
    register unsigned char *destination __asm__("r12") = registers;
    register void *stack_pointer __asm__("r13") = NULL;
    register int widest __asm__("r14") = (int)shrincs_widest_registers();
    memset(registers, 0, REGISTERS_BYTES);
    __asm__ volatile("movq %%rsp, %%r13\n\t"
                     "subq $128, %%rsp\n\t"
                     "andq $-64, %%rsp\n\t"
                     "movq %%rbp, 0(%%r12)\n\t"
                     "xorl %%ebp, %%ebp\n\t"
                     "xorl %%ebx, %%ebx\n\t"
                     "xorl %%r15d, %%r15d\n\t"
                     "callq *%%rax\n\t"
                     "movq 0(%%r12), %%rbp\n\t"
                     "movq %%r13, %%rsp\n\t"
                     "movq %%rax, 0(%%r12)\n\t"
                     "movq %%rcx, 8(%%r12)\n\t"
                     "movq %%rdx, 16(%%r12)\n\t"
                     "movq %%rsi, 24(%%r12)\n\t"
                     "movq %%rdi, 32(%%r12)\n\t"
                     "movq %%r8, 40(%%r12)\n\t"
                     "movq %%r9, 48(%%r12)\n\t"
                     "movq %%r10, 56(%%r12)\n\t"
                     "movq %%r11, 64(%%r12)\n\t"
                     "movups %%xmm0, 72(%%r12)\n\t"
                     "movups %%xmm1, 88(%%r12)\n\t"
                     "movups %%xmm2, 104(%%r12)\n\t"
                     "movups %%xmm3, 120(%%r12)\n\t"
                     "movups %%xmm4, 136(%%r12)\n\t"
                     "movups %%xmm5, 152(%%r12)\n\t"
                     "movups %%xmm6, 168(%%r12)\n\t"
                     "movups %%xmm7, 184(%%r12)\n\t"
                     "movups %%xmm8, 200(%%r12)\n\t"
                     "movups %%xmm9, 216(%%r12)\n\t"
                     "movups %%xmm10, 232(%%r12)\n\t"
                     "movups %%xmm11, 248(%%r12)\n\t"
                     "movups %%xmm12, 264(%%r12)\n\t"
                     "movups %%xmm13, 280(%%r12)\n\t"
                     "movups %%xmm14, 296(%%r12)\n\t"
                     "movups %%xmm15, 312(%%r12)\n\t"
                     "cmpl $1, %%r14d\n\t"
                     "jb 1f\n\t"
                     "vextractf128 $1, %%ymm0, 328(%%r12)\n\t"
                     "vextractf128 $1, %%ymm1, 344(%%r12)\n\t"
                     "vextractf128 $1, %%ymm2, 360(%%r12)\n\t"
                     "vextractf128 $1, %%ymm3, 376(%%r12)\n\t"
                     "vextractf128 $1, %%ymm4, 392(%%r12)\n\t"
                     "vextractf128 $1, %%ymm5, 408(%%r12)\n\t"
                     "vextractf128 $1, %%ymm6, 424(%%r12)\n\t"
                     "vextractf128 $1, %%ymm7, 440(%%r12)\n\t"
                     "vextractf128 $1, %%ymm8, 456(%%r12)\n\t"
                     "vextractf128 $1, %%ymm9, 472(%%r12)\n\t"
                     "vextractf128 $1, %%ymm10, 488(%%r12)\n\t"
                     "vextractf128 $1, %%ymm11, 504(%%r12)\n\t"
                     "vextractf128 $1, %%ymm12, 520(%%r12)\n\t"
                     "vextractf128 $1, %%ymm13, 536(%%r12)\n\t"
                     "vextractf128 $1, %%ymm14, 552(%%r12)\n\t"
                     "vextractf128 $1, %%ymm15, 568(%%r12)\n\t"
                     "cmpl $2, %%r14d\n\t"
                     "jb 1f\n\t"
                     "vmovups %%zmm16, 584(%%r12)\n\t"
                     "vmovups %%zmm17, 648(%%r12)\n\t"
                     "vmovups %%zmm18, 712(%%r12)\n\t"
                     "vmovups %%zmm19, 776(%%r12)\n\t"
                     "vmovups %%zmm20, 840(%%r12)\n\t"
                     "vmovups %%zmm21, 904(%%r12)\n\t"
                     "vmovups %%zmm22, 968(%%r12)\n\t"
                     "vmovups %%zmm23, 1032(%%r12)\n\t"
                     "vmovups %%zmm24, 1096(%%r12)\n\t"
                     "vmovups %%zmm25, 1160(%%r12)\n\t"
                     "vmovups %%zmm26, 1224(%%r12)\n\t"
                     "vmovups %%zmm27, 1288(%%r12)\n\t"
                     "vmovups %%zmm28, 1352(%%r12)\n\t"
                     "vmovups %%zmm29, 1416(%%r12)\n\t"
                     "vmovups %%zmm30, 1480(%%r12)\n\t"
                     "vmovups %%zmm31, 1544(%%r12)\n\t"
                     "1:\n\t"
                     : "+a"(call), "+D"(argument), "+r"(destination), "+r"(stack_pointer)
                     : "r"(widest)
                     : "rbx", "rcx", "rdx", "rsi", "r8", "r9", "r10", "r11", "r15", "xmm0", "xmm1", "xmm2", "xmm3",
                       "xmm4", "xmm5", "xmm6", "xmm7", "xmm8", "xmm9", "xmm10", "xmm11", "xmm12", "xmm13", "xmm14",
                       "xmm15", "cc", "memory");
}

/* Two of those that a function must give back: this file and the compiler use the others. */
#define KEPT_REGISTER_WORDS 2u

static inline __attribute__((always_inline)) void fill_kept_registers(uint64_t word) {
    __asm__ volatile("movq %0, %%rbx\n\t"
                     "movq %0, %%r15\n\t"
                     :
                     : "r"(word)
                     : "rbx", "r15");
}

static inline void note_kept_registers(void *argument) {
    __asm__ volatile("movq %%rbx, 0(%0)\n\t"
                     "movq %%r15, 8(%0)\n\t"
                     :
                     : "r"(argument)
                     : "memory");
}

#else

#define TEST_READS_REGISTERS 0
#define REGISTERS_BYTES 1u

static void call_and_read_registers(observed_call call, void *argument, unsigned char registers[REGISTERS_BYTES]) {
    call(argument);
    registers[0] = 0;
}

#endif

#endif

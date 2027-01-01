# Changelog

Versions follow [semantic versioning](https://semver.org). A new version of BIP 363 that changes a key or a signature is a new major version here.

## 1.0.1

The same keys, the same signatures, the same answers, except where a compiler at fault made them wrong: the first line below. The engine on AVX2, the headers that ask an x86-64 processor what it has, and the size of the stack that is overwritten change; the portable code does not.

- Built by GCC 12.1, 12.2, 12.3 or 13.1 with `-funsigned-char`, and run on an x86-64 processor that has AVX2 and not the SHA instructions, the library refused valid signatures, accepted forged ones and made wrong keys, in 1.0.0 too. Whoever had seen one signature made with a state could have such a build accept another message. GCC 12.2 is the one of Debian 12, and 12.3 the package `gcc-12` of Ubuntu 22.04. Build again with this version. If you made a key with such a build, ask `shrincs_secret_key_is_consistent` of this version: when it answers no, only such a build verifies the signatures of that key; make another one. The fault is in `_mm256_blendv_epi8` of these compilers, and the engine on AVX2 no longer uses it. Without this option, or with GCC 11.4, 12.4, 13.2 or 14, or Clang, it was right. The tests now run with a `char` without a sign too.
- Built by Clang 18 at `-O1` and run on an x86-64 processor without the SHA instructions, the library changed a register of its caller, which could crash, and took the portable engine instead of AVX2. No other compiler or level that was tried does this. The library now asks the processor itself, without the macros of `<cpuid.h>`.
- The stack that is overwritten after the work on a secret is 46 KiB, and no longer 44. With the Clang of Xcode 27, at `-Os`, a signature uses 36,872 bytes of it, which left 8 bytes less than the 8 KiB kept for other compilers. No secret was left. `SHRINCS_STACK_BYTES` does not change.
- A program that changes signatures without the key, a million times, and has each result verified: `tests/changed_signatures.c`.
- In a clone made on Windows, where Git may change the ends of the lines, `reproduce.sh` starts and the tests read their vectors. They pass with clang-cl too.
- A test program without its vectors stops and says so.
- The tests, and the examples that keep a key on the disk, compile for FreeBSD, NetBSD and OpenBSD.
- A project that stops at every warning can add this folder on a 32-bit processor too, with GCC.
- The tests pass with CMake 3.22, and compile on Linux for macOS on Intel processors.
- The search for secrets on the stack looks at what the library wrote, and no longer at what `pthread_create` copies there from the test itself: it passes with GCC 11 and 12 on x86-64 too.

## 1.0.0

First version. The post-quantum signatures of BIP 363, version 0.2.0 (SHRINCS/shrincs-bip@dfc4508), whole: keys, both kinds of signatures, and their verification.

- Make a key from 48 random bytes, for every tree that the BIP allows: `shrincs_generate_keys`.
- Get the public key that a secret key holds: `shrincs_public_key_from_secret_key`.
- Check a key that comes from elsewhere: `shrincs_secret_key_is_consistent`, or `shrincs_secret_key_is_consistent_with` for the structure of yours.
- Sign with a state, the shortest signatures: `shrincs_sign_stateful`. One that does not lead to the root of the key is not given.
- Keep the state in a record of 96 bytes that shows damage: `shrincs_state_record_create`.
- Reserve a new place of the key before each of these signatures: `shrincs_state_reserve`. An old copy of the record would give the same place twice.
- Sign without a state, the same bytes each time or with 16 random ones; it is computed twice, and refused if the two differ: `shrincs_sign_stateless`.
- Verify both kinds with one function, `shrincs_verify`, which says the kind and what the check cost: `shrincs_verified`.
- Sign often with one key, whose trees stay in a buffer of yours: `shrincs_kept_trees_bytes`, `shrincs_keep_trees`.
- Give the work of keys and signatures to your own threads: `run_jobs` of `shrincs_help`, for the functions that end with `_with_help`.
- Know why each call refuses, `shrincs_status` and `shrincs_error_detail`, and say it in words, `shrincs_status_text`, in a file of its own.
- Wipe secret bytes of yours with `shrincs_wipe`. The library wipes the stack and the registers that worked on a secret.
- Use the SHA-2 instructions of ARMv8, the SHA instructions of x86-64, or AVX2, when the processor has them: `shrincs_engine_fastest`.
- Leave an engine out of the build: `BITCOIN2050_SHRINCS_ARM_SHA2`, `BITCOIN2050_SHRINCS_X86_SHA_NI`, `BITCOIN2050_SHRINCS_X86_AVX2`.
- Know in advance the stack that a call takes: `SHRINCS_STACK_BYTES`, `SHRINCS_STACK_WITH_JOBS_BYTES`.
- Nothing is allocated, and no thread is started for you.
- Built by CMake as C99, and installed with its headers and its package files: `BITCOIN2050_SHRINCS_INSTALL`.

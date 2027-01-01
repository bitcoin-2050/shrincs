# Changelog

Versions follow [semantic versioning](https://semver.org). A new version of BIP 363 that changes a key or a signature is a new major version here.

## After 1.0.0

The library does not change.

- A program that changes signatures without the key, a million times, and has each result verified: `tests/changed_signatures.c`.
- In a clone made on Windows, where Git may change the ends of the lines, `reproduce.sh` starts and the tests read their vectors. They pass with clang-cl too.
- A test program without its vectors stops and says so.
- The tests, and the examples that keep a key on the disk, compile for FreeBSD, NetBSD and OpenBSD.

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

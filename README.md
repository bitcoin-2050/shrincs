# bitcoin2050-shrincs

[![tests](https://github.com/bitcoin-2050/shrincs/actions/workflows/tests.yml/badge.svg?branch=main)](https://github.com/bitcoin-2050/shrincs/actions/workflows/tests.yml) [![license](https://img.shields.io/badge/license-MIT-blue)](https://github.com/bitcoin-2050/shrincs/blob/main/LICENSE)

![bitcoin2050-shrincs signs an update with SHA-256 alone, in C, and a small device checks it: no known quantum algorithm breaks such a signature.](https://bitcoin2050.org/pictures/shrincs/cover.svg)

Signatures made to resist quantum computers: their security rests on SHA-256 alone, and no known quantum algorithm breaks it. This is SHRINCS, the scheme of [BIP 363](https://github.com/SHRINCS/shrincs-bip/blob/dfc4508/SHRINCS.md), in C: it makes keys, signs and verifies. One header, one source file, no dependency, no memory allocation. On a Cortex-M4, a program that only verifies takes 27 KB of code and 14 KB of stack.

Sign a file and verify it, with two programs that you can keep: `new-key` makes a folder with a new key in it, and `sign` writes `release.tar.signature`. You need git and a C compiler:

```sh
git clone https://github.com/bitcoin-2050/shrincs && cd shrincs
cc -std=c99 -O2 -Iinclude examples/sign_file.c src/shrincs.c src/shrincs_status_text.c -o sign_file
cc -std=c99 -O2 -Iinclude examples/verify_file.c src/shrincs.c src/shrincs_status_text.c -o verify_file

./sign_file new-key my-key
echo "any file of yours" > release.tar
./sign_file sign my-key release.tar
./verify_file my-key/public_key release.tar release.tar.signature
```

```text
my-key/public_key: give it to those who check your signatures
release.tar.signature: 5777 bytes
good signature
```

Then:

| You want to | Look at |
| --- | --- |
| put the library in your program | [add it to your project](#add-it-to-your-project), then [make a key, sign, verify](#make-a-key-sign-verify) |
| keep your key, and read it back | [keep the key](#keep-the-key-and-read-it-back) |
| have shorter signatures, from 548 bytes | [the one rule](#sign-with-a-state-short-signatures-one-rule) |
| sign often, or on several cores | [keep the trees in memory](#sign-often-or-on-several-cores) |
| know what can go wrong | [before you count on it](#what-can-go-wrong) |
| compare it with other signatures | [beside the others](#beside-the-others) |
| run every test, and see what is proved | [check it yourself](#check-it-yourself) |

**Want a whole program?** The [cookbook](https://bitcoin2050.org/cookbook/shrincs/) has whole programs made with these signatures, in Rust, to run as they are and to take in your project: [recipes](#recipes).

The signature has 5,777 bytes. Keep a copy of `my-key/secret_key`: with that file alone, any machine signs the same way. `sign_file` checks the key each time that it reads it, and signs nothing with one that has changed on the disk. It never replaces a signature: when `release.tar.signature` is there, it stops, and you move the old one away.

`sign-short` in the place of `sign` makes shorter ones, 548 bytes for the first. It has a price: each one uses up a place of the key, counted in `my-key/state`, and **a key that signs twice at the same place can be forged by anyone**. So never copy `my-key/state`, never put an old one back, and sign short on one machine only: [why](#sign-with-a-state-short-signatures-one-rule). These programs do not see that a folder was copied, or put back from a backup. Those of the [cookbook](https://bitcoin2050.org/cookbook/shrincs/), in Rust, do, and make a long signature then.

`verify_file` takes both. It refuses a signature that the same key made for something else than a file: these two programs sign with the context `sign_file v1`. It ends with 0 for a good signature, with 1 for a bad one, and with 2 when it can say nothing: a file is missing, or the key is not one.

**If you sign often**, tickets, parcels or messages, make a key of 65,536 signatures: `{SHRINCS_SHAPE_BALANCED, 16}` in the place of the structure below. Each signature has 789 bytes, few enough for a QR code. With the SHA-2 instructions, it takes 10 µs once the trees of the key are [kept in memory](#sign-often-or-on-several-cores), 2.1 MB of them, and 4.3 µs to verify; the key takes half a second to make, once. In plain C, that is 62 µs, 26 µs and 3.2 seconds.

**BIP 363 is a draft (version 0.2.0, `SHRINCS/shrincs-bip@dfc4508`).** What you sign with a version 1.0, every version 1.0 verifies. A later version, made for a later draft, may refuse it: write the version beside your signatures.

**Its level.** The BIP aims at the first of the five security levels of NIST: 128 bits against an ordinary computer, 64 against a quantum one. NIST defines this level by the work that it takes to find an AES-128 key. A signature made without a state follows SLH-DSA (FIPS 205), a standard of NIST, with other parameters that are not in the standard. The signatures with a state are the BIP's own.

Three names of the BIP come back in the header and in the code. **FXMSS** is the tree of the short signatures: its root is in the public key. **WOTS+C** is the signature that each of its leaves makes once. **FORS** is what signs the message when there is no state.

| | Size | With the SHA-2 instructions | In plain C |
| --- | ---: | ---: | ---: |
| Verify the first signature of a key | 548 bytes | 4.0 µs | 25 µs |
| Verify its 32nd | 1,047 bytes | 4.9 µs | 28 µs |
| Verify its longest, the last | 4,615 bytes | 11.2 µs | 54 µs |
| Verify a signature made without state | 5,777 bytes | 25 µs | 155 µs |
| Make a key of 256 signatures | 82 bytes | 6.2 ms | 40 ms |
| Sign, with a state | | 1.9 ms | 12.6 ms |
| The same, [with the tree kept](#sign-often-or-on-several-cores) | | 0.010 ms | 0.065 ms |
| Sign, without state | | 45 ms | 293 ms |

One thread of a 64-bit ARM processor, Clang 17. Measure it yourself: `-DBITCOIN2050_SHRINCS_BUILD_BENCHMARKS=ON`, then `build/benchmarks/speed`, which takes some minutes.

The 27 KB of code on a Cortex-M4 are those of Clang 17 with `-Os -ffunction-sections`, then `--gc-sections` for the linker, which leaves out what you do not call. Give 64 KB of stack to a thread that signs, 128 KB on Windows.

## Beside the others

The same key, the same message and the same bytes out, each in turn, on one thread of a 64-bit ARM processor. First with the instructions of the processor, beside [`skimp`](https://crates.io/crates/skimp) 0.4.0, in Rust, then in plain C, beside [`shrincs-c`](https://github.com/21Fruits/shrincs-c) at its commit `34992dc`:

| | This library | `skimp`, in Rust | This library, plain C | `shrincs-c`, plain C |
| --- | ---: | ---: | ---: | ---: |
| Verify 548 bytes | **4.0 µs** | 4.6 µs | **25 µs** | 33 µs |
| Verify 5,777 bytes | **25 µs** | 28 µs | **155 µs** | 206 µs |
| Make a key of 256 signatures | **6.2 ms** | 7.3 ms | **40 ms** | 54 ms |
| Sign with a state | **1.9 ms** | 2.2 ms | **12.6 ms** | 17 ms |
| The same, with the tree kept | **10 µs** | 13 µs | 65 µs | **52 µs** |
| Sign without a state, computed once | **25 ms** | 28 ms | **160 ms** | 216 ms |
| Sign without a state, as each one gives it | 45 ms, computed twice: [here is why](#why-a-signature-without-a-state-is-computed-twice) | **28 ms**, once | 293 ms, computed twice | **216 ms**, once |

On eight threads for both, with the instructions:

| | This library | `skimp`, in Rust |
| --- | ---: | ---: |
| Make a key of 256 signatures | **1.1 ms** | 1.9 ms |
| Sign with a state | **0.50 ms** | 0.86 ms |
| Give a signature without a state | **8.1 ms**, computed twice | 15.2 ms |

Beside the signatures of other schemes, on the same digest, all of them crates in Rust but the first two lines:

| | Public key | Signature | Verify | Sign |
| --- | ---: | ---: | ---: | ---: |
| **SHRINCS, with a state** | 48 bytes | from 548 bytes | 4.0 µs | 1.9 ms, 0.010 ms with the tree kept |
| **SHRINCS, without a state** | 48 bytes | 5,777 bytes | 25 µs | 45 ms |
| SLH-DSA-SHA2-128s, `slh-dsa` 0.2.0 | 32 bytes | 7,856 bytes | 73 µs | 69 ms |
| ML-DSA-44, `ml-dsa` 0.1.3 | 1,312 bytes | 2,420 bytes | 21 µs | 0.16 ms |
| Ed25519, `ring` 0.17.14 | 32 bytes | 64 bytes | 21 µs | 0.007 ms |
| ECDSA P-256, `ring` 0.17.14 | 65 bytes | 64 bytes | 30 µs | 0.012 ms |

Where another one is ahead, and why:

- **Signing without a state, on one thread**: the signature is computed twice. That is a choice, to protect your key.
- **With the tree kept, in plain C**: before it gives a signature, this library verifies it, and that takes more than a third of the time. `shrincs-c` leaves this check to you.
- **In plain C**, as it is compiled when you ask for nothing, this library is six times slower than with the instructions. The option is yours to turn on: plain C is the version that the proof is about.
- **ML-DSA, Ed25519 and ECDSA sign in far less time**, and do not rest on a hash alone. ML-DSA rests on lattices, a younger problem, and the other two on curves, that a large quantum computer breaks.

`shrincs-c`, `skimp` and [`shrincs-rs`](https://github.com/AppliedPQC/shrincs-rs), in Rust, have the whole scheme too, keys and both kinds of signatures. [`libshrincs`](https://github.com/SHRINCS/libshrincs), in the organisation of the BIP, holds at its commit `e33b4a6` the one-time signature of a leaf, WOTS+C, with proofs of its security, which is not proved here. This library was written apart, from the text of the BIP, and comes with a machine-checked proof that it accepts [exactly what the BIP accepts](#how-it-was-checked).

### Why a signature without a state is computed twice

A signature without a state goes through five trees. Each one signs the root of the one below with a one-time key: a key that may sign one value, and no other. From two different values signed by the same one, a signature can be forged.

One wrong bit in the processor while a tree is computed gives a wrong root, and the one-time key above signs it. Then the right one, another time. The wrong signature is accepted too, so to verify it before it is given does not show it: BIP 363 says so, under "Computation Faults".

That is why this library computes the signature twice, and gives it only if both are the same, byte for byte. We chose it: it takes twice the time, and there is no option to leave it out.

[tests/one_wrong_bit.py](tests/one_wrong_bit.py) shows it, in a few minutes: it makes one bit wrong, at random, in each of 600 signatures.

| | Wrong signatures that come out, and that `shrincs_verify` accepts |
| --- | ---: |
| Computed once | 506 |
| Computed twice, as the library does | **0** |

```sh
python3 -I tests/one_wrong_bit.py <empty folder>
```

A wrong bit in the key itself is another matter: both computations start from it, and agree. The library then compares the root that they reach with the one that the key holds, and gives nothing if they differ. The same program shows it, each bit of the 82 bytes of a key changed in turn:

| Bytes of the key | Two computations that agree | What the library gives |
| --- | --- | --- |
| 0 to 15, 32 to 63: two seeds and the root of these signatures | a wrong signature | **refused**, `SHRINCS_INCONSISTENT_SECRET_KEY` |
| 16 to 31: the randomness of signatures | a good signature | a good signature |
| 64 and 65: the structure | a good signature | a good signature, or `SHRINCS_INVALID_FXMSS_STRUCTURE` when no tree has that structure |
| 66 to 81: the root of the signatures with a state | good for the public key that the key now holds | the same |

The last line is why a key is [checked when it is read](#keep-the-key-and-read-it-back): that root is in your public key, and a signature without a state never computes it.

### Why a signature with a state is computed once, then verified

There is one tree here, and no key above the leaf: the leaf signs one value, right or wrong. A wrong bit then gives a signature that nobody accepts, so the library verifies it before it gives it, with your message, read again, and your public key. It costs 4 µs with the instructions of the processor, and 25 µs in plain C. When the signature is refused, you get zeros and `SHRINCS_INCONSISTENT_SECRET_KEY`, and the leaf is lost: you have one short signature less.

The same program makes each hash of such a signature wrong in turn, one bit in each of its eight words:

| 18,336 signatures of a message of 1,000 bytes | Wrong signatures that come out |
| --- | ---: |
| Not verified | 7,610 |
| Verified, as the library does | **0** |

With a key that has changed, one bit at a time, no wrong signature comes out either. The state itself refuses a key whose public part has changed.

## Add it to your project

The whole library is `src/shrincs.c`. You can compile that one file. This is plain C, the last column of the table:

```sh
cc -std=c99 -O2 -Iinclude -c src/shrincs.c
```

To sign and verify four to eight times faster, add `-DSHRINCS_ARM_SHA2=1` on a 64-bit ARM processor, or `-DSHRINCS_X86_AVX2=1` on x86-64. The program asks the processor when it runs, and does without the instructions on one that lacks them. On x86-64 it takes the SHA instructions where they are, and else AVX2, which hashes eight blocks at once. For the SHA instructions alone, and 90 KB of code less: `-DSHRINCS_X86_SHA_NI=1`. On macOS, if your project defines `_POSIX_C_SOURCE` or `_XOPEN_SOURCE`, add `-D_DARWIN_C_SOURCE` for this file; CMake does it for you.

With CMake, put this folder in yours. This is the whole `CMakeLists.txt` of a project:

```cmake
cmake_minimum_required(VERSION 3.16)
project(my_program C)
add_subdirectory(shrincs)
add_executable(my_program main.c)
target_link_libraries(my_program PRIVATE bitcoin2050::shrincs)
```

Only the library is built, with the instructions of your processor, and only if you link it. It is optimised unless you ask for `Debug`, where signing is eleven times slower.

To keep it in your repository and update it later:

```sh
git subtree add --prefix shrincs https://github.com/bitcoin-2050/shrincs main --squash
```

Or install it, and find it with `find_package(bitcoin2050_shrincs 1.0 CONFIG REQUIRED)` or with `pkg-config --cflags --libs bitcoin2050_shrincs`:

```sh
cmake -B build && cmake --build build
cmake --install build --prefix <folder>
```

A folder that is not one of your system's goes in `CMAKE_PREFIX_PATH`, or its `lib/pkgconfig` in `PKG_CONFIG_PATH`. In a `Makefile` of your own: `-I<folder>/include/bitcoin2050 -L<folder>/lib -lbitcoin2050_shrincs`.

In all cases the header is `#include <shrincs.h>`, from C or from C++. The answers in words have their own, `#include
<shrincs_status_text.h>`, and their own file, `src/shrincs_status_text.c`: CMake and the installed library have it
already, and with `cc` you add it.

## Make a key, sign, verify

Every function is explained in [include/shrincs.h](include/shrincs.h). The library draws no random byte: [examples/random_bytes.h](examples/random_bytes.h) asks the operating system for them, on Linux, macOS and Windows: copy it beside your `main.c`.

```c
#include <shrincs.h>
#include <shrincs_status_text.h>
#include "random_bytes.h"

unsigned char seed[SHRINCS_SEED_BYTES];
if (!random_bytes(seed, sizeof(seed))) {
    return 0;
}
/* A tree of 256 short signatures. It changes nothing for you if you only sign without a state. */
unsigned char structure[SHRINCS_STRUCTURE_BYTES] = {SHRINCS_SHAPE_UNBALANCED, 255};
unsigned char secret_key[SHRINCS_SECRET_KEY_BYTES];
unsigned char public_key[SHRINCS_PUBLIC_KEY_BYTES];
shrincs_engine engine = shrincs_engine_fastest();

if (shrincs_generate_keys(engine, seed, structure, secret_key, public_key, NULL, NULL) != SHRINCS_OK) {
    return 0;
}
shrincs_wipe(seed, sizeof(seed)); /* the seed is the key too */

unsigned char signature[SHRINCS_SIGNATURE_MAX_BYTES];
size_t signature_length;
if (shrincs_sign_stateless(engine, message, message_length,
                           NULL, 0,                          /* no context: see below */
                           secret_key, sizeof(secret_key),
                           NULL,                             /* the same message always gets the same signature */
                           signature, sizeof(signature), &signature_length,
                           NULL) != SHRINCS_OK) {            /* no detail of a refusal */
    return 0;
}

/* On the other side, with the 48 bytes of the public key: */
shrincs_status status = shrincs_verify(engine, message, message_length, signature, signature_length,
                                       NULL, 0,              /* the same context as the signer */
                                       public_key, sizeof(public_key),
                                       NULL, NULL);          /* neither the kind of signature nor the detail */
printf("%s\n", status == SHRINCS_OK ? "good signature" : shrincs_status_text(status));
```

- The context, 255 bytes at most, says what a signature is for, `"my-program v1"` for instance: a signature made for one use is then good for no other.
- `shrincs_status_text` says any answer in words.
- `shrincs_verify` takes both kinds of signature, with or without a state: whoever checks has nothing to know of it.
- The message is in memory whole. For a file of a few gigabytes, sign its SHA-256 instead, and say so in the context. Your system computes it piece by piece: `CC_SHA256_Update` on macOS, `BCryptHashData` on Windows, `EVP_DigestUpdate` of OpenSSL on Linux. The SHA-256 of this library is for its own use.

## Keep the key, and read it back

The secret key is 82 bytes, and the public key 48. [examples/durable_files.h](examples/durable_files.h) writes a file that only its owner reads and that a crash never leaves half written, on Linux, macOS, the BSDs and Windows. Check the key when you read it back, once, when the program starts:

```c
#include "durable_files.h"

static int read_key(shrincs_engine engine, unsigned char secret_key[SHRINCS_SECRET_KEY_BYTES]) {
    static const unsigned char structure[SHRINCS_STRUCTURE_BYTES] = {SHRINCS_SHAPE_UNBALANCED, 255};
    int is_right = 0;
    return read_exactly("secret_key", secret_key, SHRINCS_SECRET_KEY_BYTES) &&
           shrincs_secret_key_is_consistent_with(engine, structure, secret_key, SHRINCS_SECRET_KEY_BYTES, &is_right,
                                                 NULL) == SHRINCS_OK &&
           is_right;
}
```

It is as much work as making the key. `shrincs_keep_trees` makes the same check: a program that [keeps its trees](#sign-often-or-on-several-cores) needs no other. When it is too long for a large key, compare at least the public key that it holds, from `shrincs_public_key_from_secret_key`, with the one that you gave out. That costs nothing, and the signer refuses the rest: no signature comes out that your public key would not accept.

The complete programs are [examples/sign_and_verify.c](examples/sign_and_verify.c), all in memory, and the two of the top of this page: [examples/sign_file.c](examples/sign_file.c) and [examples/verify_file.c](examples/verify_file.c).

## Sign with a state: short signatures, one rule

![A counter, the state, gives each short signature a leaf of its own, used once.](https://bitcoin2050.org/pictures/shrincs/with-state.svg)

A key also carries a number of short signatures, 256 in the example above. Each of them uses up a leaf of the key. **If the same leaf ever signs two messages, anyone can forge your signature.** So the signer keeps a counter, the state, and two things matter.

**Make the state once, with the key**: `shrincs_state_record_create`, right after `shrincs_generate_keys`, and never again. If the state is missing one day, a file lost or erased, do not make another: it would start again at the first leaf. Sign without a state from then on, and write down that it was lost: whoever finds the file later and puts it back brings an old counter. [examples/sign_file.c](examples/sign_file.c) does both.

**Write the state, then sign:**

```c
shrincs_reservation reservation;

/* 1. Take the next leaf. `record` is the 96-byte state, read from your disk. */
if (shrincs_state_reserve(record, secret_key, sizeof(secret_key), &reservation, NULL) != SHRINCS_OK) {
    return 0;
}
/* 2. Store the record so that it survives a crash. If that fails, do not sign. */
if (!store_durably(path, record, sizeof(record))) {
    return 0;
}
/* 3. Only now, sign. */
return shrincs_sign_stateful(engine, message, message_length, NULL, 0, secret_key, sizeof(secret_key),
                             &reservation, signature, sizeof(signature), &signature_length, NULL) == SHRINCS_OK;
```

If the power fails after step 2, you lose one short signature. Nothing worse happens.

`store_durably` is yours to write, or to take from [examples/durable_files.h](examples/durable_files.h), `store_file`: a new file, flushed, renamed over the old one, then the folder flushed. A program that is killed in the middle leaves a file whose name ends with `.unfinished`: `remove_unfinished`, in the same header, removes it when the program starts again.

A reservation signs once: a second signature with it is refused. Never copy one: the library remembers nothing, and a copy made before the signature would sign too, with the same leaf. A refusal of what you gave, a context that is too long for instance, leaves it usable; any other failure spends it, and you reserve the next one. In the Rust crate, every refusal spends it.

Two complete programs use it. They never make a key or a state over what is there, and take no leaf from a state that is a link, symbolic or hard: two links to one state would give the same leaf twice. They differ when there is no leaf to take: [examples/stateful_signer.c](examples/stateful_signer.c) stops, and `sign-short` of [examples/sign_file.c](examples/sign_file.c) signs without a state, then and from then on.

## Sign often, or on several cores

![The tree of the key is made once and kept in memory: each signature then takes microseconds.](https://bitcoin2050.org/pictures/shrincs/often.svg)

`shrincs_sign_stateful` makes the whole tree of the key again each time. A program that signs often keeps it, and a signature then takes microseconds. The bytes are the same:

```c
/* Once, when the program starts: as much work as making the key, which is checked too. */
size_t trees_length = shrincs_kept_trees_bytes(structure); /* 24,560 bytes for the key above; none of them is secret */
unsigned char *trees = malloc(trees_length);
if (trees == NULL || shrincs_keep_trees(engine, secret_key, sizeof(secret_key), NULL, trees, trees_length, NULL) !=
                         SHRINCS_OK) {
    return 0;
}

/* Then, for each message, after the steps 1 and 2 above: */
shrincs_help help = {trees, trees_length, NULL, NULL};
return shrincs_sign_stateful_with_help(engine, message, message_length, NULL, 0, secret_key, sizeof(secret_key),
                                       &reservation, &help, signature, sizeof(signature), &signature_length,
                                       NULL) == SHRINCS_OK;
```

A tree that has changed in memory is seen: a signature that does not lead to the root of the key is not given.

The library starts no thread of its own. The third field of `shrincs_help`, `run_jobs`, is a function of yours that runs numbered jobs on your threads: keys, trees and signatures then take all the cores that you give them. [tests/test_threads.c](tests/test_threads.c) has one with POSIX threads, to copy.

A system gives a thread more stack than all this needs. If you choose it yourself: `SHRINCS_STACK_BYTES`, 64 KB, for a thread that signs or runs jobs, and `SHRINCS_STACK_WITH_JOBS_BYTES`, 80 KB, for one that calls the library and runs some of the jobs itself. On Windows, both are 128 KB. Linux wants 128 KB at least on 64-bit ARM.

## What can go wrong

![A state put back from a backup makes a leaf sign twice, and anyone can then forge the signature.](https://bitcoin2050.org/pictures/shrincs/old-state.svg)

- **An old state.** A backup put back, a disk image, a virtual machine rolled back, a key copied to a second machine: each can make a leaf sign twice. Never restore a state. When in doubt, use `shrincs_sign_stateless`, which has no state.
- **A state written by someone else.** The checksum of the record shows damage, not forgery: whoever can write your file can take the counter back. Protect it like the key.
- **Two signers at once.** One program, one thread at a time takes a leaf from a record. Use a lock that stops both, such as `flock` on a file each signer opens, as the example does. The locks of `fcntl` belong to the whole program: two of its threads would get the same leaf.
- **A bad seed.** The 48 bytes come from the operating system's random generator. The library draws none. The BIP also allows a seed derived from a secret key with a KDF or a PRF, when nobody without that secret can tell it from random bytes.
- **A key from elsewhere, or a key that has changed.** Check it with `shrincs_secret_key_is_consistent_with` before you use it: the BIP requires it. You give the structure of your keys, and another one is refused at once: a key says itself how long its check takes, and one bit changed in it can ask for minutes, or for hours. `shrincs_state_record_create` makes a check too, because a key with a changed root would start again at the first leaf: it costs as much as making the key. A signature is good for the public key that the key holds, or it is refused with `SHRINCS_INCONSISTENT_SECRET_KEY`. No root depends on bytes 16 to 31 of the key, so a change there is not seen; the public key is then the same, and so is its state.
- **A computation that goes wrong**, by accident or because someone disturbs the processor. Before it gives a stateful signature, the library verifies it, from your message to your public key: that adds less than half a percent to the time. With the tree kept, it is 4 of the 10 µs, with the instructions of the processor. A long message is hashed a third time: 26 of the 85 µs that 65,536 bytes take. A stateless signature is computed twice, and refused if the two differ: [here is why](#why-a-signature-without-a-state-is-computed-twice). An attacker would have to make the same fault twice. The time to sign without state, in the table above, counts both.
- **Copies of the secret key.** Every function that reads the secret key erases its own copies, then overwrites the stack its work used, 46 KiB, and zeroes the registers of the processor. The secret key itself is your buffer: erase it with `shrincs_wipe` when you are done, which zeroes the registers too. The copies your program makes are its own, and so is the memory that the system may write to swap or to a crash dump. A test searches the stack and the registers for four bytes in a row of any secret after each of these functions, on both shapes of tree and on every engine that the processor can run, at five levels of optimisation, and a build that erases nothing must let the same search find them ([tests/test_wiping.c](tests/test_wiping.c)). The registers are zeroed when GCC or Clang builds for AArch64 or x86-64. Built by the compiler of Microsoft, the library leaves them as they are.
- **Time.** The signer is written so that its time does not depend on the secret. A trial compares the time of two kinds of secret: it finds no difference, and finds the one put there on purpose. The compiler and the processor have the last word, so run it on yours: `build/benchmarks/constant_time`.

## Sizes

| | Bytes |
| --- | ---: |
| Public key | 48 |
| Secret key | 82 |
| Stateful signature | 548 to 4,615 |
| Stateless signature | 5,777 |
| State record | 96 |

An unbalanced key of depth *d* (1 to 255) has *d* + 1 stateful signatures; the first is the shortest, and each next one is about 16 bytes longer. A balanced key of depth *d* (1 to 32) has 2^*d* of them, all of one size: 725 bytes at depth 12, 789 at depth 16. Making it costs about 522 × 2^*d* SHA-256 compressions, and so does each signature unless you [keep its trees](#sign-often-or-on-several-cores), up to depth 16: a signature then takes microseconds at every depth. Stateless signatures are safe up to 2^40 per key, says the BIP.

## Recipes

Whole programs made with these signatures, in Rust, to run as they are and to take in your project: `cookbook play device-update` shows the first one at work, once you have [the command](https://bitcoin2050.org/cookbook/#play-one).

| You want to | Take |
| --- | --- |
| update a device | [device-update](https://bitcoin2050.org/cookbook/shrincs/device-update/) |
| make license keys | [license-keys](https://bitcoin2050.org/cookbook/shrincs/license-keys/) |
| change a key that was stolen | [safe-key](https://bitcoin2050.org/cookbook/shrincs/safe-key/) |
| sign the files that you publish | [sign-files](https://bitcoin2050.org/cookbook/shrincs/sign-files/) |
| make short signatures | [sign-with-state](https://bitcoin2050.org/cookbook/shrincs/sign-with-state/) |
| sign a whole folder | [signed-folder](https://bitcoin2050.org/cookbook/shrincs/signed-folder/) |
| keep a journal that nobody rewrites | [signed-journal](https://bitcoin2050.org/cookbook/shrincs/signed-journal/) |

It is also in [safe-backup](https://bitcoin2050.org/cookbook/together/safe-backup/), [bill-to-check](https://bitcoin2050.org/cookbook/trades/bill-to-check/), [calibration-gate](https://bitcoin2050.org/cookbook/trades/calibration-gate/), [cold-chain](https://bitcoin2050.org/cookbook/trades/cold-chain/), [custody-log](https://bitcoin2050.org/cookbook/trades/custody-log/), [deeds-register](https://bitcoin2050.org/cookbook/trades/deeds-register/) and others. [Every recipe](https://bitcoin2050.org/cookbook/all/), by trade or by a word.

## Check it yourself

One command builds the library and checks it, in Docker, which is all it needs:

```sh
./reproduce.sh --quick
```

On three cores of a 64-bit ARM processor, it takes about sixteen minutes, and a few more the first time, to build its image. It prints this:

```text
check                                                              result    count                      time
Clang, optimised                                                   passed    82 tests                   35 s
GCC, optimised                                                     passed    82 tests                   43 s
address and undefined-behaviour sanitizers                         passed    80 tests                   49 s
gcc-12, optimised                                                  passed    78 tests                   46 s
secrets left on the stack or in a register, Clang, five levels     passed    10 tests             1 min 05 s
secrets left on the stack or in a register, GCC, five levels       passed    10 tests             1 min 01 s
the jobs of a signature on several threads, thread sanitizer       passed    5 tests                    10 s
the engine of x86-64, run by QEMU                                  passed    42 tests             6 min 28 s
the engine of x86-64 without SHA instructions, run by QEMU         passed    42 tests             3 min 31 s
the installed library, from C and C++                              passed    2 programs                  9 s
the installed shared library, from C and C++                       passed    2 programs                  9 s
a signature of every kind and size, judged by the BIP's reference  passed    1,571 signatures           34 s
drawn cases, valid and damaged, against the BIP's reference        passed    300 cases                   5 s
the tests of this command itself                                   passed    25 tests                    1 s
each fault to plant finds the text it changes                      passed    192 faults                  0 s

15 checks in 16 min 06 s: all passed.
```

The command fails if one line fails. The compilers are at fixed versions, and once the image is built, nothing more is downloaded. The full output of each line stays in `reproduce-results`, and what each one runs is in [reproduce/checks.py](reproduce/checks.py).

- `./reproduce.sh` runs everything, in about two hours and a half on four cores: the planted faults, the fuzzers, 20,000 drawn cases and the search of secrets under QEMU too.
- `./reproduce.sh --only fuzzing` runs what holds this word in its name.
- `DOCKER_DEFAULT_PLATFORM=linux/amd64 ./reproduce.sh --quick` runs it on x86-64, and `linux/arm64` on ARM. Docker emulates the processor you do not have, and takes several times as long.
- `./reproduce.sh --here` does without Docker, with the compilers of your machine: a warning of theirs is only shown in the output, where the image takes it for an error. It downloads the reference of the BIP first, as the image does.
- To compare the library with the Rust crate, answer for answer, run the command of [the crate](https://github.com/bitcoin-2050/shrincs-rs) with this folder: `C_LIBRARY=<folder> ./reproduce.sh`.

The tests alone need a C99 compiler, CMake 3.20, and Python 3 for the scripts (CMake 3.16 is enough to build). They take about three minutes:

```sh
cmake -B build && cmake --build build && ctest --test-dir build
```

Visual Studio keeps several types of build in one folder, and wants to know which one: `cmake --build build --config Release`, then `ctest --test-dir build -C Release`.

If you know which engine your processor should get, say it, and the tests fail if the detection finds another: `SHRINCS_TEST_EXPECTED_ENGINE=x86`, `avx2`, `arm` or `portable`, before `ctest`.

On macOS 26, a program built with the address sanitizer of Apple's Clang never starts: with `--here`, give the Clang of LLVM in `CLANG`.

[tests/plant_faults.py](tests/plant_faults.py) checks the tests themselves: it plants faults in a copy, one at a time, and a test must fail for each.

To read the code, start with [src/params.h](src/params.h), the numbers of the BIP, then [src/verify.h](src/verify.h) and [src/signature.h](src/signature.h): what comes from someone else goes through these two. [src/state.h](src/state.h) and `shrincs_state_reserve` in [src/shrincs.c](src/shrincs.c) hold the rule of the leaves, [src/sign.h](src/sign.h) both ways of signing.

## How it was checked

With `./reproduce.sh`, on 64-bit ARM and on x86-64 (emulated):

- the 124 signatures made by the reference of the BIP are accepted, and its 15 signed cases are reproduced byte for byte ([tests/data](tests/data/README.md));
- 52 signatures made so that one check decides alone get the verdict of the reference, and 101 faults planted in the code one at a time, such as a root compared on 8 bytes, are all caught by the tests, and so are 29 faults in the ARM engine, 27 in the one on the SHA instructions of x86-64 and 32 in the one on AVX2: [tests/plant_faults.py](tests/plant_faults.py);
- 20,000 cases, valid and damaged in fourteen ways, and 1,571 signatures of every kind and size, judged by this library and by the reference: no disagreement;
- 1,160,041 signatures changed without the key, one bit, one counter, one leaf or one length at a time: none is accepted, by the proved engine nor by the fastest one of the processor ([tests/changed_signatures.c](tests/changed_signatures.c), one command, a minute or two);
- the tests pass built by Clang and by GCC, optimised or not, with and without the engines on instructions, as a static and as a shared library, with glibc and with musl, and under the address, undefined-behaviour and memory sanitizers;
- the timing trial on 64-bit ARM, 100,000 measurements of each function on both engines: no alarm for the digest of a secret message, the chains of a signature, the FORS leaves, the randomizer and the leaves of a new key, and the difference put there on purpose is seen;
- three minutes of fuzzing each for the verifier and for the state record: 1.7 and 45 million inputs on 64-bit ARM, no report.


The verification is proved by machine, in Rocq. On the portable engine, `shrincs_verify` answers `SHRINCS_OK` exactly when BIP 363 accepts, with state and without, whatever the key, the context, the message and the bytes of the signature, and it touches no memory but its own and what it was given. The proof goes through every function it calls, SHA-256 included. It reads the library compiled without the options that bring the instructions of a processor. Signing and the making of keys are tested, and the engines on instructions are tested against the proved one. The proofs are in [bitcoin2050-shrincs-proofs](https://github.com/bitcoin-2050/shrincs-proofs), with the command that replays them. They keep the SHA-256 of each file that they read, and the command takes the last commit of this library that has these files: what has changed since waits for the next replay.

The tests pass on Linux and macOS on 64-bit ARM, on Linux on x86-64, on a real processor and emulated, and on Windows on x86-64, built by clang-cl, and by the compiler of Microsoft, which gets the engine in plain C only. The library was built with GCC 11 to 15 and with Clang 14, 17, 18, 19, 21 and 23. On 64-bit ARM, Clang 14 opens the SHA-2 instructions to a whole program only: CMake says so, and the library then has its engine in plain C. The engine on the SHA instructions of x86-64 was run by QEMU, as a processor that has them, and the one on AVX2 on a real processor and by QEMU. A processor with neither gets the plain C engine.

On an x86-64 processor without the SHA instructions, a Haswell of 2013 in a virtual machine, one thread, GCC 12, `-O2`:

| | With AVX2 | In plain C |
| --- | ---: | ---: |
| Verify the first signature of a key | 20 µs | 87 µs |
| Verify a signature made without state | 0.13 ms | 0.56 ms |
| Make a key of 256 signatures | 22 ms | 144 ms |
| Sign, with a state | 6.8 ms | 45 ms |
| Sign, without state | 0.16 s | 1.06 s |

Clang 19 gives 18 ms for the key and 0.13 s for the last line. The timing trial finds no difference there either. The speed with the SHA instructions of x86-64 has not been measured.

## License

Copyright 2026 Mounir R'Quiba. MIT: keep the LICENSE file if you reuse this code.

To report a bug or send a change, read [CONTRIBUTING.md](CONTRIBUTING.md) first. Part of [Bitcoin 2050](https://bitcoin2050.org).

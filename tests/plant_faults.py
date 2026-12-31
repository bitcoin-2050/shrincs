# Copyright (c) 2026 Mounir R'Quiba. MIT license, see LICENSE. https://bitcoin2050.org
"""Plants one fault at a time in a copy of the library, and runs the tests: every fault must be caught.

Usage: python3 -I tests/plant_faults.py <empty folder> [part of the name of the faults to plant]
       python3 -I tests/plant_faults.py --texts    says only whether each fault still finds the text it changes

The copies go into the folder given, one for each of the faults tried at the same time. A fault is a change
that compiles and that a hurried programmer could write: a root compared on 8 bytes, a counter read on one
byte, a length not checked. The program ends with an error if the tests pass on a fault, or if they fail
without one. It takes a few minutes.

The faults of an engine on instructions are planted where the library chooses this engine: on a processor that has
the instructions. For another processor, give its compiler in CC and its emulator in RUNNER. A detection that
finds nothing is planted only with SHRINCS_TEST_EXPECTED_ENGINE, `arm`, `x86` or `avx2`, which tells the tests what
they must find.
"""

import collections
import concurrent.futures
import os
import pathlib
import re
import shlex
import shutil
import subprocess
import sys
import time

LIBRARY = pathlib.Path(__file__).resolve().parent.parent
COPIED_FOLDERS = ("include", "src", "tests", "benchmarks")
# The tests take a few seconds, and minutes on an emulated processor. A fault that lets a tree of 2^33 leaves through
# never ends: a fault gets five times what the tests took without one, and two minutes at least.
UNCHANGED_TIME_LIMIT_SECONDS = 1800
SHORTEST_TIME_LIMIT_SECONDS = 120
TIME_LIMIT_RATIO = 5
FAULTS_AT_ONCE = min(4, os.cpu_count() or 1)

Change = collections.namedtuple("Change", "file old new")

VERIFY, SIGNATURE, INDEXES = "src/verify.h", "src/signature.h", "src/indexes.h"
DIGEST, STRUCTURE, GRINDING = "src/message_digest.h", "src/structure.h", "src/fxmss_sign.h"
PARAMS, SIGN, LIBRARY_FILE = "src/params.h", "src/sign.h", "src/shrincs.c"
STATE, KEYS = "src/state.h", "src/keys.h"
JOBS, KEPT, TREEHASH = "src/jobs.h", "src/kept_trees.h", "src/treehash.h"
STATEFUL_TREE, STATELESS_TREES, ASSEMBLY = "src/stateful_tree.h", "src/stateless_trees.h", "src/slh_dsa_sign.h"
ARM_LANES, X86_LANES = "src/sha256_arm_lanes.h", "src/sha256_x86_lanes.h"
ARM_HASHES, ARM_CONSTRUCTIONS = "src/arm_one_block.h", "src/arm_tweakable.h"
X86_CONSTRUCTIONS, CONSTRUCTIONS = "src/x86_tweakable.h", "src/constructions.h"
AVX2_LANES, AVX2_HASHES = "src/sha256_avx2_lanes.h", "src/avx2_one_block.h"
AVX2_CONSTRUCTIONS, REGISTERS = "src/avx2_tweakable.h", "src/registers.h"

SUM_CHECK = "return index_sum == SHRINCS_WOTS_C_CONSTANT_SUM;"
STATEFUL_COMPARISON = "memcmp(root, stateful_root, SHRINCS_HASH_SIZE_BYTES) != 0"
STATELESS_COMPARISON = "memcmp(root, stateless_root, SHRINCS_HASH_SIZE_BYTES) != 0"
SIGNER_VERIFICATION = "    if (!shrincs_is_accepted(signing, writer.length_bytes, NULL)) {"
MESSAGE_LIMIT = "if ((uint64_t)message_length > SHRINCS_MAX_MESSAGE_SIZE_BYTES) {"
COUNTER_REFUSAL = """        detail->counter = signature->counter;
        return SHRINCS_WOTS_C_COUNTER_REJECTED;"""
STATEFUL_START = "    unsigned char leaf_position[SHRINCS_LEAF_POSITION_SIZE_BYTES];\n    shrincs_encode"
STATELESS_START = "    shrincs_digest_key digest_key = {signature->randomizer, public_seed, stateless_root};"
CLIMB_START = "    unsigned char root[SHRINCS_HASH_SIZE_BYTES];\n    if (!shrincs_stateful_root_from_signature"
INDEX_CHECK = "    if (!fits_depth) {"
CONTEXT_CHECK = "if (context_length > SHRINCS_MAX_CONTEXT_SIZE_BYTES) {"
STATEFUL_BINDING = ("shrincs_bound_message_init(&bound, context, context_length, "
                    "&public_key[SHRINCS_STATELESS_ROOT_OFFSET], message,")
STATELESS_BINDING = STATEFUL_BINDING.replace("STATELESS_ROOT", "STATEFUL_ROOT")
ZEROS = "static const unsigned char zeros[SHRINCS_HASH_SIZE_BYTES] = {0};"

# Every counter below the one of the signature is tried, as a signer would.
LEAST_COUNTER_CHECK = """    shrincs_address_prefix leaf_prefix = {signature->leaf.height, signature->leaf.index};
    shrincs_address least_address = shrincs_address_wots_c_grind(leaf_prefix);
    for (uint32_t counter = 0; counter < signature->counter; counter++) {
        unsigned char least_hash[SHRINCS_HASH_SIZE_BYTES];
        uint8_t least_indexes[SHRINCS_WOTS_C_CHAIN_COUNT];
        shrincs_grind_hash(hashes, least_hash, &least_address, message_digest, (uint16_t)counter);
        hashes->hashing.compressions--;
        if (shrincs_wots_c_constant_sum_indexes(least_indexes, least_hash)) {
            return SHRINCS_WOTS_C_COUNTER_REJECTED;
        }
    }
"""


def halves_differ(root):
    """Compares the exclusive or of the two halves of the roots, which a change in both halves escapes."""
    return (f"(memcmp(&(uint64_t){{*(const uint64_t *)root ^ *(const uint64_t *)&root[8]}}, "
            f"&(uint64_t){{*(const uint64_t *){root} ^ *(const uint64_t *)&{root}[8]}}, 8u) != 0)")


def zero_root_refusal(root, status):
    return f"    {{ {ZEROS} if (memcmp({root}, zeros, sizeof(zeros)) == 0) {{ return {status}; }} }}\n"


FAULTS = {
    # What a stateful signature says of itself.
    "no digit-sum check": [Change(INDEXES, SUM_CHECK, "return index_sum < 100000u;")],
    "digit sum of 240 or more": [Change(INDEXES, SUM_CHECK, SUM_CHECK.replace("==", ">="))],
    "digit sum of 240 or less": [Change(INDEXES, SUM_CHECK, SUM_CHECK.replace("==", "<="))],
    "verifier that ignores the digit sum": [
        Change(VERIFY, COUNTER_REFUSAL, "        detail->counter = signature->counter;")],
    "no range check of the leaf index": [Change(SIGNATURE, INDEX_CHECK, "    if (0 && !fits_depth) {")],
    "leaf index masked instead of checked": [
        Change(SIGNATURE, INDEX_CHECK,
               "    if (!fits_depth) { value &= ((uint32_t)1 << leaf_depth) - 1u; }\n    if (0) {")],
    "leaf index checked one too far": [
        Change(SIGNATURE, "value < ((uint32_t)1 << leaf_depth)", "value <= ((uint32_t)1 << leaf_depth)")],
    "leaf index on more than 4 bytes": [
        Change(PARAMS, "(leaf_depth) < SHRINCS_FXMSS_INDEX_BITS ? (leaf_depth) : SHRINCS_FXMSS_INDEX_BITS",
               "(leaf_depth) < 64u ? (leaf_depth) : 64u"),
        Change(PARAMS, "SHRINCS_STATIC_ASSERT(SHRINCS_SF_SIGNATURE_SIZE_MAX_BYTES == 4615u, sf_signature_size_max);",
               "")],
    "leaf index on depth / 8 + 1 bytes": [
        Change(SIGNATURE, "size_t index_size_bytes = SHRINCS_LEAF_INDEX_SIZE_BYTES(leaf_depth);\n    const",
               "size_t index_size_bytes = (leaf_depth < 32u ? leaf_depth : 31u) / 8u + 1u;\n    const"),
        Change(SIGNATURE, "size_t index_size_bytes = SHRINCS_LEAF_INDEX_SIZE_BYTES(SHRINCS_FXMSS_HEIGHT - leaf.height);",
               "unsigned depth = SHRINCS_FXMSS_HEIGHT - leaf.height;\n"
               "    size_t index_size_bytes = (depth < 32u ? depth : 31u) / 8u + 1u;")],
    "only the usual leaf indexes below depth 32": [
        Change(SIGNATURE, "    *leaf_index = value;\n",
               "    if (leaf_depth > 32u && value > 1u) { return SHRINCS_MALFORMED_LEAF_INDEX_OUT_OF_RANGE; }\n"
               "    *leaf_index = value;\n")],
    "counter read on one byte": [
        Change(SIGNATURE, "view->counter = (uint16_t)(((unsigned)fxmss_part[0] << 8) | fxmss_part[1]);",
               "view->counter = fxmss_part[1];")],
    "only the smallest counter accepted": [Change(VERIFY, CLIMB_START, LEAST_COUNTER_CHECK + CLIMB_START)],
    # Lengths.
    "bytes after a stateful signature ignored": [
        Change(SIGNATURE, "if (fxmss_part_bytes != expected_fxmss_bytes) {",
               "if (fxmss_part_bytes < expected_fxmss_bytes) {")],
    "bytes after a stateless signature ignored": [
        Change(SIGNATURE, "if (length_bytes != SHRINCS_SL_SIGNATURE_SIZE_BYTES) {",
               "if (length_bytes < SHRINCS_SL_SIGNATURE_SIZE_BYTES) {")],
    "kind of signature taken from its length": [
        Change(SIGNATURE, "if (indicator == SHRINCS_FXMSS_HEIGHT) {",
               "if (length_bytes == SHRINCS_SL_SIGNATURE_SIZE_BYTES) {")],
    "message one byte too long verified": [
        Change(VERIFY, MESSAGE_LIMIT, MESSAGE_LIMIT.replace("_BYTES)", "_BYTES + 1u)"))],
    "message one byte too long signed": [
        Change(SIGN, MESSAGE_LIMIT, MESSAGE_LIMIT.replace("_BYTES)", "_BYTES + 1u)"))],
    "longest message mistyped": [Change(PARAMS, "((UINT64_C(1) << 61) - 384u)", "((UINT64_C(1) << 60) - 384u)")],
    "fields of a refusal left as they were": [
        Change(LIBRARY_FILE, "    memset(target, 0, sizeof(*target));\n", "")],
    "leaf named by a signature without state": [
        Change(VERIFY, "? view.stateful.leaf.height : 0u;", "? view.stateful.leaf.height : 1u;")],
    "long public keys accepted": [
        Change(VERIFY, "if (public_key_length != SHRINCS_PUBLIC_KEY_SIZE_BYTES) {",
               "if (public_key_length < SHRINCS_PUBLIC_KEY_SIZE_BYTES) {")],
    "context length not checked": [Change(VERIFY, CONTEXT_CHECK, "if (0) {")],
    "context of 255 bytes refused": [Change(VERIFY, CONTEXT_CHECK, CONTEXT_CHECK.replace(">", ">="))],
    # What the message binds.
    "context not bound": [
        Change(DIGEST, "    bound->parts[1].length = context_length;",
               "    bound->parts[1].length = 0; bound->prefix[1] = 0;")],
    "context length not bound": [
        Change(DIGEST, "bound->prefix[1] = (unsigned char)context_length;", "bound->prefix[1] = 0;")],
    "stateful path that does not bind the stateless root": [
        Change(VERIFY, STATEFUL_BINDING, STATEFUL_BINDING.replace("STATELESS_ROOT", "STATEFUL_ROOT"))],
    "stateless path that does not bind the stateful root": [
        Change(VERIFY, STATELESS_BINDING, STATELESS_BINDING.replace("STATEFUL_ROOT", "STATELESS_ROOT"))],
    "checksum on one byte": [
        Change(INDEXES, "uint32_t checksum = SHRINCS_WOTS_TW_CHECKSUM_MAX - index_sum;",
               "uint32_t checksum = (SHRINCS_WOTS_TW_CHECKSUM_MAX - index_sum) % 256u;")],
    "hypertree index on 32 bits": [
        Change(DIGEST, "fields->tree_index = tree_index % ((uint64_t)1 << SHRINCS_SPHX_TREE_INDEX_BITS);",
               "fields->tree_index = tree_index % ((uint64_t)1 << 32);")],
    # The roots.
    "stateful root refused when it is zeros": [
        Change(VERIFY, STATEFUL_START,
               zero_root_refusal("stateful_root", "SHRINCS_STATEFUL_ROOT_MISMATCH") + STATEFUL_START),
        Change(VERIFY, STATELESS_START,
               zero_root_refusal("&public_key[SHRINCS_STATEFUL_ROOT_OFFSET]", "SHRINCS_STATELESS_ROOT_MISMATCH")
               + STATELESS_START)],
    "stateful root of zeros that accepts a wrong digit sum": [
        Change(VERIFY, COUNTER_REFUSAL, zero_root_refusal("stateful_root", "SHRINCS_OK") + COUNTER_REFUSAL)],
    "stateful root of zeros that accepts any root": [
        Change(VERIFY, CLIMB_START, zero_root_refusal("stateful_root", "SHRINCS_OK") + CLIMB_START)],
    "stateful path that also accepts the stateless root": [
        Change(VERIFY, STATEFUL_COMPARISON,
               STATEFUL_COMPARISON + " && memcmp(root, &public_key[SHRINCS_STATELESS_ROOT_OFFSET], 16u) != 0")],
    "stateless path that also accepts the stateful root": [
        Change(VERIFY, STATELESS_COMPARISON,
               STATELESS_COMPARISON + " && memcmp(root, &public_key[SHRINCS_STATEFUL_ROOT_OFFSET], 16u) != 0")],
    # The signer.
    "last leaf of an unbalanced tree used twice": [
        Change(STRUCTURE, """    if (state_counter == structure.depth) {
        leaf->height = (uint8_t)(SHRINCS_FXMSS_HEIGHT - structure.depth);
        leaf->index = 0;""", """    if (state_counter == structure.depth) {
        leaf->height = (uint8_t)(SHRINCS_FXMSS_HEIGHT - structure.depth);
        leaf->index = 1;""")],
    "reservation that signs twice": [
        Change(LIBRARY_FILE, "        signing->reservation->counter = SHRINCS_SPENT_COUNTER;\n", "")],
    "record whose counter does not move": [
        Change(LIBRARY_FILE, "shrincs_encode_record(record, public_key, counter + 1u);",
               "shrincs_encode_record(record, public_key, counter);")],
    "signer that skips the smallest counter": [
        Change(GRINDING, "                *counter = (uint16_t)(first_counter + lane);\n",
               "                static int is_skipped;\n"
               "                if (!is_skipped) { is_skipped = 1; continue; }\n"
               "                is_skipped = 0;\n"
               "                *counter = (uint16_t)(first_counter + lane);\n")],
    "every key called consistent": [
        Change(LIBRARY_FILE, "is_expected && shrincs_equals_its_regeneration(check->engine, check->secret_key, &key);",
               "is_expected;")],
    "key of another structure whose work is done": [
        Change(LIBRARY_FILE, "            check->structure == NULL ||\n", "            check->structure != NULL ||\n")],
    "key of the other shape called the one that is wanted": [
        Change(LIBRARY_FILE, "memcmp(check->structure, check->secret_key + SHRINCS_STRUCTURE_OFFSET, "
               "SHRINCS_STRUCTURE_BYTES) == 0;",
               "check->structure[1] == check->secret_key[SHRINCS_STRUCTURE_OFFSET + 1u];")],
    "record given to an inconsistent key": [Change(LIBRARY_FILE, "if (!is_consistent) {", "if (0) {")],
    "signature with a state given without its verification": [
        Change(LIBRARY_FILE, SIGNER_VERIFICATION, "    if (0) {")],
    "refused signature with a state left in the memory of the caller": [
        Change(LIBRARY_FILE, SIGNER_VERIFICATION + "\n        shrincs_wipe_bytes(signing->signature, "
               "SHRINCS_SL_SIGNATURE_SIZE_BYTES);\n", SIGNER_VERIFICATION + "\n")],
    "signature without state given for a key that has changed": [
        Change(LIBRARY_FILE, "    if (!top.is_known) {", "    if (0 && !top.is_known) {")],
    "refused signature left in the memory of the caller": [
        Change(LIBRARY_FILE, "    if (!top.is_known) {\n        shrincs_wipe_bytes(signing->signature, "
               "SHRINCS_SL_SIGNATURE_SIZE_BYTES);\n", "    if (!top.is_known) {\n")],
    "signature without state computed only once": [
        Change(LIBRARY_FILE, "    if (status != SHRINCS_OK || compared.has_difference) {", "    if (status != SHRINCS_OK) {")],
    "second computation that compares nothing": [
        Change("src/signature_writer.h", "        writer->has_difference = 1;", "        writer->has_difference = 0;")],
    "reservation that a failed signature leaves usable": [
        Change(LIBRARY_FILE, "        signing->reservation->counter = SHRINCS_SPENT_COUNTER;\n", ""),
        Change(LIBRARY_FILE, "        status = shrincs_sign_with_leaf(signing, &key, leaf, kept_trees);\n",
               "        status = shrincs_sign_with_leaf(signing, &key, leaf, kept_trees);\n"
               "        if (status == SHRINCS_OK) {\n"
               "            signing->reservation->counter = SHRINCS_SPENT_COUNTER;\n        }\n")],
    "reservation that a missing job leaves usable": [
        Change(LIBRARY_FILE, "        signing->reservation->counter = SHRINCS_SPENT_COUNTER;\n"
                             "        status = shrincs_sign_with_leaf(signing, &key, leaf, kept_trees);\n",
               "        const uint64_t counter = signing->reservation->counter;\n"
               "        signing->reservation->counter = SHRINCS_SPENT_COUNTER;\n"
               "        status = shrincs_sign_with_leaf(signing, &key, leaf, kept_trees);\n"
               "        if (status == SHRINCS_JOB_NOT_RUN) {\n"
               "            signing->reservation->counter = counter;\n        }\n")],
    "reservation of another key accepted": [
        Change(LIBRARY_FILE, "if (memcmp(public_key, reservation->public_key, SHRINCS_PUBLIC_KEY_SIZE_BYTES) != 0) {",
               "if (0) {")],
    "leaf past the last one": [
        Change(STRUCTURE, "if (state_counter >= shrincs_signature_budget(structure)) {",
               "if (state_counter > shrincs_signature_budget(structure)) {")],
    "long secret keys accepted": [
        Change(KEYS, "if (length != SHRINCS_SECRET_KEY_SIZE_BYTES) {",
               "if (length < SHRINCS_SECRET_KEY_SIZE_BYTES) {")],
    "context length not checked by the signer": [
        Change(SIGN, "if (context_length > SHRINCS_MAX_CONTEXT_SIZE_BYTES) {", "if (0) {")],
    "signature buffer not checked": [
        Change(LIBRARY_FILE, "if (signing->signature_capacity < SHRINCS_SL_SIGNATURE_SIZE_BYTES) {",
               "if (signing->signature_capacity + 1u < SHRINCS_SL_SIGNATURE_SIZE_BYTES) {")],
    "additional randomness ignored": [
        Change(SIGN, "optional_randomness != NULL ? optional_randomness : key->public_seed;", "key->public_seed;")],
    # The state record.
    "damaged record accepted": [
        Change(STATE, "if (memcmp(expected, record, SHRINCS_RECORD_SIZE_BYTES) != 0) {",
               "if (memcmp(expected, record, SHRINCS_RECORD_MAGIC_SIZE_BYTES) != 0) {")],
    "record of another format accepted": [
        Change(STATE, "if (memcmp(expected, record, SHRINCS_RECORD_SIZE_BYTES) != 0) {",
               "if (memcmp(&expected[SHRINCS_RECORD_PUBLIC_KEY_OFFSET], &record[SHRINCS_RECORD_PUBLIC_KEY_OFFSET], "
               "56u) != 0) {")],
    "record of another key accepted": [
        Change(STATE, "if (memcmp(&record[SHRINCS_RECORD_PUBLIC_KEY_OFFSET], public_key, "
                      "SHRINCS_PUBLIC_KEY_SIZE_BYTES) != 0) {", "if (0) {")],
    "one leaf more than the tree has": [
        Change(LIBRARY_FILE, "    if (counter >= reading.budget) {", "    if (counter > reading.budget) {")],
    # The structure and the lengths.
    "unknown shape accepted": [
        Change(STRUCTURE, "if (!is_known_shape || depth == 0 || is_too_deep) {", "if (depth == 0 || is_too_deep) {")],
    "stateful signature shorter than the shortest": [
        Change(SIGNATURE, "if (length_bytes < SHRINCS_SF_SIGNATURE_SIZE_MIN_BYTES || length_bytes > "
                          "SHRINCS_SF_SIGNATURE_SIZE_MAX_BYTES) {",
               "if (length_bytes > SHRINCS_SF_SIGNATURE_SIZE_MAX_BYTES) {")],
    "tree of depth 0": [
        Change(STRUCTURE, "if (!is_known_shape || depth == 0 || is_too_deep) {",
               "if (!is_known_shape || is_too_deep) {")],
    "balanced tree of depth 33": [
        Change(STRUCTURE, "depth > SHRINCS_BXMSS_MAX_DEPTH", "depth > SHRINCS_BXMSS_MAX_DEPTH + 1u")],
    # The trees of a signature, and the signature put together from them.
    "second computation skipped": [
        Change(LIBRARY_FILE, "    status = shrincs_compute_stateless(signing, &compared);\n", "")],
    "top tree computed once whatever its root": [
        Change(SIGN, "if (shrincs_same_value(top_tree->root.bytes, key->stateless_root)) {", "if (1) {")],
    "FORS values not held to the roots of their trees": [
        Change(ASSEMBLY, "return shrincs_same_value(implied, fors_public_key);", "return 1;")],
    "layer not held to the root of its tree": [
        Change(ASSEMBLY, "return shrincs_same_value(implied, tree->root.bytes);", "return 1;")],
    "every layer signs the FORS public key": [
        Change(ASSEMBLY, "        message = tree->root.bytes;\n", "")],
    "sibling of the wrong side in a chunk": [
        Change(TREEHASH, "nodes[((followed->index >> level) - first_index) ^ 1u]",
               "nodes[(followed->index >> level) - first_index]")],
    "sibling of the wrong side above the chunks": [
        Change(TREEHASH, "is_on_the_right ? waiting[level] : node;", "is_on_the_right ? node : waiting[level];")],
    "path of a leaf that is in another chunk": [
        Change(TREEHASH, "shrincs_holds_the_followed_leaf(chunk, followed) ? followed : NULL", "followed")],
    "parts of a layer joined under the first tree": [
        Change(STATELESS_TREES, "shrincs_leaf_source leaves = shrincs_layer_leaves(work->secret_seed, leaf.tree);\n"
                                "    shrincs_layer_tree *tree",
               "leaf.tree.index = 0;\n"
               "    shrincs_leaf_source leaves = shrincs_layer_leaves(work->secret_seed, leaf.tree);\n"
               "    shrincs_layer_tree *tree")],
    "last leaves of an unbalanced tree forgotten": [
        Change(STATEFUL_TREE, "return SHRINCS_CEILDIV(shrincs_row_length(tree), SHRINCS_LEAVES_PER_JOB);",
               "return shrincs_row_length(tree) / SHRINCS_LEAVES_PER_JOB + (shrincs_row_length(tree) < 16u);")],
    "signing leaf not left out of the row": [
        Change(STATEFUL_TREE, "place < left_out ? place : place + 1u;", "place;")],
    # Jobs, and trees kept by the caller.
    "job that has not run unseen": [
        Change(JOBS, "        if (jobs->compressions[number] == 0) {", "        if (0) {")],
    "job past the last one run": [
        Change(JOBS, "    if (number < call.jobs->count) {", "    if (number <= call.jobs->count) {")],
    "compressions of the jobs not counted": [
        Change(JOBS, "        *compressions += jobs->compressions[number];\n", "")],
    "kept trees of any length read": [
        Change(KEPT, "if (help->kept_trees_length != expected_length || expected_length == 0) {",
               "if (expected_length == 0) {")],
    "kept trees one node too short read": [
        Change(KEPT, "if (help->kept_trees_length != expected_length || expected_length == 0) {",
               "if (help->kept_trees_length + 16u < expected_length || expected_length == 0) {")],
    "kept trees of another key read": [
        Change(KEPT, "    if (!shrincs_kept_roots_are_those_of(kept, key)) {", "    if (0) {")],
    "kept stateful root not compared": [
        Change(KEPT, "           memcmp(stateful_root->bytes, key->stateful_root, SHRINCS_HASH_SIZE_BYTES) == 0;",
               "           stateful_root != NULL;")],
    "kept top root not compared": [
        Change(KEPT, "    return memcmp(top_root->bytes, key->stateless_root, SHRINCS_HASH_SIZE_BYTES) == 0 &&",
               "    return top_root != NULL &&")],
    "kept path that holds the ancestors": [
        Change(KEPT, "((leaf_index >> level) ^ 1u)", "(leaf_index >> level)")],
    "kept node of the spine one leaf too high": [
        Change(KEPT, "path[0] = spine[place - 1u];", "path[0] = spine[place];")],
    "trees of a wrong key kept": [
        Change(LIBRARY_FILE, "    } else if (!shrincs_kept_roots_are_those_of(nodes, key)) {", "    } else if (0) {")],
    "wrong trees left to the caller": [
        Change(LIBRARY_FILE, "        memset(keeping->trees, 0, keeping->trees_length);\n", "")],
    "deep balanced tree kept": [
        Change(KEPT, "#define SHRINCS_KEPT_BALANCED_MAX_DEPTH 16u", "#define SHRINCS_KEPT_BALANCED_MAX_DEPTH 17u")],
    # The bound of the chains.
    "step of more chains than sorted": [
        Change("src/chains.h", "    if (walking_count > sorted->count) {\n        walking_count = sorted->count;\n    }\n", "")],
}

# The same wrong comparisons of a root, on each path.
for path_name, right_comparison, public_root in (
        ("stateful", STATEFUL_COMPARISON, "stateful_root"), ("stateless", STATELESS_COMPARISON, "stateless_root")):
    wrong_comparisons = {
        "never compared": "0",
        "compared on 8 bytes": f"memcmp(root, {public_root}, 8u) != 0",
        "compared on 15 bytes": f"memcmp(root, {public_root}, 15u) != 0",
        "compared from its second byte": f"memcmp(&root[1], &{public_root}[1], 15u) != 0",
        "compared as a string": f"strncmp((const char *)root, (const char *){public_root}, 16u) != 0",
        "compared with its halves folded": halves_differ(public_root),
    }
    for description, wrong_comparison in wrong_comparisons.items():
        FAULTS[f"{path_name} root {description}"] = [Change(VERIFY, right_comparison, wrong_comparison)]


# What a wrong use of the instructions gives: a vector in another order, a round too few, another lane.
ARM_FAULTS = {
    "ARM: message words left little-endian": [Change(
        ARM_LANES, "schedule[i] = vreinterpretq_u32_u8(vrev32q_u8(little_endian_bytes));",
        "schedule[i] = vreinterpretq_u32_u8(little_endian_bytes);")],
    "ARM: rounds on the state they just changed": [Change(
        ARM_LANES, "vsha256h2q_u32(lane->efgh, lane->abcd, round_input)",
        "vsha256h2q_u32(lane->efgh, abcd_after, round_input)")],
    "ARM: schedule from the wrong words": [Change(
        ARM_LANES, "vsha256su1q_u32(with_sigma_zero, third, fourth)",
        "vsha256su1q_u32(with_sigma_zero, second, fourth)")],
    "ARM: one group of schedule words too few": [Change(
        ARM_LANES, "#define SHRINCS_SCHEDULE_EXTENSION_GROUPS 12u", "#define SHRINCS_SCHEDULE_EXTENSION_GROUPS 11u")],
    "ARM: state from before the block not added": [Change(
        ARM_LANES, "lanes[lane].efgh = vaddq_u32(lanes[lane].efgh, saved_efgh[lane]);", "")],
    "ARM: every lane reads the first block": [Change(
        ARM_LANES, "&blocks[group * lane_count + lane]", "&blocks[group * lane_count]")],
    "ARM: digest left little-endian": [Change(
        ARM_LANES, "vrev32q_u8(vreinterpretq_u8_u32(lanes[lane].abcd))", "vreinterpretq_u8_u32(lanes[lane].abcd)")],
    # The rounds 4 to 7 on the other vector units, and the words around them.
    "ARM: word 7 of a value taken from the wrong halves": [Change(
        ARM_HASHES, "uint32x4_t word_7 = shrincs_arm_straddling(value_words[1], value_words[2]);",
        "uint32x4_t word_7 = shrincs_arm_straddling(value_words[2], value_words[1]);")],
    "ARM: constant of the round 6 in the round 7": [Change(
        ARM_HASHES, "vaddq_u32(e, vdupq_n_u32(SHRINCS_ROUND_CONSTANTS[7]))",
        "vaddq_u32(e, vdupq_n_u32(SHRINCS_ROUND_CONSTANTS[6]))")],
    "ARM: word 5 added to one half of the state": [Change(
        ARM_HASHES, "vaddq_u32(group->e_after_5_without_word, word_5)", "group->e_after_5_without_word")],
    "ARM: majority of the wrong round": [Change(
        ARM_HASHES, "shrincs_arm_second_sum(a_after_5, a_after_4, a)", "shrincs_arm_second_sum(a_after_5, a_after_4, b)")],
    "ARM: words 20 to 23 never made": [Change(
        ARM_HASHES, "    shrincs_arm_extend_at(lane, 0);\n    shrincs_arm_extend_at(lane, 1u);\n",
        "    shrincs_arm_extend_at(lane, 0);\n")],
    "ARM: output without the state after pk_seed": [Change(
        ARM_HASHES, "return vaddq_u32(vsha256hq_u32(lane->abcd, lane->efgh, round_input), start->abcd);",
        "(void)start;\n    return vsha256hq_u32(lane->abcd, lane->efgh, round_input);")],
    "ARM: third lane of an odd group left as it was": [Change(
        ARM_HASHES, "        shrincs_arm_rounds_at(&lanes[2], place, constants);\n", "")],
    # The walks, the trees and the lists built on them.
    "ARM: a chain alone in its group forgotten": [Change(
        ARM_CONSTRUCTIONS, "        if (remainder > 0) {", "        if (remainder > 1u) {")],
    "ARM: hash index that stays the same": [Change(
        ARM_CONSTRUCTIONS, "            next_index_words[group] = vaddq_u32(next_index_words[group], one_step);\n", "")],
    "ARM: hash index of the last group that stays the same": [Change(
        ARM_CONSTRUCTIONS, "shrincs_arm_end_of(chain_words[lane], index_words[lane] + step_word)",
        "shrincs_arm_end_of(chain_words[lane], index_words[lane] + 0u * step_word)")],
    "ARM: chains sorted, then given back in that order": [Change(
        ARM_CONSTRUCTIONS, "        size_t place = sorted.order.places[chain];\n", "        size_t place = chain;\n")],
    "ARM: high half of a node index never moved": [Change(
        ARM_CONSTRUCTIONS, "if (first_high_half != nodes->first_high_half || last_high_half != nodes->last_high_half) {",
        "if (0) {")],
    "ARM: high half of a node index that follows its first node only": [Change(
        ARM_CONSTRUCTIONS, "if (first_high_half != nodes->first_high_half || last_high_half != nodes->last_high_half) {",
        "if (first_high_half != nodes->first_high_half) {")],
    "ARM: left and right children exchanged": [Change(
        ARM_CONSTRUCTIONS, "UINT32_C(0) - (index & 1u)", "(index & 1u) - UINT32_C(1)")],
    "ARM: stateful climb under the head of the child": [Change(
        ARM_CONSTRUCTIONS, "{(uint8_t)(leaf_height + level + 1u), node_index}",
        "{(uint8_t)(leaf_height + level), node_index}")],
    "ARM: last two FORS trees that stay at their leaves": [Change(
        ARM_CONSTRUCTIONS, "        shrincs_arm_climb_last_trees(&forest, height);",
        "        if (height == 0) { shrincs_arm_climb_last_trees(&forest, height); }")],
    "ARM: length of a list never written": [Change(
        ARM_CONSTRUCTIONS, "            if (block + 1u == block_count) {", "            if (block == block_count) {")],
    "ARM: every public key compressed from the first tips": [Change(
        ARM_CONSTRUCTIONS, "{&keys[key].public_key, tips[key], chain_count, vdupq_n_u16(0)}",
        "{&keys[key].public_key, tips[0], chain_count, vdupq_n_u16(0)}")],
    "ARM: grinding that starts at the counter 1": [Change(
        ARM_CONSTRUCTIONS, "shrincs_arm_give_counter(&lanes[lane], &before_counter, first + lane);",
        "shrincs_arm_give_counter(&lanes[lane], &before_counter, first + lane + 1u);")],
    "ARM: digits summed without the high ones": [Change(
        ARM_CONSTRUCTIONS, "vaddlvq_u8(vaddq_u8(low_digits, high_digits))", "vaddlvq_u8(low_digits)")],
    "ARM: counter of the first lane given for the others": [Change(
        ARM_CONSTRUCTIONS, "                *counter = first + lane;\n", "                *counter = first;\n")],
    "ARM: leaves of a last group that is not full written past the end": [Change(
        ARM_CONSTRUCTIONS, "place < leaves_together && done + place < leaf_count; place++) {\n"
                           "            shrincs_arm_store_value(leaves",
        "place < leaves_together && done + place <= leaf_count; place++) {\n"
        "            shrincs_arm_store_value(leaves")],
}

X86_FAULTS = {
    "x86-64: message words left little-endian": [Change(
        X86_LANES, "schedule[i] = shrincs_x86_reverse_word_bytes(little_endian_words);",
        "schedule[i] = little_endian_words;")],
    "x86-64: the two halves of the state exchanged": [Change(
        X86_LANES, "_mm_sha256rnds2_epu32(lane->cdgh, lane->abef, round_input)",
        "_mm_sha256rnds2_epu32(lane->abef, lane->cdgh, round_input)")],
    "x86-64: the same two round inputs twice": [Change(
        X86_LANES, "#define SHRINCS_X86_HIGH_WORDS_TO_LOW 0x0e", "#define SHRINCS_X86_HIGH_WORDS_TO_LOW 0x04")],
    "x86-64: schedule without the word seven back": [Change(
        X86_LANES, "_mm_add_epi32(with_sigma_zero, seven_back)", "_mm_add_epi32(with_sigma_zero, third)")],
    "x86-64: one group of schedule words too few": [Change(
        X86_LANES, "#define SHRINCS_X86_SCHEDULE_EXTENSION_GROUPS 12u",
        "#define SHRINCS_X86_SCHEDULE_EXTENSION_GROUPS 11u")],
    "x86-64: state from before the block not added": [Change(
        X86_LANES, "lanes[lane].cdgh = _mm_add_epi32(lanes[lane].cdgh, saved[lane].cdgh);", "")],
    "x86-64: a message read at the wrong stride": [Change(
        X86_LANES, "&blocks[group * stride + lane]", "&blocks[group * lane_count + lane]")],
    "x86-64: the odd last lane forgotten": [Change(
        X86_LANES, """    if (lane == lane_count) {
        return;
    }
    if (wipes_working_vectors) {
        shrincs_x86_hash_secret_lanes_1""", """    if (lane <= lane_count) {
        return;
    }
    if (wipes_working_vectors) {
        shrincs_x86_hash_secret_lanes_1""")],
    "x86-64: digest left little-endian": [Change(
        X86_LANES, "shrincs_x86_store(outputs[lane], shrincs_x86_reverse_word_bytes(first_words));",
        "shrincs_x86_store(outputs[lane], first_words);")],
    # The constructions: the words of a message around a value, the walks, the trees and the lists.
    "x86-64: value one byte too far in its block": [Change(
        X86_CONSTRUCTIONS, "(((place) ^ 3) - 6) ^ 3", "(((place) ^ 3) - 5) ^ 3")],
    "x86-64: end of a value from the wrong bytes": [Change(
        X86_CONSTRUCTIONS, "(((place) ^ 3) + 10) ^ 3", "(((place) ^ 3) + 9) ^ 3")],
    "x86-64: words 20 to 23 from the wrong vectors": [Change(
        X86_CONSTRUCTIONS, "_mm_alignr_epi8(fourth, third, SHRINCS_X86_ONE_WORD_BYTES);\n    lane->schedule[place]",
        "_mm_alignr_epi8(fourth, second, SHRINCS_X86_ONE_WORD_BYTES);\n    lane->schedule[place]")],
    "x86-64: output without half of the state after pk_seed": [Change(
        X86_CONSTRUCTIONS, "        lanes[lane].cdgh = _mm_add_epi32(lanes[lane].cdgh, start->cdgh);\n", "")],
    "x86-64: an odd last chain walked as a pair": [Change(
        X86_CONSTRUCTIONS, "return count - first < SHRINCS_X86_MAX_LANES ? count - first : SHRINCS_X86_MAX_LANES;",
        "return first < count ? SHRINCS_X86_MAX_LANES : 0;")],
    "x86-64: hash index that stays the same": [Change(
        X86_CONSTRUCTIONS, "                ends[place + lane] = _mm_add_epi32(ends[place + lane], one_step);\n",
        "                ends[place + lane] = _mm_or_si128(ends[place + lane], one_step);\n")],
    "x86-64: chains sorted, then given back in that order": [Change(
        X86_CONSTRUCTIONS, "values[chain] = sorted[order.places[chain]];", "values[chain] = sorted[chain];")],
    "x86-64: high half of a node index forgotten": [Change(
        X86_CONSTRUCTIONS, "(height << SHRINCS_HALF_WORD_BITS) | (index >> SHRINCS_HALF_WORD_BITS)",
        "height << SHRINCS_HALF_WORD_BITS")],
    "x86-64: left and right children exchanged": [Change(
        X86_CONSTRUCTIONS, "-(int)(index & 1u)", "(int)(index & 1u) - 1")],
    "x86-64: stateful climb under the head of the child": [Change(
        X86_CONSTRUCTIONS, "{(uint8_t)(leaf_height + level + 1u), node_index}",
        "{(uint8_t)(leaf_height + level), node_index}")],
    "x86-64: length of a list never written": [Change(
        X86_CONSTRUCTIONS, "            if (vector + 1u == vector_count) {", "            if (vector == vector_count) {")],
    "x86-64: padding of a list one vector too late": [Change(
        X86_CONSTRUCTIONS, "return piece == value_count ? ", "return piece == value_count + 1u ? ")],
    "x86-64: both public keys of a pair compressed from the first tips": [Change(
        X86_CONSTRUCTIONS, "{tips[0], tips[1]}", "{tips[0], tips[0]}")],
    "x86-64: digits summed without the high ones": [Change(
        X86_CONSTRUCTIONS, "_mm_add_epi8(low_digits, high_digits)", "_mm_add_epi8(low_digits, _mm_setzero_si128())")],
    "x86-64: digits of half a hash summed": [Change(
        X86_CONSTRUCTIONS, "(uint32_t)_mm_cvtsi128_si32(halves) + (uint32_t)_mm_extract_epi16(halves, 4)",
        "2u * (uint32_t)_mm_cvtsi128_si32(halves)")],
    "x86-64: first counter of four given for the others": [Change(
        X86_CONSTRUCTIONS, "                *counter = first + place;\n", "                *counter = first;\n")],
    "x86-64: the last pair of FORS trees that stays at its leaves": [Change(
        X86_CONSTRUCTIONS, "    for (size_t first = 0; first < SHRINCS_SPHX_FORS_COUNT; first += SHRINCS_X86_MAX_LANES) {",
        "    for (size_t first = 0; first < SHRINCS_SPHX_FORS_COUNT - (height > 0 ? 2u : 0); "
        "first += SHRINCS_X86_MAX_LANES) {")],
    "x86-64: AVX2 chosen before the SHA instructions": [Change(
        LIBRARY_FILE, "    if (shrincs_instruction_engine_detected()) {",
        "    if (shrincs_instruction_engine_detected() && !shrincs_avx2_lanes_detected()) {")],
}

AVX2_FAULTS = {
    "AVX2: message words left little-endian": [Change(
        AVX2_LANES, "values[place] = shrincs_avx2_reverse_word_bytes(both);", "values[place] = both;")],
    "AVX2: digest left little-endian": [Change(
        AVX2_LANES, "__m256i both = shrincs_avx2_reverse_word_bytes(rows[place]);", "__m256i both = rows[place];")],
    "AVX2: the last four lanes read as the first four": [Change(
        AVX2_LANES, "sources[place + SHRINCS_AVX2_VALUE_WORDS]", "sources[place]")],
    "AVX2: Sigma0 rotated by 23 bits": [Change(
        AVX2_LANES, "shrincs_avx2_rotate_right(words, 22)", "shrincs_avx2_rotate_right(words, 23)")],
    "AVX2: sigma1 shifted by 9 bits": [Change(
        AVX2_LANES, "_mm256_srli_epi32(words, 10)", "_mm256_srli_epi32(words, 9)")],
    "AVX2: Maj without the bits of b": [Change(
        AVX2_LANES, "return _mm256_xor_si256(word_b, differs_from_both);",
        "return _mm256_or_si256(word_b, differs_from_both);")],
    "AVX2: schedule with the word eight back": [Change(
        AVX2_LANES, "schedule[(place + 9u) % SHRINCS_BLOCK_WORDS]", "schedule[(place + 8u) % SHRINCS_BLOCK_WORDS]")],
    "AVX2: state from before the block not added": [Change(
        AVX2_LANES, "states[word] = _mm256_add_epi32(states[word], state[word]);", "states[word] = state[word];")],
    "AVX2: output without the state after pk_seed": [Change(
        AVX2_LANES, "outputs[word] = _mm256_add_epi32(state[word], start[word]);",
        "(void)start;\n        outputs[word] = state[word];")],
    "AVX2: a last group written whole": [Change(
        AVX2_LANES, "count - first < SHRINCS_AVX2_LANES ? count - first : SHRINCS_AVX2_LANES;",
        "first < count ? SHRINCS_AVX2_LANES : 0;")],
    "AVX2: high halves of the registers left as they are": [Change(
        REGISTERS, '__asm__ volatile("vzeroall"', '__asm__ volatile("nop"')],
    # The hashes of one block: the words around a value, and what a group keeps of its address.
    "AVX2: hash index left out of the address": [Change(
        AVX2_HASHES, "_mm256_or_si256(index_words, shrincs_avx2_high_halves(values[0]))",
        "_mm256_or_si256(_mm256_setzero_si256(), shrincs_avx2_high_halves(values[0]))")],
    "AVX2: node index left out of the address": [Change(
        AVX2_HASHES, "_mm256_or_si256(index_words, shrincs_avx2_high_halves(lefts[0]))",
        "_mm256_or_si256(_mm256_setzero_si256(), shrincs_avx2_high_halves(lefts[0]))")],
    "AVX2: value without its padding": [Change(
        AVX2_HASHES, "shrincs_avx2_straddling(values[3], shrincs_avx2_repeated(SHRINCS_AVX2_PADDING_START))",
        "shrincs_avx2_straddling(values[3], _mm256_setzero_si256())")],
    "AVX2: two children under the length of one": [Change(
        AVX2_HASHES, "shrincs_avx2_length_of(2u)", "shrincs_avx2_length_of(1u)")],
    "AVX2: word 20 made without the word 4": [Change(
        AVX2_HASHES, "schedule[4] = group->word_4;", "schedule[4] = _mm256_setzero_si256();")],
    "AVX2: word 19 made from the part of the word 18": [Change(
        AVX2_HASHES, "group->parts_of_words_16_to_19[3], schedule[12]", "group->parts_of_words_16_to_19[2], schedule[12]")],
    "AVX2: the same counter in the eight lanes": [Change(
        AVX2_HASHES, "_mm256_add_epi32(shrincs_avx2_repeated(first_counter), shrincs_avx2_lane_numbers())",
        "shrincs_avx2_repeated(first_counter)")],
    # The constructions: the walks, the lists, the search of a counter and the trees.
    "AVX2: a chain that walks as far as its neighbours": [Change(
        AVX2_CONSTRUCTIONS, "_mm256_cmpgt_epi32(step_counts, shrincs_avx2_repeated(step))",
        "_mm256_cmpeq_epi32(step_counts, step_counts)")],
    "AVX2: hash index that stays the same": [Change(
        AVX2_CONSTRUCTIONS, "index_words = _mm256_add_epi32(index_words, one_step);",
        "index_words = _mm256_or_si256(index_words, one_step);")],
    "AVX2: every chain under the number 0": [Change(
        AVX2_CONSTRUCTIONS, "_mm256_or_si256(head[SHRINCS_AVX2_HEAD_WORDS - 1u], raised_numbers)",
        "_mm256_andnot_si256(raised_numbers, head[SHRINCS_AVX2_HEAD_WORDS - 1u])")],
    "AVX2: the chains of every key under the first one": [Change(
        AVX2_CONSTRUCTIONS, "&keys[position / (uint32_t)chain_count]", "&keys[0]")],
    "AVX2: chains sorted, then given back in that order": [Change(
        AVX2_CONSTRUCTIONS, "signature_values[chains.numbers[lane]] = reached[lane];",
        "signature_values[shrincs_avx2_in_lane(first, lane, chain_count)] = reached[lane];")],
    "AVX2: list that begins each value with the third word before it": [Change(
        AVX2_CONSTRUCTIONS, "before = values[3];", "before = values[2];")],
    "AVX2: length of a list never written": [Change(
        AVX2_CONSTRUCTIONS, "words[word_count - 1u] = shrincs_avx2_length_of(value_count);",
        "words[word_count - 1u] = _mm256_setzero_si256();")],
    "AVX2: digits summed without the high ones": [Change(
        AVX2_CONSTRUCTIONS, "_mm256_add_epi8(low_digits, high_digits)", "_mm256_add_epi8(low_digits, low_digits)")],
    "AVX2: the last good counter of eight given": [Change(
        AVX2_CONSTRUCTIONS, "(uint32_t)__builtin_ctz(wanted_lanes)", "31u - (uint32_t)__builtin_clz(wanted_lanes)")],
    "AVX2: counters counted by groups of eight": [Change(
        AVX2_CONSTRUCTIONS, "((size_t)*counter / SHRINCS_MAX_LANES + 1u) * SHRINCS_MAX_LANES",
        "((size_t)*counter / SHRINCS_AVX2_LANES + 1u) * SHRINCS_AVX2_LANES")],
    "AVX2: high half of a node index forgotten": [Change(
        AVX2_CONSTRUCTIONS, "shrincs_avx2_straddling(shrincs_avx2_repeated(height), indexes)",
        "shrincs_avx2_straddling(shrincs_avx2_repeated(height), _mm256_setzero_si256())")],
    "AVX2: the high half of the last index of eight not looked at": [Change(
        AVX2_CONSTRUCTIONS, "nodes->high_halves[1] != last_index >> SHRINCS_HALF_WORD_BITS", "last_index == 0")],
    "AVX2: left child always the node": [Change(
        AVX2_CONSTRUCTIONS, "shrincs_avx2_select(lefts, is_on_the_right, siblings, nodes);",
        "shrincs_avx2_select(lefts, is_on_the_right, nodes, nodes);")],
    "AVX2: the last FORS trees at the leaves of the first ones": [Change(
        AVX2_CONSTRUCTIONS, "trees.leaf_indexes[lane] = leaf_indexes[tree];",
        "trees.leaf_indexes[lane] = leaf_indexes[lane];")],
}

DETECTION_FAULTS = {
    "arm": {"ARM: never detected": [Change(
        ARM_LANES, "static int shrincs_arm_lanes_detected(void) {", "static int shrincs_arm_lanes_detected(void) { return 0;")]},
    "x86": {"x86-64: never detected": [Change(
        X86_LANES, "#define SHRINCS_CPUID_EBX_SHA (1u << 29)", "#define SHRINCS_CPUID_EBX_SHA 0u")]},
    "avx2": {"AVX2: never detected": [Change(
        AVX2_LANES, "#define SHRINCS_CPUID_EBX_AVX2 (1u << 5)", "#define SHRINCS_CPUID_EBX_AVX2 0u")]},
}

ENGINE_FAULTS = {"SHRINCS_ENGINE_ARM_SHA2": ARM_FAULTS, "SHRINCS_ENGINE_X86_SHA_NI": X86_FAULTS,
                 "SHRINCS_ENGINE_X86_AVX2": AVX2_FAULTS}
# Says which engine the library chooses on the processor that runs it.
ENGINE_PROGRAM = """#include <stdio.h>
#include "shrincs.c"
int main(void) {
    switch (shrincs_engine_fastest()) {
    case SHRINCS_ENGINE_ARM_SHA2: puts("SHRINCS_ENGINE_ARM_SHA2"); break;
    case SHRINCS_ENGINE_X86_SHA_NI: puts("SHRINCS_ENGINE_X86_SHA_NI"); break;
    case SHRINCS_ENGINE_X86_AVX2: puts("SHRINCS_ENGINE_X86_AVX2"); break;
    default: puts("SHRINCS_ENGINE_PORTABLE"); break;
    }
    return 0;
}
"""


def copy_library(copy):
    shutil.rmtree(copy, ignore_errors=True)
    for folder in COPIED_FOLDERS:
        shutil.copytree(LIBRARY / folder, copy / folder)


def plant(copy, name, changes):
    for change in changes:
        path = copy / change.file
        source = path.read_text(encoding="utf-8")
        if source.count(change.old) != 1:
            raise SystemExit(f"{name}: {change.file} does not hold this text once: {change.old}")
        path.write_text(source.replace(change.old, change.new), encoding="utf-8")


def compile_program(arguments):
    """Compiles with every engine on instructions in the library, whatever the processor."""
    command = [os.environ.get("CC", "cc"), "-std=c99", "-O1", "-w", "-DSHRINCS_ARM_SHA2=1", "-DSHRINCS_X86_SHA_NI=1",
               "-DSHRINCS_X86_AVX2=1", *map(str, arguments)]
    compilation = subprocess.run(command, capture_output=True, text=True, check=False)
    if compilation.returncode != 0:
        raise SystemExit(f"the copy does not compile:\n{compilation.stderr[:2000]}")


def faults_of_the_engine(work_folder):
    """The faults of the engine that the library chooses here. Those of an engine that never runs would go unseen."""
    source, program = work_folder / "engine.c", work_folder / "engine"
    source.write_text(ENGINE_PROGRAM, encoding="utf-8")
    compile_program(["-I", LIBRARY / "src", "-I", LIBRARY / "include", "-o", program, source])
    run = subprocess.run([*shlex.split(os.environ.get("RUNNER", "")), str(program)], capture_output=True, text=True,
                         check=True)
    return {**ENGINE_FAULTS.get(run.stdout.strip(), {}),
            **DETECTION_FAULTS.get(os.environ.get("SHRINCS_TEST_EXPECTED_ENGINE", ""), {})}


def build(copy, program):
    header = (copy / "include/shrincs.h").read_text(encoding="utf-8")
    version = ".".join(re.search(rf"SHRINCS_VERSION_{part} (\d+)", header).group(1)
                       for part in ("MAJOR", "MINOR", "PATCH"))
    compile_program([f'-DSHRINCS_TEST_DATA_DIRECTORY="{copy / "tests/data"}"',
                     f'-DSHRINCS_TEST_BUILD_VERSION="{version}"',
                     "-I", copy / "include", "-o", program, copy / "tests/test_shrincs.c"])


def failed_tests(program, time_limit_seconds):
    """The names of the tests that failed, or None when all of them passed."""
    try:
        run = subprocess.run([*shlex.split(os.environ.get("RUNNER", "")), str(program)], capture_output=True,
                             text=True, check=False, timeout=time_limit_seconds)
    except subprocess.TimeoutExpired:
        return [f"the tests did not end in {time_limit_seconds:.0f} seconds"]
    if run.returncode == 0:
        return None
    failures = [line for line in run.stderr.splitlines() if "FAILED" in line]
    names = sorted(set(re.findall(r"in (test_\w+):", "\n".join(failures))))
    return names or [f"the program stopped with status {run.returncode}"]


def try_fault(fault_folder, name, changes, time_limit_seconds):
    copy, program = fault_folder / "shrincs", fault_folder / "test_shrincs"
    copy_library(copy)
    plant(copy, name, changes)
    build(copy, program)
    failures = failed_tests(program, time_limit_seconds)
    shutil.rmtree(fault_folder)
    return failures


def try_every_fault(work_folder, faults, time_limit_seconds):
    """Each fault with the tests that failed on it, in the order of the list."""
    def attempt(numbered_fault):
        number, (name, changes) = numbered_fault
        return name, try_fault(work_folder / f"fault-{number}", name, changes, time_limit_seconds)

    with concurrent.futures.ThreadPoolExecutor(FAULTS_AT_ONCE) as pool:
        yield from pool.map(attempt, enumerate(faults.items()))


def refuse_lost_faults(faults):
    """Stops before anything is built when the code has changed under a fault: its text must be there, once."""
    lost = [f"{name}: {change.file}" for name, changes in faults.items() for change in changes
            if (LIBRARY / change.file).read_text(encoding="utf-8").count(change.old) != 1]
    if lost:
        raise SystemExit("these faults no longer find the text they change:\n  " + "\n  ".join(lost))


def time_limit_from_the_unchanged_tests(work_folder):
    """Runs the tests without a fault: they must pass, and their time gives the limit of the others."""
    start = time.monotonic()
    failures = try_fault(work_folder / "no-fault", "no fault", [], UNCHANGED_TIME_LIMIT_SECONDS)
    if failures is not None:
        raise SystemExit(f"the tests fail without any fault: {', '.join(failures)}")
    return max(SHORTEST_TIME_LIMIT_SECONDS, TIME_LIMIT_RATIO * (time.monotonic() - start))


def main():
    if len(sys.argv) not in (2, 3):
        raise SystemExit(__doc__)
    every_fault = {**FAULTS, **ARM_FAULTS, **X86_FAULTS, **AVX2_FAULTS}
    for detection_faults in DETECTION_FAULTS.values():
        every_fault.update(detection_faults)
    refuse_lost_faults(every_fault)
    if sys.argv[1] == "--texts":
        print(f"{len(every_fault)} faults find the text they change")
        print(f"in the code: {len(FAULTS)}, on ARM: {len(ARM_FAULTS)}, on x86-64: {len(X86_FAULTS)}, "
              f"on AVX2: {len(AVX2_FAULTS)}")
        return
    work_folder = pathlib.Path(sys.argv[1]).resolve()
    work_folder.mkdir(parents=True, exist_ok=True)
    if any(work_folder.iterdir()):
        raise SystemExit(f"{work_folder} is not empty")
    time_limit_seconds = time_limit_from_the_unchanged_tests(work_folder)
    faults = {**FAULTS, **faults_of_the_engine(work_folder)}
    chosen = {name: changes for name, changes in faults.items() if len(sys.argv) == 2 or sys.argv[2] in name}
    missed = []
    for name, failures in try_every_fault(work_folder, chosen, time_limit_seconds):
        if failures is None:
            missed.append(name)
        print(f"{'MISSED' if failures is None else 'caught'}  {name}: {', '.join(failures or [])}", flush=True)
    print(f"{len(chosen)} faults planted, {len(chosen) - len(missed)} caught, {len(missed)} missed")
    if missed:
        raise SystemExit("the tests let through: " + "; ".join(missed))


if __name__ == "__main__":
    main()

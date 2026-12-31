#!/usr/bin/env bash
# Copyright (c) 2026 Mounir R'Quiba. MIT license, see LICENSE. https://bitcoin2050.org
#
# Disassembles the functions every secret goes through, in the built constant_time program, and
# lists their conditional branches and their register-indexed loads (AArch64). A person then
# reads the list: each branch must depend on a loop counter or a public value, and no load
# address may depend on a secret.
#
# The compiler inlines the one-block compression and the ARM lanes into their callers: those are the
# functions to read. A name the compiler inlined everywhere is reported as absent.
#
# Usage: benchmarks/inspect_constant_time.sh <constant_time program> <output directory>
set -euo pipefail

if [ "$#" -ne 2 ]; then
    echo "usage: $0 <constant_time program> <output directory>" >&2
    exit 1
fi
program=$1
output_directory=$2
mkdir -p "$output_directory"
summary="$output_directory/summary.txt"
: > "$summary"

functions=(
    shrincs_compress_block_portable shrincs_compress_two_blocks_portable
    shrincs_arm_compress_lanes_1 shrincs_arm_compress_lanes_2 shrincs_arm_compress_lanes_3 shrincs_arm_compress_lanes_4
    shrincs_arm_hash_lanes_1 shrincs_arm_hash_lanes_2 shrincs_arm_hash_lanes_3 shrincs_arm_hash_lanes_4
    shrincs_arm_public_keys shrincs_arm_signature_values shrincs_arm_secret_values shrincs_arm_walk
    shrincs_arm_step_last_group shrincs_arm_compress_one_list shrincs_arm_fors_leaves
    shrincs_portable_lanes shrincs_compress_lane_sequences shrincs_hash_lanes_from_state shrincs_hash_from_state
    shrincs_stream_update shrincs_stream_finalize shrincs_source_leaves shrincs_wots_sign_chains shrincs_hmac_sha256
    shrincs_sha256_of_parts shrincs_secret_preimages shrincs_walk_chains shrincs_fors_leaves
    timing_secret_message_digest timing_wots_c_signature timing_fors_leaves timing_stateful_randomizer
)

symbols=$(nm "$program" | awk '{print $NF}')
for function_name in "${functions[@]}"; do
    # Mach-O puts an underscore before the name.
    symbol=$(printf '%s\n' "$symbols" | grep -E "^_?${function_name}\$" | head -n 1 || true)
    if [ -z "$symbol" ]; then
        echo "== $function_name: absent (inlined)" >> "$summary"
        continue
    fi
    listing="$output_directory/$function_name.dis"
    objdump -d --no-show-raw-insn --disassemble-symbols="$symbol" "$program" > "$listing"
    {
        echo "== $function_name: $(grep -cE '^ *[0-9a-f]+:' "$listing" || true) instructions"
        echo "conditional branches:"
        grep -E '[[:space:]](b\.[a-z]+|cbz|cbnz|tbz|tbnz)[[:space:]]' "$listing" || echo "  none"
        echo "register-indexed loads:"
        grep -E '[[:space:]]ldr[a-z]*[[:space:]].*\[x[0-9]+, x[0-9]+' "$listing" || echo "  none"
    } >> "$summary"
done
cat "$summary"

/* Copyright (c) 2026 Mounir R'Quiba. MIT license, see LICENSE. https://bitcoin2050.org */

/*
 * The tests of the library. This file includes the library's own source to reach its internal
 * functions, then the test files. The name of a test starts with what it proves
 * (CONTRIBUTING.md). Usage: test_shrincs [part of the names of the tests to run]
 */
#include "../src/shrincs.c"

#include "support/test_framework.h"
#include "test_command_line.h"
#include "test_hashing.h"
#include "test_constructions.h"
#include "test_eight_lanes.h"
#include "test_help.h"
#include "test_isolating.h"
#include "test_whole_layer.h"
#include "test_key_checks.h"
#include "test_reservation.h"
#include "test_sign.h"
#include "test_support.h"
#include "test_verify.h"

int main(int argument_count, char **arguments) {
    static const test_case cases[] = {
        TEST_CASE(test_passing_fips_180_examples_on_every_engine),
        TEST_CASE(test_passing_hmac_rfc_4231_cases),
        TEST_CASE(test_passing_bip_checksum_example),
        TEST_CASE(test_passing_every_reference_signature_is_accepted),
        TEST_CASE(test_passing_key_generation_equals_the_reference),
        TEST_CASE(test_passing_state_record_reserves_every_counter_once),
        TEST_CASE(test_passing_probe_arguments_take_a_count_and_a_seed),
        TEST_CASE(test_passing_the_isolating_signatures_without_a_fault_are_accepted),
        TEST_CASE(test_passing_a_counter_above_255_or_not_the_smallest_is_accepted),
        TEST_CASE(test_passing_every_leaf_index_that_fits_its_depth_is_accepted),
        TEST_CASE(test_passing_a_context_of_255_bytes_is_accepted),
        TEST_CASE(test_breaking_context_of_256_bytes_is_refused),
        TEST_CASE(test_breaking_public_key_of_wrong_length_is_refused),
        TEST_CASE(test_breaking_empty_signature_is_refused),
        TEST_CASE(test_breaking_stateless_signature_of_wrong_length_is_refused),
        TEST_CASE(test_breaking_stateful_signature_outside_the_length_range_is_refused),
        TEST_CASE(test_breaking_leaf_index_beyond_the_depth_is_refused),
        TEST_CASE(test_breaking_authentication_path_of_wrong_length_is_refused),
        TEST_CASE(test_breaking_counter_that_misses_the_constant_sum_is_refused),
        TEST_CASE(test_breaking_changed_authentication_node_is_refused_by_the_stateful_root),
        TEST_CASE(test_breaking_changed_fors_preimage_is_refused_by_the_stateless_root),
        TEST_CASE(test_breaking_other_context_or_other_stateful_root_is_refused_on_the_stateless_path),
        TEST_CASE(test_breaking_invalid_structures_are_refused),
        TEST_CASE(test_breaking_secret_key_of_wrong_length_is_refused),
        TEST_CASE(test_breaking_signing_refusals_name_their_cause),
#if SIZE_MAX >= UINT64_MAX
        TEST_CASE(test_breaking_a_message_one_byte_too_long_is_refused_by_the_verifier),
        TEST_CASE(test_breaking_a_message_one_byte_too_long_is_refused_by_the_signer),
#endif
        TEST_CASE(test_breaking_damaged_or_foreign_records_are_refused),
        TEST_CASE(test_breaking_a_reservation_signs_only_once),
        TEST_CASE(test_breaking_an_unknown_engine_is_refused_by_every_function),
        TEST_CASE(test_breaking_mistyped_or_out_of_bounds_arguments_get_their_status),
        TEST_CASE(test_breaking_a_stateful_root_that_differs_in_any_byte_is_refused),
        TEST_CASE(test_breaking_a_stateless_root_that_differs_in_any_byte_is_refused),
        TEST_CASE(test_breaking_a_root_that_differs_after_a_zero_byte_is_refused),
        TEST_CASE(test_breaking_a_signature_that_leads_to_the_other_root_is_refused),
        TEST_CASE(test_breaking_a_root_of_zeros_accepts_nothing_on_its_path),
        TEST_CASE(test_breaking_digit_sums_next_to_240_are_refused),
        TEST_CASE(test_breaking_the_first_leaf_index_past_the_depth_is_refused),
        TEST_CASE(test_breaking_a_context_whose_length_wraps_to_zero_is_refused),
        TEST_CASE(test_breaking_one_byte_after_a_valid_signature_is_refused),
        TEST_CASE(test_breaking_record_for_an_inconsistent_key_is_refused),
        TEST_CASE(test_breaking_stateful_signing_refuses_a_key_whose_stateful_root_is_not_its_own),
        TEST_CASE(test_breaking_stateful_signing_with_a_zero_stateful_root_is_refused),
        TEST_CASE(test_breaking_a_changed_stateless_root_uses_no_leaf_of_the_true_key),
        TEST_CASE(test_breaking_stateless_signing_refuses_a_key_whose_stateless_root_is_not_its_own),
        TEST_CASE(test_breaking_every_engine_refuses_a_changed_key_without_a_state),
        TEST_CASE(test_breaking_stateless_signing_with_a_zero_stateless_root_is_refused),
        TEST_CASE(test_breaking_no_help_makes_a_changed_key_sign_without_a_state),
        TEST_CASE(test_breaking_a_step_of_more_chains_than_sorted_hashes_the_sorted_ones),
        TEST_CASE(test_neutral_empty_parts_change_nothing),
        TEST_CASE(test_neutral_missing_trailing_bits_count_as_zero),
        TEST_CASE(test_neutral_chains_without_steps_keep_their_values),
        TEST_CASE(test_neutral_engine_changes_neither_verdict_nor_cost),
        TEST_CASE(test_neutral_the_line_ends_of_windows_change_nothing),
        TEST_CASE(test_neutral_null_outputs_change_nothing),
        TEST_CASE(test_neutral_the_fields_that_a_refusal_does_not_name_are_zero),
        TEST_CASE(test_neutral_extreme_supported_structures_are_accepted),
        TEST_CASE(test_neutral_refused_inputs_leave_the_reservation_usable),
        TEST_CASE(test_neutral_refusals_write_nothing_but_the_detail_and_the_length),
        TEST_CASE(test_neutral_absent_or_refused_arguments_keep_the_defaults),
        TEST_CASE(test_neutral_a_root_of_zeros_on_the_other_path_is_accepted),
        TEST_CASE(test_neutral_a_zero_stateful_root_still_signs_without_state),
        TEST_CASE(test_neutral_a_change_that_leaves_the_stateless_root_alone_still_signs_without_a_state),
        TEST_CASE(test_neutral_a_bit_changed_in_the_structure_gives_a_good_signature_or_none),
        TEST_CASE(test_inverse_a_key_put_back_signs_the_same_bytes_without_a_state),
        TEST_CASE(test_inverse_resumed_stream_equals_one_shot_digest),
        TEST_CASE(test_inverse_block_sequence_equals_one_block_at_a_time),
        TEST_CASE(test_inverse_constant_sum_indexes_are_the_hash_nibbles),
        TEST_CASE(test_inverse_our_signatures_equal_the_reference_and_verify),
        TEST_CASE(test_inverse_secret_key_read_then_written_is_consistent),
        TEST_CASE(test_breaking_a_key_of_another_structure_is_refused_without_its_work),
        TEST_CASE(test_breaking_a_good_key_of_the_other_shape_is_not_the_one_wanted),
        TEST_CASE(test_inverse_every_reserved_leaf_signs_and_verifies),
        TEST_CASE(test_inverse_a_seed_printed_by_a_probe_reads_back_to_itself),
        TEST_CASE(test_derived_compressions_are_counted_per_padded_block),
        TEST_CASE(test_derived_engines_agree_on_random_states_and_blocks),
        TEST_CASE(test_derived_hash_from_state_hashes_each_block_once),
        TEST_CASE(test_derived_one_block_functions_equal_their_definitions),
        TEST_CASE(test_derived_multi_block_functions_equal_their_definitions),
        TEST_CASE(test_derived_address_layouts_follow_the_bip_tables),
        TEST_CASE(test_derived_base_2b_matches_bit_by_bit_reading),
        TEST_CASE(test_derived_checksum_matches_the_fips_205_algorithm),
        TEST_CASE(test_derived_lockstep_walk_equals_one_chain_at_a_time),
        TEST_CASE(test_derived_cost_model_gives_the_bip_bounds),
        TEST_CASE(test_derived_every_verification_costs_what_the_bip_model_says),
        TEST_CASE(test_derived_key_generation_costs_the_bip_table),
        TEST_CASE(test_derived_state_record_layout),
        TEST_CASE(test_passing_the_engine_of_a_known_processor_is_detected),
        TEST_CASE(test_derived_engine_availability_follows_the_build),
        TEST_CASE(test_derived_wiping_zeroes_every_byte_and_no_other),
        TEST_CASE(test_derived_the_header_and_the_build_give_the_same_version),
        TEST_CASE(test_derived_decimal_and_hexadecimal_spellings_give_the_same_bounds),
        TEST_CASE(test_derived_every_isolating_vector_gets_the_verdict_of_the_file),
        TEST_CASE(test_derived_the_check_of_the_signer_costs_one_verification),
        TEST_CASE(test_derived_a_changed_stateful_root_is_seen_by_the_check_of_the_key),
        TEST_CASE(test_derived_a_reservation_has_the_size_and_the_alignment_of_the_header),
        TEST_CASE(test_derived_a_record_with_an_older_counter_and_a_right_checksum_is_accepted),
        TEST_CASE(test_derived_a_changed_message_seed_is_not_seen_and_keeps_the_record),
        TEST_CASE(test_derived_a_fault_in_a_layer_gives_a_signature_that_still_verifies),
        TEST_CASE(test_breaking_a_signature_that_differs_the_second_time_is_not_given),
        TEST_CASE(test_breaking_a_stateful_signature_of_another_message_is_not_given),
        TEST_CASE(test_derived_public_keys_are_those_of_the_portable_engine),
        TEST_CASE(test_inverse_the_values_of_a_signature_lead_back_to_the_public_key),
        TEST_CASE(test_breaking_a_changed_chain_value_leads_to_another_public_key),
        TEST_CASE(test_derived_the_counter_found_is_the_smallest_one),
        TEST_CASE(test_derived_fors_leaves_are_right_on_both_sides_of_65536),
        TEST_CASE(test_derived_parents_are_right_at_every_height_and_count),
        TEST_CASE(test_derived_a_climb_from_each_leaf_reaches_the_root_of_the_portable_engine),
        TEST_CASE(test_derived_a_climb_from_any_depth_reaches_the_root_of_the_portable_engine),
        TEST_CASE(test_derived_a_forest_gives_the_public_key_of_the_portable_engine),
        TEST_CASE(test_passing_help_changes_no_byte_of_a_signature),
        TEST_CASE(test_neutral_a_key_made_by_jobs_is_the_same_key),
        TEST_CASE(test_breaking_a_job_that_has_not_run_is_seen),
        TEST_CASE(test_breaking_a_job_that_has_not_run_spends_the_reservation),
        TEST_CASE(test_breaking_a_job_that_misses_from_either_computation_is_seen),
        TEST_CASE(test_breaking_a_changed_node_of_the_stateful_tree_never_gives_a_signature),
        TEST_CASE(test_breaking_a_changed_node_of_the_top_tree_never_gives_a_signature),
        TEST_CASE(test_breaking_kept_trees_that_are_not_those_of_the_key_are_refused),
        TEST_CASE(test_breaking_trees_are_not_kept_for_a_key_that_is_not_its_own),
        TEST_CASE(test_derived_the_length_of_kept_trees_follows_the_structure),
        TEST_CASE(test_inverse_each_kept_node_is_the_parent_of_two_others),
        TEST_CASE(test_breaking_a_wrong_part_of_any_tree_is_seen_when_the_signature_is_put_together),
        TEST_CASE(test_breaking_a_fault_in_either_computation_gives_no_signature),
        TEST_CASE(test_neutral_the_room_of_a_subtree_changes_nothing),
#if SHRINCS_HAS_INSTRUCTION_ENGINE
        TEST_CASE(test_derived_walks_of_every_length_and_count_are_those_of_the_portable_engine),
        TEST_CASE(test_neutral_parents_written_apart_leave_their_children),
        TEST_CASE(test_breaking_a_sum_that_no_hash_has_exhausts_the_counters),
#endif
#if SHRINCS_HAS_AVX2_LANES
        TEST_CASE(test_passing_the_processor_answers_as_it_does_to_the_compiler),
#ifdef TEST_COMPILER_FINDS_AVX2
        TEST_CASE(test_passing_avx2_is_found_where_the_compiler_finds_it),
#endif
        TEST_CASE(test_passing_eight_lanes_give_the_hashes_of_the_portable_engine),
        TEST_CASE(test_breaking_a_bit_changed_in_one_lane_changes_the_output_of_that_lane_alone),
        TEST_CASE(test_breaking_a_search_on_avx2_without_a_good_counter_finds_none),
        TEST_CASE(test_neutral_a_key_on_avx2_does_not_depend_on_those_beside_it),
        TEST_CASE(test_inverse_a_signature_on_avx2_leads_back_to_its_public_key_from_every_index),
        TEST_CASE(test_derived_the_counter_found_on_avx2_is_the_smallest_one),
        TEST_CASE(test_derived_nodes_on_avx2_are_right_on_both_sides_of_65536),
        TEST_CASE(test_derived_keys_and_signatures_on_avx2_are_the_same_bytes),
        TEST_CASE(test_derived_avx2_is_chosen_only_without_the_sha_instructions),
#endif
#if defined(__GNUC__) && defined(__x86_64__)
        TEST_CASE(test_derived_the_clearing_zeroes_the_vector_registers_whole),
#endif
    };
    const char *filter = argument_count > 1 ? arguments[1] : NULL;
    return test_run_suite("shrincs", cases, TEST_CASE_COUNT(cases), filter);
}

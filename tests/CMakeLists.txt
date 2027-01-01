# Copyright (c) 2026 Mounir R'Quiba. MIT license, see LICENSE. https://bitcoin2050.org
#
# The name of a test starts with what it proves: passing, breaking, neutral, inverse, derived.

# The compiler of Microsoft warns of functions of standard C, sscanf and strcpy among them, and proposes its own.
if(MSVC)
  add_compile_definitions(_CRT_SECURE_NO_WARNINGS)
endif()

# Some tests start a tool of this machine: CMake, a compiler, Python. The others are one program each, that QEMU can run
# for another processor; reproduce/checks.py tells them apart by this label.
function(add_test_of_this_machine)
  add_test(${ARGV})
  set_tests_properties(${ARGV1} PROPERTIES LABELS needs_this_machine)
endfunction()

# ---- The suite, which includes the library's source to reach its internal functions.

# Can a program ask the runtime library of this compiler what the processor has? It must link, not only compile.
include(CheckCSourceCompiles)
set(CMAKE_TRY_COMPILE_TARGET_TYPE EXECUTABLE)
check_c_source_compiles("
  int main(void) {
      __builtin_cpu_init();
      return __builtin_cpu_supports(\"avx2\") != 0;
  }
" BITCOIN2050_SHRINCS_COMPILER_FINDS_AVX2)

function(add_suite name)
  bitcoin2050_shrincs_add_internal_program(${name} test_shrincs.c)
  target_compile_definitions(${name} PRIVATE
    SHRINCS_TEST_DATA_DIRECTORY="${CMAKE_CURRENT_SOURCE_DIR}/data"
    SHRINCS_TEST_BUILD_VERSION="${PROJECT_VERSION}"
    $<$<BOOL:${BITCOIN2050_SHRINCS_COMPILER_FINDS_AVX2}>:TEST_COMPILER_FINDS_AVX2=1>
  )
  foreach(family IN ITEMS passing breaking neutral inverse derived)
    add_test(NAME ${name}.${family} COMMAND ${name} test_${family}_)
  endforeach()
endfunction()

add_suite(test_shrincs)

# A char has a sign or not, by the system and by the options of the project: the signatures are the same.
if(CMAKE_C_COMPILER_ID MATCHES "Clang|GNU" AND NOT MSVC)
  bitcoin2050_shrincs_add_internal_program(test_shrincs_unsigned_char test_shrincs.c)
  get_target_property(definitions test_shrincs COMPILE_DEFINITIONS)
  set_target_properties(test_shrincs_unsigned_char PROPERTIES COMPILE_DEFINITIONS "${definitions}")
  target_compile_options(test_shrincs_unsigned_char PRIVATE -funsigned-char)
  add_test(NAME shrincs.neutral_a_char_without_a_sign_changes_nothing
    COMMAND test_shrincs_unsigned_char test_passing_)
endif()

# ---- The answers in words, held to the statuses of the header.

bitcoin2050_shrincs_add_program(test_shrincs_status_text test_status_text.c)
target_link_libraries(test_shrincs_status_text PRIVATE bitcoin2050::shrincs)
target_compile_definitions(test_shrincs_status_text PRIVATE SHRINCS_TEST_SOURCE_DIRECTORY="${PROJECT_SOURCE_DIR}")
if(CMAKE_C_COMPILER_ID MATCHES "Clang|GNU")
  target_compile_options(test_shrincs_status_text PRIVATE -Wno-unused-function)
endif()
foreach(family IN ITEMS passing breaking neutral inverse derived)
  add_test(NAME test_shrincs_status_text.${family} COMMAND test_shrincs_status_text test_${family}_)
endforeach()

# The same suite without the engines on instructions, as other processors compile it.
if(BITCOIN2050_SHRINCS_ARM_SHA2 OR BITCOIN2050_SHRINCS_X86_SHA_NI OR BITCOIN2050_SHRINCS_X86_AVX2)
  add_suite(test_shrincs_portable)
  # Taken away rather than undefined on the command line, where the compiler of Microsoft warns of it.
  get_target_property(definitions test_shrincs_portable COMPILE_DEFINITIONS)
  list(FILTER definitions EXCLUDE REGEX "^SHRINCS_(ARM_SHA2|X86_SHA_NI|X86_AVX2)=")
  set_target_properties(test_shrincs_portable PROPERTIES COMPILE_DEFINITIONS "${definitions}")
  # Whatever the processor: this one has no other engine to find.
  foreach(family IN ITEMS passing breaking neutral inverse derived)
    set_tests_properties(test_shrincs_portable.${family} PROPERTIES
      ENVIRONMENT "SHRINCS_TEST_EXPECTED_ENGINE=portable")
  endforeach()
endif()

# ---- The compressions give what they gave before their rounds were written as functions.

bitcoin2050_shrincs_add_internal_program(test_same_outputs earlier_forms/test_same_outputs.c)
target_sources(test_same_outputs PRIVATE earlier_forms/earlier_sha256.c)
target_include_directories(test_same_outputs PRIVATE "${PROJECT_SOURCE_DIR}/src")
target_compile_definitions(test_same_outputs PRIVATE
  SHRINCS_TEST_DATA_DIRECTORY="${CMAKE_CURRENT_SOURCE_DIR}/data"
)
add_test(NAME shrincs.neutral_the_compressions_give_what_their_earlier_forms_gave COMMAND test_same_outputs)

# ---- A verification answers as it did before some of its functions were written another way for the proofs.

bitcoin2050_shrincs_add_internal_program(test_same_path earlier_forms/test_same_path.c)
target_sources(test_same_path PRIVATE earlier_forms/earlier_path.c)
target_include_directories(test_same_path PRIVATE "${PROJECT_SOURCE_DIR}/src")
target_compile_definitions(test_same_path PRIVATE
  SHRINCS_TEST_DATA_DIRECTORY="${CMAKE_CURRENT_SOURCE_DIR}/data"
)
add_test(NAME shrincs.neutral_a_verification_answers_as_its_earlier_form_did COMMAND test_same_path)

# ---- A signature changed by someone without the key. Without an argument, the program tries every change.

bitcoin2050_shrincs_add_program(changed_signatures changed_signatures.c)
target_link_libraries(changed_signatures PRIVATE bitcoin2050::shrincs)
target_compile_definitions(changed_signatures PRIVATE
  SHRINCS_TEST_DATA_DIRECTORY="${CMAKE_CURRENT_SOURCE_DIR}/data"
)
if(CMAKE_C_COMPILER_ID MATCHES "Clang|GNU")
  target_compile_options(changed_signatures PRIVATE -Wno-unused-function)
endif()
add_test(NAME shrincs.breaking_no_changed_signature_is_accepted COMMAND changed_signatures 97)
add_test(NAME shrincs.inverse_a_verifier_that_forgets_bytes_is_noticed COMMAND changed_signatures control)

# ---- Without its vectors, a program says so and stops, rather than test nothing.

bitcoin2050_shrincs_add_program(test_shrincs_without_vectors changed_signatures.c)
target_link_libraries(test_shrincs_without_vectors PRIVATE bitcoin2050::shrincs)
target_compile_definitions(test_shrincs_without_vectors PRIVATE
  SHRINCS_TEST_DATA_DIRECTORY="${CMAKE_CURRENT_BINARY_DIR}/a_folder_without_vectors"
)
if(CMAKE_C_COMPILER_ID MATCHES "Clang|GNU")
  target_compile_options(test_shrincs_without_vectors PRIVATE -Wno-unused-function)
endif()
add_test(NAME shrincs.breaking_a_program_without_its_vectors_stops COMMAND test_shrincs_without_vectors control)
set_tests_properties(shrincs.breaking_a_program_without_its_vectors_stops PROPERTIES
  PASS_REGULAR_EXPRESSION "no vector read from")

# ---- What is left of a secret on the stack, with the library as it is and with one that does not wipe,
# at each optimisation level; with the compiler of Microsoft, which warns of a second level on its command line, at
# that of this build. Sanitizers move the variables off the stack.

find_package(Threads)
if(Threads_FOUND AND CMAKE_USE_PTHREADS_INIT AND CMAKE_C_COMPILER_ID MATCHES "Clang|GNU")
  set(has_threads_with_a_chosen_stack TRUE)
endif()
if((has_threads_with_a_chosen_stack OR MSVC) AND NOT CMAKE_C_FLAGS MATCHES "sanitize")
  function(add_wiping_test name library_source)
    bitcoin2050_shrincs_add_internal_program(${name} test_wiping.c)
    target_sources(${name} PRIVATE "${library_source}")
    target_compile_options(${name} PRIVATE ${ARGN})
    target_link_libraries(${name} PRIVATE Threads::Threads)
    if(UNIX AND NOT APPLE)
      # pthread_attr_setstack is hidden in strict C99. Apple systems show it, and this definition would
      # hide sysctl there.
      target_compile_definitions(${name} PRIVATE _POSIX_C_SOURCE=200809L)
    endif()
    add_test(NAME ${name} COMMAND ${name})
    set_tests_properties(${name} PROPERTIES LABELS searches_the_memory)
  endfunction()

  if(MSVC)
    set(levels of_this_build)
  else()
    set(levels O0 O1 O2 O3 Os)
  endif()
  foreach(level IN LISTS levels)
    if(MSVC)
      set(option)
    else()
      set(option -${level})
    endif()
    add_wiping_test(derived_no_secret_on_the_stack_${level} "${PROJECT_SOURCE_DIR}/src/shrincs.c" ${option})
    add_wiping_test(breaking_secrets_found_without_wiping_${level} library_without_wiping.c ${option})
    target_compile_definitions(breaking_secrets_found_without_wiping_${level} PRIVATE SHRINCS_TEST_WITHOUT_WIPING=1)
  endforeach()
endif()

# ---- The jobs of the library on several threads.

if(Threads_FOUND AND (CMAKE_USE_PTHREADS_INIT OR MSVC))
  bitcoin2050_shrincs_add_program(test_shrincs_threads test_threads.c)
  target_link_libraries(test_shrincs_threads PRIVATE bitcoin2050::shrincs Threads::Threads)
  if(CMAKE_C_COMPILER_ID MATCHES "Clang|GNU")
    target_compile_options(test_shrincs_threads PRIVATE -Wno-unused-function)
  endif()
  add_test(NAME shrincs.neutral_the_number_of_threads_changes_no_byte
    COMMAND test_shrincs_threads test_neutral_the_number_of_threads)
  add_test(NAME shrincs.breaking_without_a_thread_no_signature_is_given
    COMMAND test_shrincs_threads test_breaking_without_a_thread)
  add_test(NAME shrincs.passing_two_callers_at_once_do_not_disturb_each_other
    COMMAND test_shrincs_threads test_passing_two_callers)
  add_test(NAME shrincs.passing_the_stacks_of_the_header_are_enough
    COMMAND test_shrincs_threads test_passing_the_stacks)
  add_test(NAME shrincs.passing_the_stack_of_the_header_leaves_room_for_the_caller
    COMMAND test_shrincs_threads test_passing_the_stack_of_the_header)
endif()

# ---- What the linker sees: the functions of the headers, all of them, and nothing else. A build
# with sanitizers adds names of its own.

string(REPLACE ";" "|" headers_of_the_library "${BITCOIN2050_SHRINCS_HEADERS}")
if(CMAKE_NM AND NOT CMAKE_C_FLAGS MATCHES "sanitize")
  foreach(check IN ITEMS breaking_no_symbol_without_the_prefix derived_no_allocation_and_no_file_imported)
    add_test_of_this_machine(NAME shrincs.${check}
      COMMAND ${CMAKE_COMMAND}
        -DCHECK=${check}
        -DNM=${CMAKE_NM}
        -DLIBRARY=$<TARGET_FILE:bitcoin2050_shrincs>
        -DLIBRARY_TYPE=$<TARGET_PROPERTY:bitcoin2050_shrincs,TYPE>
        "-DHEADERS=${headers_of_the_library}"
        -P "${CMAKE_CURRENT_SOURCE_DIR}/check_symbols.cmake"
    )
  endforeach()
endif()

# ---- The README gives the figures of this folder, and promises none for later.

set(checks_of_the_readme neutral_the_readme_promises_no_figure_for_later
                         derived_the_readme_asks_for_the_stacks_of_the_header)
find_package(Python3 COMPONENTS Interpreter QUIET)
if(Python3_Interpreter_FOUND)
  list(APPEND checks_of_the_readme derived_the_readme_counts_the_faults_that_are_planted)
endif()
foreach(check IN LISTS checks_of_the_readme)
  add_test_of_this_machine(NAME shrincs.${check}
    COMMAND ${CMAKE_COMMAND} -DCHECK=${check} -DLIBRARY_FOLDER=${PROJECT_SOURCE_DIR} -DPYTHON=${Python3_EXECUTABLE}
      -P "${CMAKE_CURRENT_SOURCE_DIR}/check_readme.cmake"
  )
endforeach()

# ---- The header says of the registers what the library does.

add_test_of_this_machine(NAME shrincs.derived_the_header_says_that_the_registers_are_zeroed
  COMMAND ${CMAKE_COMMAND} -DLIBRARY_FOLDER=${PROJECT_SOURCE_DIR}
    -P "${CMAKE_CURRENT_SOURCE_DIR}/check_registers_text.cmake"
)

# ---- The same commit of the BIP everywhere.

add_test_of_this_machine(NAME shrincs.derived_the_reference_is_the_same_everywhere
  COMMAND ${CMAKE_COMMAND} -DLIBRARY_FOLDER=${PROJECT_SOURCE_DIR}
    -P "${CMAKE_CURRENT_SOURCE_DIR}/check_reference.cmake"
)

# ---- The examples of the README.

if(BITCOIN2050_SHRINCS_BUILD_EXAMPLES)
  add_test(NAME shrincs.passing_the_example_signs_and_verifies COMMAND shrincs_sign_and_verify)
  # A program of tests that works in a folder, which must not be there when it starts.
  function(add_test_in_a_folder name folder)
    set(program test_shrincs_${folder})
    bitcoin2050_shrincs_add_program(${program} test_${folder}.c)
    if(CMAKE_C_COMPILER_ID MATCHES "Clang|GNU")
      target_compile_options(${program} PRIVATE -Wno-unused-function)
    endif()
    if(WIN32)
      target_link_libraries(${program} PRIVATE advapi32)
    endif()
    add_test(NAME shrincs.${folder}_folder_is_away
      COMMAND ${CMAKE_COMMAND} -E remove_directory "${CMAKE_CURRENT_BINARY_DIR}/${folder}")
    add_test(NAME ${name} COMMAND ${program} "${CMAKE_CURRENT_BINARY_DIR}/${folder}")
    set_tests_properties(shrincs.${folder}_folder_is_away PROPERTIES FIXTURES_SETUP ${folder}_folder)
    set_tests_properties(${name} PROPERTIES FIXTURES_REQUIRED ${folder}_folder)
  endfunction()

  add_test_in_a_folder(shrincs.passing_the_files_of_the_examples_are_whole_or_not_there durable_files)
  add_test_in_a_folder(shrincs.derived_the_examples_store_their_state_before_they_sign signer_steps)
  target_link_libraries(test_shrincs_signer_steps PRIVATE bitcoin2050::shrincs)

  # Those that make a link ask for a system that lets everyone make one.
  set(checks_of_the_signer passing_each_run_of_the_signer_takes_the_next_leaf
                           passing_the_first_run_makes_the_folder
                           passing_an_empty_folder_name_is_the_current_folder
                           breaking_a_folder_that_cannot_be_made_is_named
                           breaking_the_signer_refuses_to_sign_without_its_state
                           breaking_a_state_with_two_names_gives_no_leaf
                           breaking_a_state_without_its_key_is_never_replaced)
  if(UNIX)
    list(APPEND checks_of_the_signer breaking_a_signer_behind_a_broken_link_is_never_made_again
                                     breaking_a_state_that_is_a_link_gives_no_leaf)
  endif()
  foreach(check IN LISTS checks_of_the_signer)
    add_test_of_this_machine(NAME shrincs.${check}
      COMMAND ${CMAKE_COMMAND}
        -DCHECK=${check}
        -DSIGNER=$<TARGET_FILE:stateful_signer>
        -DFOLDER=${CMAKE_CURRENT_BINARY_DIR}/${check}
        -P "${CMAKE_CURRENT_SOURCE_DIR}/check_stateful_signer.cmake"
    )
  endforeach()
  # The examples that work on files: one signs them, the other one verifies them.
  set(checks_of_files passing_a_file_signed_with_a_new_key_is_verified
                      breaking_another_file_signature_or_key_is_refused
                      breaking_an_old_state_put_back_after_it_was_lost_is_never_read
                      breaking_two_names_of_one_state_never_sign_with_one_leaf
                      inverse_once_its_signature_is_moved_away_a_file_is_signed_again
                      neutral_signing_changes_neither_the_file_nor_the_keys
                      neutral_signing_without_a_state_leaves_it_and_every_copy_of_the_key_signs_the_same
                      breaking_a_key_is_never_replaced_and_a_changed_one_never_signs
                      breaking_a_signature_that_is_there_is_never_replaced_and_takes_no_leaf
                      inverse_without_its_state_a_key_signs_without_state_and_makes_no_other
                      derived_the_folder_holds_whole_files_that_only_their_owner_reads)
  foreach(check IN LISTS checks_of_files)
    add_test_of_this_machine(NAME shrincs.${check}
      COMMAND ${CMAKE_COMMAND}
        -DCHECK=${check}
        -DSIGNER=$<TARGET_FILE:shrincs_sign_file>
        -DVERIFIER=$<TARGET_FILE:shrincs_verify_file>
        -DFOLDER=${CMAKE_CURRENT_BINARY_DIR}/${check}
        -P "${CMAKE_CURRENT_SOURCE_DIR}/check_file_examples.cmake"
    )
  endforeach()
  if(UNIX)
    # The same signer of files killed at each of its steps, and one that writes its files in place.
    foreach(check IN ITEMS passing_a_file_signer_killed_at_any_step_leaves_no_half_of_a_file
                           breaking_a_file_signer_that_writes_in_place_leaves_a_half)
      bitcoin2050_shrincs_add_program(${check} test_file_signer_killed.c)
      target_link_libraries(${check} PRIVATE bitcoin2050::shrincs)
      if(CMAKE_C_COMPILER_ID MATCHES "Clang|GNU")
        target_compile_options(${check} PRIVATE -Wno-unused-function)
      endif()
      add_test(NAME shrincs.${check} COMMAND ${check})
    endforeach()
    target_compile_definitions(breaking_a_file_signer_that_writes_in_place_leaves_a_half
      PRIVATE SHRINCS_TEST_WRITES_IN_PLACE=1)
  endif()
  # Several signers at once, with the lock of the example and with one that does not stop threads.
  if(UNIX AND Threads_FOUND AND CMAKE_USE_PTHREADS_INIT)
    foreach(check IN ITEMS passing_signers_at_once_never_take_the_same_leaf
                           breaking_a_lock_of_the_whole_program_gives_two_threads_one_leaf)
      bitcoin2050_shrincs_add_program(${check} test_signer_lock.c)
      target_link_libraries(${check} PRIVATE bitcoin2050::shrincs Threads::Threads)
      if(CMAKE_C_COMPILER_ID MATCHES "Clang|GNU")
        target_compile_options(${check} PRIVATE -Wno-unused-function)
      endif()
      add_test(NAME shrincs.${check} COMMAND ${check})
    endforeach()
    target_compile_definitions(breaking_a_lock_of_the_whole_program_gives_two_threads_one_leaf
      PRIVATE SHRINCS_TEST_PROCESS_LOCK=1)
  endif()
  # The same signer killed at each of its steps, and with a disk that loses the record.
  if(UNIX)
    foreach(check IN ITEMS passing_a_signer_killed_at_any_step_never_uses_a_leaf_twice
                           breaking_a_record_the_disk_has_lost_gives_a_leaf_twice)
      bitcoin2050_shrincs_add_program(${check} test_signer_killed.c)
      target_link_libraries(${check} PRIVATE bitcoin2050::shrincs)
      if(CMAKE_C_COMPILER_ID MATCHES "Clang|GNU")
        target_compile_options(${check} PRIVATE -Wno-unused-function)
      endif()
      add_test(NAME shrincs.${check} COMMAND ${check})
    endforeach()
    target_compile_definitions(breaking_a_record_the_disk_has_lost_gives_a_leaf_twice
      PRIVATE SHRINCS_TEST_LOST_RECORD=1)
  endif()
endif()

# ---- This folder built alone, and no word of the type of the build: the library is optimised, on every system.

get_property(has_several_configurations GLOBAL PROPERTY GENERATOR_IS_MULTI_CONFIG)
if(NOT has_several_configurations)
  foreach(check IN ITEMS passing_this_folder_alone_is_a_release neutral_a_type_chosen_for_this_folder_is_kept)
    add_test_of_this_machine(NAME shrincs.${check}
      COMMAND ${CMAKE_COMMAND}
        -DCHECK=${check}
        -DLIBRARY_FOLDER=${PROJECT_SOURCE_DIR}
        -DWORK_FOLDER=${CMAKE_CURRENT_BINARY_DIR}/${check}
        -DGENERATOR=${CMAKE_GENERATOR}
        -DMAKE_PROGRAM=${CMAKE_MAKE_PROGRAM}
        -DC_COMPILER=${CMAKE_C_COMPILER}
        -P "${CMAKE_CURRENT_SOURCE_DIR}/check_build_type.cmake"
    )
  endforeach()
endif()

# ---- The project of a newcomer: this folder added to it, and no word of the type of the build.

if(UNIX AND NOT has_several_configurations AND CMAKE_C_COMPILER_ID MATCHES "Clang|GNU")
  foreach(check IN ITEMS passing_a_library_added_without_a_build_type_is_optimised
                         breaking_a_project_that_refuses_optimisation_gets_none
                         neutral_a_build_type_decides_alone
                         breaking_a_compiler_that_refuses_the_instructions_of_arm_gets_plain_c
                         neutral_a_project_that_asks_for_posix_alone_builds_the_library
                         inverse_a_generator_with_several_configurations_decides_alone
                         derived_the_programs_of_the_project_keep_their_options)
    add_test_of_this_machine(NAME shrincs.${check}
      COMMAND ${CMAKE_COMMAND}
        -DCHECK=${check}
        -DLIBRARY_FOLDER=${PROJECT_SOURCE_DIR}
        -DWORK_FOLDER=${CMAKE_CURRENT_BINARY_DIR}/${check}
        -DGENERATOR=${CMAKE_GENERATOR}
        -DC_COMPILER=${CMAKE_C_COMPILER}
        -P "${CMAKE_CURRENT_SOURCE_DIR}/check_optimisation.cmake"
    )
  endforeach()
endif()

# ---- Other projects that use the library, in C++ too.

include(CheckLanguage)
check_language(CXX)
if(CMAKE_CXX_COMPILER)
  # A program linked with a library built for a sanitizer needs the same flags.
  set(consumer_options
    "-DCMAKE_C_COMPILER=${CMAKE_C_COMPILER}"
    "-DCMAKE_CXX_COMPILER=${CMAKE_CXX_COMPILER}"
    "-DCMAKE_C_FLAGS=${CMAKE_C_FLAGS}"
    "-DCMAKE_CXX_FLAGS=${CMAKE_C_FLAGS}"
    "-DCMAKE_BUILD_TYPE=Release"
  )
  # The processor that the library was built for on macOS, when it is not that of this machine.
  if(CMAKE_OSX_ARCHITECTURES)
    string(REPLACE ";" "\\;" architectures "${CMAKE_OSX_ARCHITECTURES}")
    list(APPEND consumer_options "-DCMAKE_OSX_ARCHITECTURES=${architectures}")
  endif()

  add_test_of_this_machine(NAME shrincs.neutral_a_project_that_adds_the_folder_builds_the_library_only
    COMMAND ${CMAKE_CTEST_COMMAND}
      --build-and-test "${CMAKE_CURRENT_SOURCE_DIR}/consumers/subdirectory" "${CMAKE_CURRENT_BINARY_DIR}/subdirectory"
      --build-generator "${CMAKE_GENERATOR}"
      --build-options ${consumer_options} "-DSHRINCS_FOLDER=${PROJECT_SOURCE_DIR}"
      --test-command consumer
  )

  if(BITCOIN2050_SHRINCS_INSTALL)
    set(staging "${CMAKE_CURRENT_BINARY_DIR}/staging")
    add_test_of_this_machine(NAME shrincs.install
      COMMAND ${CMAKE_COMMAND} --install "${PROJECT_BINARY_DIR}" --prefix "${staging}" --config $<CONFIG>)
    set_tests_properties(shrincs.install PROPERTIES FIXTURES_SETUP shrincs_staging)

    add_test_of_this_machine(NAME shrincs.passing_an_installed_library_is_found_by_cmake
      COMMAND ${CMAKE_CTEST_COMMAND}
        --build-and-test "${CMAKE_CURRENT_SOURCE_DIR}/consumers/installed" "${CMAKE_CURRENT_BINARY_DIR}/found_by_cmake"
        --build-generator "${CMAKE_GENERATOR}"
        --build-options ${consumer_options} "-DCMAKE_PREFIX_PATH=${staging}"
        --test-command consumer
    )
    set_tests_properties(shrincs.passing_an_installed_library_is_found_by_cmake PROPERTIES
      FIXTURES_REQUIRED shrincs_staging)

    find_package(PkgConfig QUIET)
    if(PKG_CONFIG_FOUND)
      add_test_of_this_machine(NAME shrincs.passing_an_installed_library_is_found_by_pkg_config
        COMMAND ${CMAKE_CTEST_COMMAND}
          --build-and-test "${CMAKE_CURRENT_SOURCE_DIR}/consumers/installed"
                           "${CMAKE_CURRENT_BINARY_DIR}/found_by_pkg_config"
          --build-generator "${CMAKE_GENERATOR}"
          --build-options ${consumer_options} "-DUSE_PKG_CONFIG=ON"
          --test-command consumer
      )
      set_tests_properties(shrincs.passing_an_installed_library_is_found_by_pkg_config PROPERTIES
        FIXTURES_REQUIRED shrincs_staging
        ENVIRONMENT "PKG_CONFIG_PATH=${staging}/${CMAKE_INSTALL_LIBDIR}/pkgconfig")
    endif()
  endif()
endif()

# ---- What the constant-time trial stands on, its clock first, compiled as the trial is.

bitcoin2050_shrincs_add_internal_program(test_shrincs_trial_clock test_trial_clock.c)
if(UNIX AND NOT APPLE)
  target_compile_definitions(test_shrincs_trial_clock PRIVATE _POSIX_C_SOURCE=200809L)
  target_link_libraries(test_shrincs_trial_clock PRIVATE m)
endif()
add_test(NAME shrincs.derived_the_clock_is_as_fine_as_the_trial_wants
  COMMAND test_shrincs_trial_clock test_derived_the_clock)
foreach(family IN ITEMS passing breaking neutral inverse derived)
  add_test(NAME shrincs_trial.${family} COMMAND test_shrincs_trial_clock test_${family}_)
endforeach()

# Copyright (c) 2026 Mounir R'Quiba. MIT license, see LICENSE. https://bitcoin2050.org
#
# The figures of the README that this folder can count: it gives those of the code, and promises none for later.
# Arguments: CHECK, LIBRARY_FOLDER, and PYTHON for the faults.

file(READ "${LIBRARY_FOLDER}/README.md" readme_text)
# A sentence goes on from one line to the next.
string(REGEX REPLACE "[ \n]+" " " readme_text "${readme_text}")

function(expect_in_the_readme expected)
  string(FIND "${readme_text}" "${expected}" position)
  if(position EQUAL -1)
    message(SEND_ERROR "README.md does not say \"${expected}\"")
  endif()
endfunction()

if(CHECK STREQUAL "neutral_the_readme_promises_no_figure_for_later")
  foreach(placeholder IN ITEMS "to be measured" "TODO" "TBD")
    string(FIND "${readme_text}" "${placeholder}" position)
    if(NOT position EQUAL -1)
      message(SEND_ERROR "README.md promises a figure that it does not have: \"${placeholder}\"")
    endif()
  endforeach()
elseif(CHECK STREQUAL "derived_the_readme_asks_for_the_stacks_of_the_header")
  file(READ "${LIBRARY_FOLDER}/include/shrincs.h" header)
  foreach(name IN ITEMS SHRINCS_STACK_BYTES SHRINCS_STACK_WITH_JOBS_BYTES)
    if(NOT header MATCHES "#define ${name} ([0-9]+)")
      message(FATAL_ERROR "shrincs.h does not define ${name}")
    endif()
    math(EXPR stack_kib "${CMAKE_MATCH_1} / 1024")
    expect_in_the_readme("`${name}`, ${stack_kib} KB")
  endforeach()
  # Windows has values of its own, the same for both.
  string(REGEX MATCHALL "#define SHRINCS_STACK_[A-Z_]*BYTES [0-9]+" definitions "${header}")
  list(LENGTH definitions definition_count)
  list(SUBLIST definitions 2 -1 definitions_of_windows)
  list(TRANSFORM definitions_of_windows REPLACE ".* " "")
  list(REMOVE_DUPLICATES definitions_of_windows)
  if(NOT definition_count EQUAL 4 OR NOT definitions_of_windows MATCHES "^[0-9]+$")
    message(FATAL_ERROR "shrincs.h does not give one stack to Windows: ${definitions}")
  endif()
  math(EXPR stack_kib "${definitions_of_windows} / 1024")
  expect_in_the_readme("On Windows, both are ${stack_kib} KB")
elseif(CHECK STREQUAL "derived_the_readme_counts_the_faults_that_are_planted")
  execute_process(COMMAND "${PYTHON}" -I "${LIBRARY_FOLDER}/tests/plant_faults.py" --texts
    RESULT_VARIABLE result OUTPUT_VARIABLE counts ERROR_VARIABLE errors)
  if(NOT result EQUAL 0 OR NOT counts MATCHES
      "([0-9]+) faults find.*in the code: ([0-9]+), on ARM: ([0-9]+), on x86-64: ([0-9]+), on AVX2: ([0-9]+)")
    message(FATAL_ERROR "plant_faults.py answered ${result}: ${counts}${errors}")
  endif()
  expect_in_the_readme("finds the text it changes passed ${CMAKE_MATCH_1} faults")
  expect_in_the_readme("and ${CMAKE_MATCH_2} faults planted in the code one at a time")
  expect_in_the_readme("${CMAKE_MATCH_3} faults in the ARM engine, ${CMAKE_MATCH_4} in the one on the SHA instructions")
  expect_in_the_readme("and ${CMAKE_MATCH_5} in the one on AVX2")
else()
  message(FATAL_ERROR "unknown check: ${CHECK}")
endif()

# Copyright (c) 2026 Mounir R'Quiba. MIT license, see LICENSE. https://bitcoin2050.org
#
# How is the library compiled in the project of someone who adds its folder, and by which compiler? Configures the project
# of tests/consumers/plain, and reads the commands that CMake writes for its files.
# Arguments: CHECK, LIBRARY_FOLDER, WORK_FOLDER (made anew), GENERATOR, C_COMPILER.

set(project_folder "${LIBRARY_FOLDER}/tests/consumers/plain")
set(own_level "-O2")
# What this shell has in its environment is not of the project.
set(clean_environment ${CMAKE_COMMAND} -E env --unset=CFLAGS --unset=CMAKE_BUILD_TYPE --unset=CMAKE_CONFIGURATION_TYPES)

file(REMOVE_RECURSE "${WORK_FOLDER}")
file(MAKE_DIRECTORY "${WORK_FOLDER}")

function(run_or_stop)
  execute_process(COMMAND ${ARGV} RESULT_VARIABLE result OUTPUT_VARIABLE output ERROR_VARIABLE output)
  if(NOT result EQUAL 0)
    message(FATAL_ERROR "${ARGV} answered ${result}:\n${output}")
  endif()
  set(last_output "${output}" PARENT_SCOPE)
endfunction()

function(configure_project name generator)
  run_or_stop(${clean_environment} ${CMAKE_COMMAND} -S "${project_folder}" -B "${WORK_FOLDER}/${name}" -G "${generator}"
    "-DCMAKE_C_COMPILER=${C_COMPILER}" "-DSHRINCS_FOLDER=${LIBRARY_FOLDER}" -DCMAKE_EXPORT_COMPILE_COMMANDS=ON ${ARGN})
  set(last_output "${last_output}" PARENT_SCOPE)
endfunction()

# The levels of optimisation on the command lines of a file, in their order: the last one wins.
function(read_levels name file levels_variable)
  file(READ "${WORK_FOLDER}/${name}/compile_commands.json" commands)
  string(REGEX MATCHALL "\"command\": [^\n]*/${file}\"" lines "${commands}")
  if(NOT lines)
    message(FATAL_ERROR "no command compiles ${file} in ${WORK_FOLDER}/${name}: this check reads them wrongly")
  endif()
  string(REGEX MATCHALL " -O[0-9a-z]*" levels "${lines}")
  string(REPLACE " " "" levels "${levels}")
  set(${levels_variable} "${levels}" PARENT_SCOPE)
endfunction()

function(expect_levels name file expected)
  read_levels("${name}" "${file}" levels)
  if(NOT "${levels}" STREQUAL "${expected}")
    message(SEND_ERROR "${name}: ${file} is compiled with \"${levels}\", not \"${expected}\"")
  endif()
endfunction()

if(CHECK STREQUAL "passing_a_library_added_without_a_build_type_is_optimised")
  configure_project(no_type "${GENERATOR}")
  foreach(file IN ITEMS shrincs.c shrincs_status_text.c)
    expect_levels(no_type ${file} "${own_level}")
  endforeach()
  run_or_stop(${CMAKE_COMMAND} --build "${WORK_FOLDER}/no_type")
  run_or_stop("${WORK_FOLDER}/no_type/consumer")
  if(NOT last_output STREQUAL "the signature is empty\n")
    message(FATAL_ERROR "the program of the project printed: ${last_output}")
  endif()
elseif(CHECK STREQUAL "breaking_a_project_that_refuses_optimisation_gets_none")
  configure_project(level_in_the_flags "${GENERATOR}" -DCMAKE_C_FLAGS=-O0)
  expect_levels(level_in_the_flags shrincs.c "-O0")
  configure_project(level_for_all_targets "${GENERATOR}" -DOPTIONS_OF_THE_PROJECT=-O0)
  expect_levels(level_for_all_targets shrincs.c "-O0")
elseif(CHECK STREQUAL "neutral_a_build_type_decides_alone")
  foreach(build_type IN ITEMS Debug Release RelWithDebInfo MinSizeRel)
    configure_project(${build_type} "${GENERATOR}" -DCMAKE_BUILD_TYPE=${build_type})
    read_levels(${build_type} consumer.c levels_of_the_type)
    expect_levels(${build_type} shrincs.c "${levels_of_the_type}")
  endforeach()
elseif(CHECK STREQUAL "breaking_a_compiler_that_refuses_the_instructions_of_arm_gets_plain_c")
  # What some versions do on 64-bit ARM: they refuse these instructions in a function, and so the engine made of them.
  set(refusing_compiler "${WORK_FOLDER}/refusing_compiler")
  file(WRITE "${refusing_compiler}" "#!/bin/sh\nfor argument in \"$@\"; do\n"
    "  case $argument in\n    -DSHRINCS_ARM_SHA2=1) echo refused >&2; exit 1 ;;\n"
    "    *.c) if grep -q vsha256hq_u32 \"$argument\"; then echo refused >&2; exit 1; fi ;;\n  esac\ndone\n"
    "exec '${C_COMPILER}' \"$@\"\n")
  run_or_stop(chmod +x "${refusing_compiler}")
  set(C_COMPILER "${refusing_compiler}")
  configure_project(refusing "${GENERATOR}" -DCMAKE_BUILD_TYPE=Release)
  if(NOT last_output MATCHES "engine in plain C")
    message(FATAL_ERROR "nothing says that the engine is the one in plain C:\n${last_output}")
  endif()
  run_or_stop(${CMAKE_COMMAND} --build "${WORK_FOLDER}/refusing")
  run_or_stop("${WORK_FOLDER}/refusing/consumer")
  if(NOT last_output STREQUAL "the signature is empty\n")
    message(FATAL_ERROR "the program of the project printed: ${last_output}")
  endif()
elseif(CHECK STREQUAL "neutral_a_project_that_asks_for_posix_alone_builds_the_library")
  foreach(definition IN ITEMS _POSIX_C_SOURCE=200809L _XOPEN_SOURCE=700)
    configure_project(${definition} "${GENERATOR}" -DCMAKE_BUILD_TYPE=Release -DOPTIONS_OF_THE_PROJECT=-D${definition})
    run_or_stop(${CMAKE_COMMAND} --build "${WORK_FOLDER}/${definition}")
    run_or_stop("${WORK_FOLDER}/${definition}/consumer")
    if(NOT last_output STREQUAL "the signature is empty\n")
      message(FATAL_ERROR "with ${definition}, the program of the project printed: ${last_output}")
    endif()
  endforeach()
elseif(CHECK STREQUAL "inverse_a_generator_with_several_configurations_decides_alone")
  # Nothing is built here, and CMake then asks Ninja for nothing but its version.
  set(ninja "${WORK_FOLDER}/ninja")
  file(WRITE "${ninja}" "#!/bin/sh\necho 1.12.1\n")
  run_or_stop(chmod +x "${ninja}")
  # In a file: on its way through the functions above, CMake 3.22 cuts a list in two arguments.
  set(two_types "${WORK_FOLDER}/two_types.cmake")
  file(WRITE "${two_types}" "set(CMAKE_CONFIGURATION_TYPES \"Debug;Release\" CACHE STRING \"\")\n")
  configure_project(several "Ninja Multi-Config" "-DCMAKE_MAKE_PROGRAM=${ninja}" -DCMAKE_C_COMPILER_FORCED=ON
    -C "${two_types}")
  read_levels(several consumer.c levels_of_the_types)
  expect_levels(several shrincs.c "${levels_of_the_types}")
elseif(CHECK STREQUAL "derived_the_programs_of_the_project_keep_their_options")
  configure_project(no_type "${GENERATOR}")
  expect_levels(no_type consumer.c "")
else()
  message(FATAL_ERROR "unknown check: ${CHECK}")
endif()

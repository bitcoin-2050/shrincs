# Copyright (c) 2026 Mounir R'Quiba. MIT license, see LICENSE. https://bitcoin2050.org
#
# Which type of build does this folder take, configured alone?
# Arguments: CHECK, LIBRARY_FOLDER, WORK_FOLDER (made anew), GENERATOR, MAKE_PROGRAM, C_COMPILER.

# What this shell has in its environment is not of the project.
set(clean_environment ${CMAKE_COMMAND} -E env --unset=CFLAGS --unset=CMAKE_CONFIGURATION_TYPES)

# Configures twice, as someone who comes back does, and reads the type that CMake keeps. `environment` is one more
# argument of `cmake -E env`.
function(expect_type expected environment)
  file(REMOVE_RECURSE "${WORK_FOLDER}")
  foreach(turn IN ITEMS first second)
    execute_process(COMMAND ${clean_environment} ${environment} ${CMAKE_COMMAND} -S "${LIBRARY_FOLDER}" -B "${WORK_FOLDER}"
      -G "${GENERATOR}" "-DCMAKE_MAKE_PROGRAM=${MAKE_PROGRAM}" "-DCMAKE_C_COMPILER=${C_COMPILER}"
      -DBITCOIN2050_SHRINCS_BUILD_TESTS=OFF ${ARGN}
      RESULT_VARIABLE result OUTPUT_VARIABLE output ERROR_VARIABLE output)
    if(NOT result EQUAL 0)
      message(FATAL_ERROR "CMake answered ${result}:\n${output}")
    endif()
    file(STRINGS "${WORK_FOLDER}/CMakeCache.txt" line REGEX "^CMAKE_BUILD_TYPE:")
    if(NOT line STREQUAL "CMAKE_BUILD_TYPE:STRING=${expected}")
      message(FATAL_ERROR "the ${turn} time, CMake keeps \"${line}\", not the type ${expected}")
    endif()
  endforeach()
endfunction()

if(CHECK STREQUAL "passing_this_folder_alone_is_a_release")
  expect_type(Release --unset=CMAKE_BUILD_TYPE)
elseif(CHECK STREQUAL "neutral_a_type_chosen_for_this_folder_is_kept")
  expect_type(Debug --unset=CMAKE_BUILD_TYPE -DCMAKE_BUILD_TYPE:STRING=Debug)
  # Older versions do not read the type in the environment.
  if(NOT CMAKE_VERSION VERSION_LESS 3.22)
    expect_type(Debug CMAKE_BUILD_TYPE=Debug)
  endif()
else()
  message(FATAL_ERROR "unknown check: ${CHECK}")
endif()

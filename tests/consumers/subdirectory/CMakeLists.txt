# Copyright (c) 2026 Mounir R'Quiba. MIT license, see LICENSE. https://bitcoin2050.org
#
# A C++ project that adds the library's folder, with warnings that stop its build. SHRINCS_FOLDER is
# the folder of the library.

cmake_minimum_required(VERSION 3.16)
project(consumer LANGUAGES CXX)

if(CMAKE_CXX_COMPILER_ID MATCHES "Clang|GNU")
  add_compile_options(-Wall -Wextra -Werror)
endif()

add_subdirectory("${SHRINCS_FOLDER}" shrincs)

foreach(target IN ITEMS test_shrincs test_shrincs_portable sign_and_verify stateful_signer)
  if(TARGET ${target})
    message(FATAL_ERROR "adding the folder also brought the target ${target}")
  endif()
endforeach()

set(CMAKE_RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}")
add_executable(consumer ../main.cc)
target_compile_features(consumer PRIVATE cxx_std_11)
target_link_libraries(consumer PRIVATE bitcoin2050::shrincs)

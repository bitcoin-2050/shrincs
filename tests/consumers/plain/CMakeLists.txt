# Copyright (c) 2026 Mounir R'Quiba. MIT license, see LICENSE. https://bitcoin2050.org
#
# The first project of someone who adds the library's folder: nothing about the type of the build.
# SHRINCS_FOLDER is the folder of the library, OPTIONS_OF_THE_PROJECT what the project gives to all its targets.

cmake_minimum_required(VERSION 3.16)
project(consumer LANGUAGES C)

add_compile_options(${OPTIONS_OF_THE_PROJECT})
add_subdirectory("${SHRINCS_FOLDER}" shrincs)

set(CMAKE_RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}")
add_executable(consumer consumer.c)
target_link_libraries(consumer PRIVATE bitcoin2050::shrincs)

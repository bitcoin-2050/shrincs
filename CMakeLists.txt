# Copyright (c) 2026 Mounir R'Quiba. MIT license, see LICENSE. https://bitcoin2050.org

cmake_minimum_required(VERSION 3.16)

# Asked before project(): with the compiler of Microsoft, that command writes Debug where nothing was chosen.
string(COMPARE EQUAL "${CMAKE_BUILD_TYPE}$ENV{CMAKE_BUILD_TYPE}" "" BITCOIN2050_SHRINCS_NO_TYPE_WAS_CHOSEN)

project(bitcoin2050_shrincs
  VERSION 1.0.1
  DESCRIPTION "SHRINCS, the post-quantum signatures of BIP 363, in C99"
  HOMEPAGE_URL "https://bitcoin2050.org"
  LANGUAGES C
)

# Built on its own, or added to another project? A project that adds this folder gets the library
# and nothing else: no test, no example, no installation, no compiler flag of ours.
string(COMPARE EQUAL "${CMAKE_SOURCE_DIR}" "${CMAKE_CURRENT_SOURCE_DIR}" BITCOIN2050_SHRINCS_IS_TOP_LEVEL)

option(BITCOIN2050_SHRINCS_ARM_SHA2
  "Compile the engine on the ARMv8 SHA-2 instructions, chosen at run time. No effect on other processors." ON)
option(BITCOIN2050_SHRINCS_X86_SHA_NI
  "Compile the engine on the SHA instructions of x86-64, chosen at run time. No effect on other processors." ON)
option(BITCOIN2050_SHRINCS_X86_AVX2
  "Compile the engine on AVX2, for the x86-64 processors without SHA instructions, and the one on these. Chosen at run time." ON)
option(BITCOIN2050_SHRINCS_INSTALL "Install the library, its header and its package files."
  ${BITCOIN2050_SHRINCS_IS_TOP_LEVEL})
option(BITCOIN2050_SHRINCS_BUILD_TESTS "Build the tests." ${BITCOIN2050_SHRINCS_IS_TOP_LEVEL})
option(BITCOIN2050_SHRINCS_BUILD_EXAMPLES "Build the examples." ${BITCOIN2050_SHRINCS_IS_TOP_LEVEL})
option(BITCOIN2050_SHRINCS_BUILD_BENCHMARKS "Build the speed and constant-time measurements." OFF)
option(BITCOIN2050_SHRINCS_BUILD_FUZZERS "Build the fuzz targets (Clang with libFuzzer)." OFF)
option(BITCOIN2050_SHRINCS_BUILD_DIFFERENTIAL
  "Build the program that compares this library with another implementation." OFF)
option(BITCOIN2050_SHRINCS_WARNINGS_AS_ERRORS "Stop at the first compiler warning." OFF)

if(BITCOIN2050_SHRINCS_IS_TOP_LEVEL AND NOT CMAKE_CONFIGURATION_TYPES
    AND (NOT CMAKE_BUILD_TYPE OR (MSVC AND BITCOIN2050_SHRINCS_NO_TYPE_WAS_CHOSEN)))
  set(CMAKE_BUILD_TYPE Release CACHE STRING "Release, RelWithDebInfo, Debug or MinSizeRel." FORCE)
endif()

# ---- An engine that this compiler refuses is left out: the one in plain C takes its place, slower.

# On 64-bit ARM, Clang 14 opens these instructions to a whole program only, not to a function.
if(BITCOIN2050_SHRINCS_ARM_SHA2)
  include(CheckCSourceCompiles)
  check_c_source_compiles("
    #if defined(__aarch64__)
    #include <arm_neon.h>
    #if defined(__clang__)
    __attribute__((target(\"sha2\")))
    #else
    __attribute__((target(\"+crypto\")))
    #endif
    uint32x4_t four_rounds(uint32x4_t abcd, uint32x4_t efgh, uint32x4_t words) {
        return vsha256hq_u32(abcd, efgh, words);
    }
    #endif
    int main(void) { return 0; }
  " BITCOIN2050_SHRINCS_COMPILES_ARM_SHA2)
  if(NOT BITCOIN2050_SHRINCS_COMPILES_ARM_SHA2)
    message(STATUS "This compiler refuses the SHA-2 instructions of 64-bit ARM: the library has its engine in plain C.")
    set(BITCOIN2050_SHRINCS_ARM_SHA2 OFF)
  endif()
endif()

# ---- The library: one source file, and its answers in words in another.

set(BITCOIN2050_SHRINCS_HEADERS
  "${PROJECT_SOURCE_DIR}/include/shrincs.h"
  "${PROJECT_SOURCE_DIR}/include/shrincs_status_text.h"
)
add_library(bitcoin2050_shrincs src/shrincs.c src/shrincs_status_text.c)
add_library(bitcoin2050::shrincs ALIAS bitcoin2050_shrincs)

set_target_properties(bitcoin2050_shrincs PROPERTIES
  C_STANDARD 99
  C_STANDARD_REQUIRED ON
  C_EXTENSIONS OFF
  EXPORT_NAME shrincs
  VERSION ${PROJECT_VERSION}
  SOVERSION ${PROJECT_VERSION_MAJOR}
)

# Everything but the public functions is `static`: a shared library exports them all. A static one
# hides them, so that a shared library that links it does not export them in its turn.
get_target_property(BITCOIN2050_SHRINCS_LIBRARY_TYPE bitcoin2050_shrincs TYPE)
if(BITCOIN2050_SHRINCS_LIBRARY_TYPE STREQUAL "SHARED_LIBRARY")
  set_target_properties(bitcoin2050_shrincs PROPERTIES
    C_VISIBILITY_PRESET default
    WINDOWS_EXPORT_ALL_SYMBOLS ON
  )
else()
  set_target_properties(bitcoin2050_shrincs PROPERTIES C_VISIBILITY_PRESET hidden)
endif()

if(BITCOIN2050_SHRINCS_ARM_SHA2)
  target_compile_definitions(bitcoin2050_shrincs PRIVATE SHRINCS_ARM_SHA2=1)
endif()
if(BITCOIN2050_SHRINCS_X86_SHA_NI)
  target_compile_definitions(bitcoin2050_shrincs PRIVATE SHRINCS_X86_SHA_NI=1)
endif()
if(BITCOIN2050_SHRINCS_X86_AVX2)
  target_compile_definitions(bitcoin2050_shrincs PRIVATE SHRINCS_X86_AVX2=1)
endif()

if(MSVC)
  target_compile_options(bitcoin2050_shrincs PRIVATE /utf-8)
endif()
# A project that defines _POSIX_C_SOURCE or _XOPEN_SOURCE hides types that <sys/sysctl.h> of macOS needs, and the library
# asks there whether the processor has the SHA-2 instructions.
if(APPLE)
  target_compile_definitions(bitcoin2050_shrincs PRIVATE _DARWIN_C_SOURCE)
endif()

# In a project that chose no type of build, nothing is optimised, and signing is eleven times slower without a word.
# The library then optimises itself. A type that was chosen decides alone, Debug included, and so does a level that
# the project wrote in CMAKE_C_FLAGS or gave to add_compile_options.
get_property(BITCOIN2050_SHRINCS_HAS_SEVERAL_CONFIGURATIONS GLOBAL PROPERTY GENERATOR_IS_MULTI_CONFIG)
get_directory_property(BITCOIN2050_SHRINCS_PROJECT_OPTIONS COMPILE_OPTIONS)
string(JOIN " " BITCOIN2050_SHRINCS_PROJECT_OPTIONS ${CMAKE_C_FLAGS} ${BITCOIN2050_SHRINCS_PROJECT_OPTIONS})
if(NOT CMAKE_BUILD_TYPE AND NOT BITCOIN2050_SHRINCS_HAS_SEVERAL_CONFIGURATIONS
    AND NOT BITCOIN2050_SHRINCS_PROJECT_OPTIONS MATCHES "(^| )[-/]O[0-9a-z]*( |$)")
  if(MSVC)
    target_compile_options(bitcoin2050_shrincs PRIVATE /O2)
  elseif(CMAKE_C_COMPILER_ID MATCHES "Clang|GNU")
    target_compile_options(bitcoin2050_shrincs PRIVATE -O2)
  endif()
endif()

# Installed headers live in a folder of their own; the target and the pkg-config file give its path,
# so that a program always writes #include <shrincs.h>.
include(GNUInstallDirs)
set(BITCOIN2050_SHRINCS_INCLUDE_DIRECTORY "${CMAKE_INSTALL_INCLUDEDIR}/bitcoin2050")
target_include_directories(bitcoin2050_shrincs PUBLIC
  "$<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>"
  "$<INSTALL_INTERFACE:${BITCOIN2050_SHRINCS_INCLUDE_DIRECTORY}>"
)

# Added to another project and not installed with it: compiled only if something links it.
if(NOT BITCOIN2050_SHRINCS_IS_TOP_LEVEL AND NOT BITCOIN2050_SHRINCS_INSTALL)
  set_target_properties(bitcoin2050_shrincs PROPERTIES EXCLUDE_FROM_ALL ON)
endif()

# Where a size has 32 bits, no message reaches the longest that BIP 363 takes, and GCC warns of the check that says so.
# A project that stops at every warning could not add this folder.
if(CMAKE_C_COMPILER_ID MATCHES "Clang|GNU" AND NOT MSVC)
  target_compile_options(bitcoin2050_shrincs PRIVATE -Wno-type-limits)
endif()

# ---- The warnings of our own builds.

set(BITCOIN2050_SHRINCS_WARNINGS "")
if(BITCOIN2050_SHRINCS_IS_TOP_LEVEL)
  # For clang-cl, -Wall means every warning that Clang has.
  if(CMAKE_C_COMPILER_ID MATCHES "Clang|GNU" AND NOT MSVC)
    list(APPEND BITCOIN2050_SHRINCS_WARNINGS
      -Wall -Wextra -pedantic -Wvla -Wshadow -Wstrict-prototypes -Wmissing-prototypes -Wundef -Wcast-align)
    if(BITCOIN2050_SHRINCS_WARNINGS_AS_ERRORS)
      list(APPEND BITCOIN2050_SHRINCS_WARNINGS -Werror)
    endif()
  elseif(MSVC)
    list(APPEND BITCOIN2050_SHRINCS_WARNINGS /W3)
    if(BITCOIN2050_SHRINCS_WARNINGS_AS_ERRORS)
      list(APPEND BITCOIN2050_SHRINCS_WARNINGS /WX)
    endif()
  endif()
endif()
target_compile_options(bitcoin2050_shrincs PRIVATE ${BITCOIN2050_SHRINCS_WARNINGS})

# A program of this repository: its warnings, C99, and where it looks for the library's source.
# The tests and the measurements include src/shrincs.c to reach its internal functions, and do not
# use all of the shared helpers.
function(bitcoin2050_shrincs_add_program name source)
  add_executable(${name} ${source})
  set_target_properties(${name} PROPERTIES C_STANDARD 99 C_STANDARD_REQUIRED ON C_EXTENSIONS OFF)
  target_compile_options(${name} PRIVATE ${BITCOIN2050_SHRINCS_WARNINGS})
endfunction()

# The same for a program whose name is not of this library alone, such as `speed`: a project that builds
# several libraries can have only one target of that name. It keeps its short name on the disk.
function(bitcoin2050_shrincs_name_on_disk name short_name)
  set_target_properties(${name} PROPERTIES OUTPUT_NAME ${short_name})
endfunction()

function(bitcoin2050_shrincs_add_internal_program name source)
  bitcoin2050_shrincs_add_program(${name} ${source})
  target_include_directories(${name} PRIVATE "${PROJECT_SOURCE_DIR}/include")
  if(CMAKE_C_COMPILER_ID MATCHES "Clang|GNU")
    target_compile_options(${name} PRIVATE -Wno-unused-function)
  endif()
  if(BITCOIN2050_SHRINCS_ARM_SHA2)
    target_compile_definitions(${name} PRIVATE SHRINCS_ARM_SHA2=1)
  endif()
  if(BITCOIN2050_SHRINCS_X86_SHA_NI)
    target_compile_definitions(${name} PRIVATE SHRINCS_X86_SHA_NI=1)
  endif()
  if(BITCOIN2050_SHRINCS_X86_AVX2)
    target_compile_definitions(${name} PRIVATE SHRINCS_X86_AVX2=1)
  endif()
endfunction()

if(BITCOIN2050_SHRINCS_BUILD_TESTS)
  enable_testing()
  add_subdirectory(tests)
endif()
if(BITCOIN2050_SHRINCS_BUILD_EXAMPLES)
  add_subdirectory(examples)
endif()
if(BITCOIN2050_SHRINCS_BUILD_BENCHMARKS)
  add_subdirectory(benchmarks)
endif()
if(BITCOIN2050_SHRINCS_BUILD_FUZZERS)
  add_subdirectory(fuzz)
endif()
if(BITCOIN2050_SHRINCS_BUILD_DIFFERENTIAL)
  add_subdirectory(tests/differential)
endif()

# ---- Installation: the library, the headers, find_package and pkg-config.

if(BITCOIN2050_SHRINCS_INSTALL)
  include(cmake/install.cmake)
endif()

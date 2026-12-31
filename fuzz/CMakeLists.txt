# Copyright (c) 2026 Mounir R'Quiba. MIT license, see LICENSE. https://bitcoin2050.org
#
# libFuzzer targets, under AddressSanitizer and UndefinedBehaviorSanitizer. The Clang of Apple has no
# libFuzzer: use the one of LLVM.
#
#   cmake -B build-fuzz -DCMAKE_C_COMPILER=clang -DBITCOIN2050_SHRINCS_BUILD_FUZZERS=ON
#   cmake --build build-fuzz
#   python3 fuzz/make_seeds.py fuzz/corpus
#   build-fuzz/fuzz/fuzz_verify fuzz/corpus/verify

if(NOT CMAKE_C_COMPILER_ID STREQUAL "Clang")
  message(FATAL_ERROR "The fuzz targets need Clang with libFuzzer, not ${CMAKE_C_COMPILER_ID}.")
endif()

set(sanitizers -fsanitize=fuzzer,address,undefined -fno-sanitize-recover=all)

foreach(short_name IN ITEMS fuzz_verify fuzz_state)
  set(target shrincs_${short_name})
  bitcoin2050_shrincs_add_internal_program(${target} ${short_name}.c)
  bitcoin2050_shrincs_name_on_disk(${target} ${short_name})
  target_compile_options(${target} PRIVATE -g -O1 ${sanitizers})
  target_link_options(${target} PRIVATE ${sanitizers})
endforeach()

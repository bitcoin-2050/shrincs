# Copyright (c) 2026 Mounir R'Quiba. MIT license, see LICENSE. https://bitcoin2050.org
#
# The header says of the registers what src/registers.h does: they are zeroed, by GCC and Clang on two processors.
#   cmake -DLIBRARY_FOLDER=<folder of the library> -P check_registers_text.cmake

file(READ "${LIBRARY_FOLDER}/src/registers.h" registers_text)
string(REGEX MATCHALL "defined\\(__GNUC__\\) && defined\\(__(aarch64|x86_64)__\\)" processors "${registers_text}")
list(LENGTH processors processor_count)
if(NOT processor_count EQUAL 2)
  message(FATAL_ERROR "src/registers.h names ${processor_count} processors and the header two: AArch64 and x86-64")
endif()

file(READ "${LIBRARY_FOLDER}/include/shrincs.h" header_text)
string(REGEX REPLACE "[ \n*]+" " " header_text "${header_text}")
if(NOT header_text MATCHES "Built by GCC or Clang for AArch64 or x86-64, it also zeroes the registers")
  message(FATAL_ERROR "include/shrincs.h does not say that the registers are zeroed")
endif()
if(header_text MATCHES "Registers[^.]* out of reach")
  message(FATAL_ERROR "include/shrincs.h says that the registers are out of reach, and the library zeroes them")
endif()

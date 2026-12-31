# Copyright (c) 2026 Mounir R'Quiba. MIT license, see LICENSE. https://bitcoin2050.org
#
# speed: how long the public functions take. constant_time: whether the time of the signer depends
# on its secret.

bitcoin2050_shrincs_add_program(shrincs_speed speed.c)
target_link_libraries(shrincs_speed PRIVATE bitcoin2050::shrincs)

bitcoin2050_shrincs_add_internal_program(shrincs_constant_time constant_time.c)
if(UNIX AND NOT APPLE)
  target_link_libraries(shrincs_constant_time PRIVATE m)
endif()

foreach(short_name IN ITEMS speed constant_time)
  set(program shrincs_${short_name})
  bitcoin2050_shrincs_name_on_disk(${program} ${short_name})
  if(CMAKE_C_COMPILER_ID MATCHES "Clang|GNU")
    target_compile_options(${program} PRIVATE -Wno-unused-function)
  endif()
  if(UNIX AND NOT APPLE)
    # clock_gettime is hidden in strict C99. On Apple systems it is not, and this definition would
    # hide sysctl, which the library calls.
    target_compile_definitions(${program} PRIVATE _POSIX_C_SOURCE=200809L)
  endif()
endforeach()

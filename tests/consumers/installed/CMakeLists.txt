# Copyright (c) 2026 Mounir R'Quiba. MIT license, see LICENSE. https://bitcoin2050.org
#
# A C++ project that finds the installed library, with find_package or with pkg-config.

cmake_minimum_required(VERSION 3.16)
project(consumer LANGUAGES C CXX)

option(USE_PKG_CONFIG "Find the library with pkg-config." OFF)

if(USE_PKG_CONFIG)
  find_package(PkgConfig REQUIRED)
  pkg_check_modules(shrincs REQUIRED IMPORTED_TARGET bitcoin2050_shrincs>=1.0)
  set(shrincs_target PkgConfig::shrincs)
else()
  find_package(bitcoin2050_shrincs 1.0 CONFIG REQUIRED)
  set(shrincs_target bitcoin2050::shrincs)
endif()

set(CMAKE_RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}")
add_executable(consumer ../main.cc)
target_compile_features(consumer PRIVATE cxx_std_11)
target_link_libraries(consumer PRIVATE ${shrincs_target})

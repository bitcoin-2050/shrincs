# Copyright (c) 2026 Mounir R'Quiba. MIT license, see LICENSE. https://bitcoin2050.org
#
# Reads the symbols of the built library, as `nm` lists them.
#   breaking_no_symbol_without_the_prefix: the library defines the functions of its headers, all of
#     them, and no other name;
#   derived_no_allocation_and_no_file_imported: it calls no function that allocates, reads or writes.
# Arguments: CHECK, NM, LIBRARY, LIBRARY_TYPE, HEADERS (paths separated by "|").

cmake_policy(SET CMP0057 NEW)

# Names that allocate memory or touch files.
set(refused_imports malloc calloc realloc reallocarray free aligned_alloc posix_memalign strdup
  fopen fclose fread fwrite fputs fputc printf fprintf puts open close read write)

set(nm_options "")
if(LIBRARY_TYPE STREQUAL "SHARED_LIBRARY" AND NOT LIBRARY MATCHES "\\.dylib$")
  # The names a program can link with, not the local ones.
  set(nm_options -D)
endif()
execute_process(COMMAND "${NM}" ${nm_options} "${LIBRARY}"
  OUTPUT_VARIABLE symbol_lines RESULT_VARIABLE nm_result ERROR_VARIABLE nm_errors)
if(NOT nm_result EQUAL 0)
  message(FATAL_ERROR "${NM} cannot read ${LIBRARY}: ${nm_errors}")
endif()

string(REPLACE "|" ";" header_paths "${HEADERS}")
set(header_text "")
foreach(header_path IN LISTS header_paths)
  file(READ "${header_path}" one_header_text)
  string(APPEND header_text "\n${one_header_text}")
endforeach()

# Mach-O puts an underscore before every C name.
set(mach_o_prefix "")
if(symbol_lines MATCHES "[ \t]_shrincs_verify[\r\n]")
  set(mach_o_prefix "_")
endif()

# A line is "<address> <letter> <name>", without address for an import. An upper-case letter is a name
# the linker sees; U is an import, W and V are weak ones.
set(defined_names "")
set(imported_names "")
string(REGEX MATCHALL "[^\r\n]+" lines "${symbol_lines}")
foreach(line IN LISTS lines)
  if(NOT line MATCHES "^[0-9a-fA-F]*[ \t]+([A-Za-z])[ \t]+${mach_o_prefix}([^ \t]+)$")
    continue()
  endif()
  set(letter "${CMAKE_MATCH_1}")
  set(name "${CMAKE_MATCH_2}")
  if(letter STREQUAL "U")
    list(APPEND imported_names "${name}")
  elseif(letter MATCHES "[A-Z]" AND NOT name MATCHES "^[_?]")
    # A name that starts with an underscore belongs to the compiler and the linker. One that starts with a question mark,
    # which no name in C does, is a string as clang-cl writes it.
    list(APPEND defined_names "${name}")
  endif()
endforeach()
list(REMOVE_DUPLICATES defined_names)
list(REMOVE_DUPLICATES imported_names)

# The functions the headers declare: a line that starts a declaration holds "shrincs_name(".
string(REGEX MATCHALL "[\r\n][a-z][a-z_ *]*shrincs_[a-z_]+\\(" declarations "${header_text}")
set(declared_names "")
foreach(declaration IN LISTS declarations)
  string(REGEX MATCH "(shrincs_[a-z_]+)\\($" unused "${declaration}")
  list(APPEND declared_names "${CMAKE_MATCH_1}")
endforeach()
list(LENGTH declared_names declared_count)
if(declared_count EQUAL 0)
  message(FATAL_ERROR "no function found in ${HEADERS}: this check reads them wrongly")
endif()

if(CHECK STREQUAL "breaking_no_symbol_without_the_prefix")
  foreach(name IN LISTS defined_names)
    if(NOT name MATCHES "^shrincs_")
      message(SEND_ERROR "the library exports ${name}, which does not start with shrincs_")
    elseif(NOT name IN_LIST declared_names)
      message(SEND_ERROR "the library exports ${name}, which no header declares")
    endif()
  endforeach()
  foreach(name IN LISTS declared_names)
    if(NOT name IN_LIST defined_names)
      message(SEND_ERROR "a header declares ${name}, which the library does not export")
    endif()
  endforeach()
  message(STATUS "exported: ${defined_names}")
elseif(CHECK STREQUAL "derived_no_allocation_and_no_file_imported")
  if(NOT imported_names)
    message(FATAL_ERROR "no import found, not even memcpy: this check reads ${NM} wrongly")
  endif()
  foreach(name IN LISTS imported_names)
    if(name IN_LIST refused_imports)
      message(SEND_ERROR "the library calls ${name}")
    endif()
  endforeach()
  message(STATUS "imported: ${imported_names}")
else()
  message(FATAL_ERROR "unknown check: ${CHECK}")
endif()

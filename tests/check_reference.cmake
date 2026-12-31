# Copyright (c) 2026 Mounir R'Quiba. MIT license, see LICENSE. https://bitcoin2050.org
#
# The text of BIP 363 that the library follows is named by its commit, the same everywhere.
#   cmake -DLIBRARY_FOLDER=<folder of the library> -P check_reference.cmake

set(reference_commit "dfc4508")
set(reference_sha256 "ce6c9188bf1dd2fd936decb1246c77a4548afecea51758f30126c6ed7596bead")

function(check_file_contains file expected_text)
  file(READ "${LIBRARY_FOLDER}/${file}" text)
  string(FIND "${text}" "${expected_text}" position)
  if(position EQUAL -1)
    message(FATAL_ERROR "${file} does not name the reference: ${expected_text}")
  endif()
endfunction()

foreach(file IN ITEMS README.md CHANGELOG.md include/shrincs.h src/params.h tests/data/README.md
                      tests/differential/check_vectors.py tests/differential/compare_with_reference.py
                      tests/differential/make_isolating_vectors.py)
  check_file_contains("${file}" "${reference_commit}")
endforeach()
foreach(file IN ITEMS tests/data/README.md tests/differential/compare_with_reference.py
                      tests/differential/make_isolating_vectors.py)
  check_file_contains("${file}" "${reference_sha256}")
endforeach()

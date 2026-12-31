# Copyright (c) 2026 Mounir R'Quiba. MIT license, see LICENSE. https://bitcoin2050.org

bitcoin2050_shrincs_add_program(shrincs_sign_and_verify sign_and_verify.c)
bitcoin2050_shrincs_name_on_disk(shrincs_sign_and_verify sign_and_verify)
target_link_libraries(shrincs_sign_and_verify PRIVATE bitcoin2050::shrincs)

bitcoin2050_shrincs_add_program(shrincs_verify_file verify_file.c)
bitcoin2050_shrincs_name_on_disk(shrincs_verify_file verify_file)
target_link_libraries(shrincs_verify_file PRIVATE bitcoin2050::shrincs)

bitcoin2050_shrincs_add_program(stateful_signer stateful_signer.c)
target_link_libraries(stateful_signer PRIVATE bitcoin2050::shrincs)

bitcoin2050_shrincs_add_program(shrincs_sign_file sign_file.c)
bitcoin2050_shrincs_name_on_disk(shrincs_sign_file sign_file)
target_link_libraries(shrincs_sign_file PRIVATE bitcoin2050::shrincs)

# The rights that Windows gives to the folder of a key are written in words, that this library reads.
if(WIN32)
  target_link_libraries(stateful_signer PRIVATE advapi32)
  target_link_libraries(shrincs_sign_file PRIVATE advapi32)
endif()

# Copyright (c) 2026, The CloakChain authors
#
# CloakChain covert transport (paper Appendix B): DataHide / DataRecover over the free
# responses of CLSAG signatures, plus the receiving-side scanner.

set(cloakchain_sources
  datahide.cpp
  datahide_job.cpp
  random.cpp
  tx_candidates.cpp)

monero_find_all_headers(cloakchain_headers "${CMAKE_CURRENT_SOURCE_DIR}")

monero_add_library(cloakchain
  ${cloakchain_sources}
  ${cloakchain_headers})
target_link_libraries(cloakchain
  PUBLIC
    cncrypto
    cryptonote_basic
    ringct
  PRIVATE
    ${EXTRA_LIBRARIES})

monero_add_executable(cloakchain_scan
  scan.cpp)
target_link_libraries(cloakchain_scan
  PRIVATE
    cloakchain
    cryptonote_basic
    common
    epee
    net
    ${Boost_PROGRAM_OPTIONS_LIBRARY}
    ${Boost_FILESYSTEM_LIBRARY}
    ${Boost_THREAD_LIBRARY}
    ${CMAKE_THREAD_LIBS_INIT}
    ${EXTRA_LIBRARIES})
set_property(TARGET cloakchain_scan
  PROPERTY
    OUTPUT_NAME "cloakchain-scan")
install(TARGETS cloakchain_scan DESTINATION bin)

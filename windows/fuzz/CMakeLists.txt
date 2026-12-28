# SPDX-License-Identifier: MPL-2.0
# Standalone libFuzzer + AddressSanitizer harnesses for the hand-written
# parsers of the Windows client. The production sources under windows/runner
# are compiled unmodified; nothing here is part of the application build.
#
#   cmake -S windows/fuzz -B build/fuzz -G "Visual Studio 18 2026" -A x64
#   cmake --build build/fuzz --config Release
#   ctest --test-dir build/fuzz -C Release --output-on-failure
#
# See README.md for running the fuzzers and for the ASan native test variant.
cmake_minimum_required(VERSION 3.25)
project(fuzevpn_fuzz LANGUAGES C CXX)

if(NOT MSVC OR CMAKE_CXX_COMPILER_ID MATCHES "Clang")
  message(FATAL_ERROR "The FuzeVPN fuzz harnesses use MSVC (cl.exe) libFuzzer and AddressSanitizer.")
endif()
if(NOT CMAKE_CXX_COMPILER_ARCHITECTURE_ID STREQUAL "x64")
  message(FATAL_ERROR "MSVC libFuzzer is used on x64 only; configure with -A x64.")
endif()

get_filename_component(FUZEVPN_SOURCE_ROOT "${CMAKE_CURRENT_SOURCE_DIR}/../.." ABSOLUTE)
set(FUZEVPN_RUNNER_DIR "${FUZEVPN_SOURCE_ROOT}/windows/runner")
set(FUZEVPN_TLS_FIXTURES "${FUZEVPN_SOURCE_ROOT}/windows/tests/fixtures/tls-trust")

# ASan is incompatible with /RTC*, edit-and-continue and incremental linking.
# Debug information keeps reports symbolized (and avoids warning C5072).
set(CMAKE_MSVC_DEBUG_INFORMATION_FORMAT ProgramDatabase)
set(CMAKE_MSVC_RUNTIME_LIBRARY "MultiThreaded$<$<CONFIG:Debug>:Debug>DLL")
foreach(language C CXX)
  string(REGEX REPLACE "/RTC[1csu]+" "" CMAKE_${language}_FLAGS_DEBUG "${CMAKE_${language}_FLAGS_DEBUG}")
endforeach()

# Flutter's C++ client wrapper provides the StandardMethodCodec that the broker
# runs after the pre-validator. Harnesses that need it are skipped when it is
# missing unless FUZEVPN_FUZZ_REQUIRE_FLUTTER is ON (CI sets it).
set(FUZEVPN_FLUTTER_WRAPPER_DIR "" CACHE PATH
  "Flutter cpp_client_wrapper directory (default: windows/flutter/ephemeral, then the pinned SDK cache)")
option(FUZEVPN_FUZZ_REQUIRE_FLUTTER "Fail configuration when the Flutter C++ client wrapper is missing" OFF)
set(FUZEVPN_FUZZ_SMOKE_SECONDS "0" CACHE STRING
  "When > 0, also register a time-bounded fuzzing CTest per harness (seconds)")

set(_fuzevpn_wrapper "${FUZEVPN_FLUTTER_WRAPPER_DIR}")
if(NOT _fuzevpn_wrapper)
  foreach(candidate
      "${FUZEVPN_SOURCE_ROOT}/windows/flutter/ephemeral/cpp_client_wrapper"
      "${FUZEVPN_SOURCE_ROOT}/.toolchain/flutter/bin/cache/artifacts/engine/windows-x64/cpp_client_wrapper")
    if(EXISTS "${candidate}/standard_codec.cc")
      set(_fuzevpn_wrapper "${candidate}")
      break()
    endif()
  endforeach()
endif()
if(_fuzevpn_wrapper AND EXISTS "${_fuzevpn_wrapper}/standard_codec.cc" AND
   EXISTS "${_fuzevpn_wrapper}/include/flutter/standard_method_codec.h")
  set(FUZEVPN_FUZZ_HAVE_FLUTTER ON)
  message(STATUS "FuzeVPN fuzz: Flutter C++ client wrapper ${_fuzevpn_wrapper}")
elseif(FUZEVPN_FUZZ_REQUIRE_FLUTTER)
  message(FATAL_ERROR "Flutter C++ client wrapper not found. Run 'flutter precache --windows' with the pinned "
    "SDK or set FUZEVPN_FLUTTER_WRAPPER_DIR.")
else()
  set(FUZEVPN_FUZZ_HAVE_FLUTTER OFF)
  message(WARNING "Flutter C++ client wrapper not found: broker_codec, connection_request and "
    "diagnostics_snapshot are skipped.")
endif()

# MSVC links the dynamic ASan runtime; copy it beside every harness so that
# CTest and direct runs work without changing PATH.
get_filename_component(_fuzevpn_compiler_dir "${CMAKE_CXX_COMPILER}" DIRECTORY)
find_file(FUZEVPN_ASAN_RUNTIME clang_rt.asan_dynamic-x86_64.dll
  HINTS "${_fuzevpn_compiler_dir}" NO_DEFAULT_PATH)
if(NOT FUZEVPN_ASAN_RUNTIME)
  message(FATAL_ERROR "clang_rt.asan_dynamic-x86_64.dll not found next to ${CMAKE_CXX_COMPILER}; install the "
    "MSVC AddressSanitizer component (C++ AddressSanitizer) of Visual Studio.")
endif()

enable_testing()
include("${FUZEVPN_RUNNER_DIR}/native_test_registry.cmake")

set(FUZEVPN_FUZZ_SEEDS "${CMAKE_BINARY_DIR}/seeds")
set(FUZEVPN_FUZZ_OUTPUT "${CMAKE_BINARY_DIR}/bin/$<CONFIG>")
set(FUZEVPN_FUZZ_SCRATCH "${CMAKE_BINARY_DIR}/scratch")
file(MAKE_DIRECTORY "${FUZEVPN_FUZZ_SCRATCH}")
add_custom_target(fuzevpn_fuzz_asan_runtime
  COMMAND "${CMAKE_COMMAND}" -E make_directory "${FUZEVPN_FUZZ_OUTPUT}"
  COMMAND "${CMAKE_COMMAND}" -E copy_if_different "${FUZEVPN_ASAN_RUNTIME}" "${FUZEVPN_FUZZ_OUTPUT}"
  COMMENT "Copying the MSVC AddressSanitizer runtime beside the harnesses"
  VERBATIM)

# Seed corpora are regenerated from the production encoders and the unit-test
# fixtures. Fuzzing writes new inputs into a separate work corpus (see README),
# never into this directory.
add_executable(fuzevpn_fuzz_seed_corpus
  "seed_corpus.cpp"
  "${FUZEVPN_RUNNER_DIR}/diagnostics_store.cpp")
target_compile_features(fuzevpn_fuzz_seed_corpus PRIVATE cxx_std_20)
target_compile_options(fuzevpn_fuzz_seed_corpus PRIVATE /W4 /WX /wd4100 /EHsc)
target_compile_definitions(fuzevpn_fuzz_seed_corpus PRIVATE
  UNICODE _UNICODE NOMINMAX WIN32_LEAN_AND_MEAN FUZEVPN_DIAGNOSTICS_STORE_NO_CHANNEL)
target_include_directories(fuzevpn_fuzz_seed_corpus PRIVATE "${FUZEVPN_RUNNER_DIR}")
target_link_libraries(fuzevpn_fuzz_seed_corpus PRIVATE crypt32 advapi32 shell32 ole32 bcrypt fwpuclnt)
set_target_properties(fuzevpn_fuzz_seed_corpus PROPERTIES RUNTIME_OUTPUT_DIRECTORY "${FUZEVPN_FUZZ_OUTPUT}")
add_custom_target(fuzevpn_fuzz_seeds ALL
  COMMAND fuzevpn_fuzz_seed_corpus "${FUZEVPN_FUZZ_SEEDS}" "${FUZEVPN_TLS_FIXTURES}"
  COMMENT "Generating FuzeVPN fuzz seed corpora"
  VERBATIM)

# The vendored inflater is compiled exactly as in the application build.
set_source_files_properties("${FUZEVPN_RUNNER_DIR}/miniz_inflate.cpp" PROPERTIES
  COMPILE_OPTIONS "/utf-8")

set(FUZEVPN_FUZZ_HARNESSES "")

# fuzevpn_add_fuzzer(<name> SOURCES ... [DICTIONARY <file>] [LIBRARIES ...]
#                   [DEFINITIONS ...] [INCLUDES ...])
function(fuzevpn_add_fuzzer name)
  cmake_parse_arguments(FUZZ "" "DICTIONARY" "SOURCES;LIBRARIES;DEFINITIONS;INCLUDES" ${ARGN})
  set(target "fuzevpn_fuzz_${name}")
  add_executable(${target} ${FUZZ_SOURCES})
  target_compile_features(${target} PRIVATE cxx_std_20)
  # Same warning and exception settings as apply_standard_settings() in the
  # application build, plus the sanitizers.
  target_compile_options(${target} PRIVATE
    /fsanitize=address /fsanitize=fuzzer /W4 /WX /wd4100 /EHsc)
  target_compile_definitions(${target} PRIVATE
    UNICODE _UNICODE NOMINMAX WIN32_LEAN_AND_MEAN "_HAS_EXCEPTIONS=1"
    CERT_CHAIN_PARA_HAS_EXTRA_FIELDS FUZEVPN_ALLOW_PORTABLE_DEV=0 ${FUZZ_DEFINITIONS})
  target_include_directories(${target} PRIVATE
    "${CMAKE_CURRENT_SOURCE_DIR}" "${FUZEVPN_RUNNER_DIR}" ${FUZZ_INCLUDES})
  target_link_libraries(${target} PRIVATE ${FUZZ_LIBRARIES})
  target_link_options(${target} PRIVATE /INCREMENTAL:NO /DEBUG)
  set_target_properties(${target} PROPERTIES RUNTIME_OUTPUT_DIRECTORY "${FUZEVPN_FUZZ_OUTPUT}")
  add_dependencies(${target} fuzevpn_fuzz_seeds fuzevpn_fuzz_asan_runtime)

  set(seeds "${FUZEVPN_FUZZ_SEEDS}/${name}")
  set(work "${CMAKE_BINARY_DIR}/work/${name}")
  set(artifacts "${CMAKE_BINARY_DIR}/artifacts/${name}/")
  file(MAKE_DIRECTORY "${work}" "${artifacts}")
  set(dictionary_argument "")
  if(FUZZ_DICTIONARY)
    set(dictionary "${CMAKE_CURRENT_SOURCE_DIR}/dictionaries/${FUZZ_DICTIONARY}")
    if(NOT EXISTS "${dictionary}")
      message(FATAL_ERROR "Missing fuzz dictionary ${dictionary}")
    endif()
    set(dictionary_argument "-dict=${dictionary}")
    # Consumed by run-fuzzers.ps1 and CI.
    file(WRITE "${CMAKE_BINARY_DIR}/dictionaries/${name}.path" "${dictionary}")
  endif()
  # Replay every seed once under ASan: a deterministic regression test.
  # Harnesses that need files (zip_archive) work below the build tree, never
  # under %TEMP% (8.3 short names on CI runners, leftovers after crashes).
  fuzevpn_add_native_test("fuzz_${name}_seeds" ${target}
    -runs=0 "-artifact_prefix=${artifacts}" "${seeds}")
  set_tests_properties("fuzz_${name}_seeds" PROPERTIES TIMEOUT 120
    ENVIRONMENT "FUZEVPN_FUZZ_WORKDIR=${FUZEVPN_FUZZ_SCRATCH}")
  if(FUZEVPN_FUZZ_SMOKE_SECONDS GREATER 0)
    fuzevpn_add_native_test("fuzz_${name}_smoke" ${target}
      "-max_total_time=${FUZEVPN_FUZZ_SMOKE_SECONDS}" -timeout=25 "-artifact_prefix=${artifacts}"
      ${dictionary_argument} "${work}" "${seeds}")
    math(EXPR smoke_timeout "${FUZEVPN_FUZZ_SMOKE_SECONDS} + 120")
    set_tests_properties("fuzz_${name}_smoke" PROPERTIES TIMEOUT ${smoke_timeout}
      ENVIRONMENT "FUZEVPN_FUZZ_WORKDIR=${FUZEVPN_FUZZ_SCRATCH}")
  endif()
  set(FUZEVPN_FUZZ_HARNESSES ${FUZEVPN_FUZZ_HARNESSES} ${name} PARENT_SCOPE)
endfunction()

set(FUZEVPN_PORTABLE_SOURCES
  "${FUZEVPN_RUNNER_DIR}/portable_update.cpp"
  "${FUZEVPN_RUNNER_DIR}/portable_runtime.cpp"
  "${FUZEVPN_RUNNER_DIR}/miniz_inflate.cpp"
  "${FUZEVPN_RUNNER_DIR}/update_security.cpp")
set(FUZEVPN_PORTABLE_LIBRARIES advapi32 bcrypt crypt32 shell32 ole32 wintrust version)

fuzevpn_add_fuzzer(broker_protocol SOURCES "broker_protocol_fuzzer.cpp" DICTIONARY broker.dict)
fuzevpn_add_fuzzer(dns_response SOURCES "dns_response_fuzzer.cpp" DICTIONARY dns.dict)
fuzevpn_add_fuzzer(split_dns SOURCES "split_dns_fuzzer.cpp" DICTIONARY dns.dict)
fuzevpn_add_fuzzer(network_text SOURCES "network_text_fuzzer.cpp" DICTIONARY network_text.dict
  LIBRARIES ws2_32)
fuzevpn_add_fuzzer(zip_archive
  SOURCES "zip_archive_fuzzer.cpp" ${FUZEVPN_PORTABLE_SOURCES}
  DICTIONARY zip.dict
  LIBRARIES ${FUZEVPN_PORTABLE_LIBRARIES})
# PinnedFile only accepts final, normalized paths. The harness must normalize
# its scratch base itself (8.3 short names such as C:\Users\RUNNER~1 on CI,
# "..", case): replay the seeds from a deliberately non-normalized spelling.
string(TOUPPER "${FUZEVPN_FUZZ_SCRATCH}/../scratch" _fuzevpn_unnormalized_scratch)
fuzevpn_add_native_test(fuzz_zip_archive_unnormalized_workdir fuzevpn_fuzz_zip_archive
  -runs=0 "-artifact_prefix=${CMAKE_BINARY_DIR}/artifacts/zip_archive/" "${FUZEVPN_FUZZ_SEEDS}/zip_archive")
set_tests_properties(fuzz_zip_archive_unnormalized_workdir PROPERTIES TIMEOUT 120
  ENVIRONMENT "FUZEVPN_FUZZ_WORKDIR=${_fuzevpn_unnormalized_scratch}")
fuzevpn_add_fuzzer(portable_manifest
  SOURCES "portable_manifest_fuzzer.cpp" ${FUZEVPN_PORTABLE_SOURCES}
  DICTIONARY portable_manifest.dict
  LIBRARIES ${FUZEVPN_PORTABLE_LIBRARIES})
fuzevpn_add_fuzzer(persisted_records
  SOURCES "persisted_records_fuzzer.cpp" "${FUZEVPN_RUNNER_DIR}/diagnostics_store.cpp"
  DEFINITIONS FUZEVPN_DIAGNOSTICS_STORE_NO_CHANNEL
  LIBRARIES crypt32 advapi32 shell32 ole32 bcrypt fwpuclnt)
fuzevpn_add_fuzzer(tls_certificate
  SOURCES "tls_certificate_fuzzer.cpp" "${FUZEVPN_RUNNER_DIR}/tls_trust.cpp"
  LIBRARIES crypt32)

# The PEM armor checks of the OpenVPN credentials live in an anonymous
# namespace of openvpn_core_module.cpp, a translation unit that also compiles
# OpenVPN 3 Core (ovpncli.cpp) and OpenSSL code. Their exact text is copied,
# unmodified, from the production source on every (re)configuration; the copy
# is refused if a marker is missing or duplicated, or if the copied code starts
# to use OpenSSL. If the helpers are moved into their own header, point the
# pem_armor harness at that header instead of this extraction.
set(_fuzevpn_openvpn_module "${FUZEVPN_RUNNER_DIR}/openvpn_core_module.cpp")
set_property(DIRECTORY APPEND PROPERTY CMAKE_CONFIGURE_DEPENDS "${_fuzevpn_openvpn_module}")
file(READ "${_fuzevpn_openvpn_module}" _fuzevpn_openvpn_text)
string(REPLACE "\r\n" "\n" _fuzevpn_openvpn_text "${_fuzevpn_openvpn_text}")
function(fuzevpn_extract_production_text output first last)
  string(FIND "${_fuzevpn_openvpn_text}" "${first}" begin)
  string(FIND "${_fuzevpn_openvpn_text}" "${first}" begin_last REVERSE)
  string(FIND "${_fuzevpn_openvpn_text}" "${last}" finish)
  string(FIND "${_fuzevpn_openvpn_text}" "${last}" finish_last REVERSE)
  if(begin EQUAL -1 OR finish EQUAL -1 OR NOT begin EQUAL begin_last OR NOT finish EQUAL finish_last OR
     finish LESS_EQUAL begin)
    message(FATAL_ERROR "pem_armor: '${first}' ... '${last}' no longer delimits exactly one region of "
      "${_fuzevpn_openvpn_module}. Update windows/fuzz/CMakeLists.txt (and the harness) to the new layout.")
  endif()
  string(SUBSTRING "${_fuzevpn_openvpn_text}" 0 ${begin} prefix)
  string(REGEX MATCHALL "\n" newlines "${prefix}")
  list(LENGTH newlines line)
  math(EXPR line "${line} + 1")
  math(EXPR length "${finish} - ${begin}")
  string(SUBSTRING "${_fuzevpn_openvpn_text}" ${begin} ${length} region)
  foreach(forbidden "BIO_" "PEM_" "EVP_" "X509" "openssl" "openvpn::" "#include")
    string(FIND "${region}" "${forbidden}" found)
    if(NOT found EQUAL -1)
      message(FATAL_ERROR "pem_armor: the region starting at '${first}' in ${_fuzevpn_openvpn_module} now "
        "contains '${forbidden}'; it can no longer be compiled in isolation. Update windows/fuzz.")
    endif()
  endforeach()
  file(TO_CMAKE_PATH "${_fuzevpn_openvpn_module}" source_path)
  set(${output} "#line ${line} \"${source_path}\"\n${region}" PARENT_SCOPE)
endfunction()
fuzevpn_extract_production_text(_fuzevpn_pem_wipe
  "void Erase(std::string* value) {" "bool Identifier(const std::string& value) {")
fuzevpn_extract_production_text(_fuzevpn_pem_armor
  "bool NormalizeLineEndings(" "bool CanonicalizeCertificates(")
fuzevpn_extract_production_text(_fuzevpn_pem_tls_crypt
  "bool NormalizeTlsCryptV2Key(" "bool CanonicalizePrivateKey(")
set(_fuzevpn_pem_generated "${CMAKE_BINARY_DIR}/generated/openvpn_pem_extracted.inc")
file(WRITE "${_fuzevpn_pem_generated}.tmp"
  "// Generated by windows/fuzz/CMakeLists.txt from windows/runner/openvpn_core_module.cpp.\n"
  "// Do not edit: reconfigure to refresh.\n"
  "${_fuzevpn_pem_wipe}\n${_fuzevpn_pem_armor}\n${_fuzevpn_pem_tls_crypt}")
file(COPY_FILE "${_fuzevpn_pem_generated}.tmp" "${_fuzevpn_pem_generated}" ONLY_IF_DIFFERENT)
fuzevpn_add_fuzzer(pem_armor
  SOURCES "pem_armor_fuzzer.cpp"
  DICTIONARY pem.dict
  INCLUDES "${CMAKE_BINARY_DIR}/generated"
  LIBRARIES crypt32)
if(FUZEVPN_FUZZ_HAVE_FLUTTER)
  fuzevpn_add_fuzzer(broker_codec
    SOURCES "broker_codec_fuzzer.cpp" "${_fuzevpn_wrapper}/standard_codec.cc"
    DICTIONARY broker.dict
    INCLUDES "${_fuzevpn_wrapper}/include")
  fuzevpn_add_fuzzer(connection_request
    SOURCES "connection_request_fuzzer.cpp"
    DICTIONARY connection_request.dict
    INCLUDES "${_fuzevpn_wrapper}/include"
    LIBRARIES bcrypt ws2_32)
  fuzevpn_add_fuzzer(diagnostics_snapshot
    SOURCES "diagnostics_snapshot_fuzzer.cpp" "${FUZEVPN_RUNNER_DIR}/diagnostics_snapshot_encoding.cpp"
      "${_fuzevpn_wrapper}/standard_codec.cc"
    DEFINITIONS FUZEVPN_SERVICE_PROCESS
    INCLUDES "${_fuzevpn_wrapper}/include")
endif()

# Machine-readable list for scripts and CI (one harness name per line).
string(REPLACE ";" "\n" _fuzevpn_harness_lines "${FUZEVPN_FUZZ_HARNESSES}")
file(WRITE "${CMAKE_BINARY_DIR}/harnesses.txt" "${_fuzevpn_harness_lines}\n")

fuzevpn_validate_native_test_registry()

# SPDX-License-Identifier: MPL-2.0
# AddressSanitizer variant of the application's native test suite, injected
# without editing windows/CMakeLists.txt or windows/runner/CMakeLists.txt:
#
#   cmake -S windows -B build/windows-asan/x64 ... \
#     -DCMAKE_PROJECT_INCLUDE=<repo>/windows/fuzz/cmake/asan-native-tests.cmake
#
# CMake includes this file at the end of every project() call. The first call
# (the top-level fuzevpn_windows project) adds the sanitizer to the directory
# compile options before any subdirectory or target exists, so every C/C++
# target of the tree (application, service, Flutter wrapper, every registered
# native test) is instrumented, except the images that search System32 only
# (below). Use run-asan-native-tests.ps1; never package or sign binaries from
# this build tree.
include_guard(GLOBAL)

if(NOT MSVC OR CMAKE_CXX_COMPILER_ID MATCHES "Clang")
  message(FATAL_ERROR "The FuzeVPN ASan variant targets MSVC (cl.exe).")
endif()
if(NOT CMAKE_CXX_COMPILER_ARCHITECTURE_ID STREQUAL "x64")
  message(FATAL_ERROR "The FuzeVPN ASan variant runs on x64 only.")
endif()

option(FUZEVPN_ASAN_DISABLE_CONTAINER_ANNOTATIONS
  "Define _DISABLE_VECTOR_ANNOTATION/_DISABLE_STRING_ANNOTATION if a prebuilt static library without ASan triggers LNK2038 annotate_* mismatches"
  OFF)

message(STATUS "FuzeVPN: AddressSanitizer native test variant enabled (do not distribute these binaries)")
set(FUZEVPN_ASAN_BUILD ON CACHE INTERNAL "Native tree instrumented with AddressSanitizer")

# Only C and C++ compilations: resource and MIDL tools must not see /fsanitize.
# Images linked with /DEPENDENTLOADFLAG:0x800 (the elevated helpers, their
# elevated_dll_search test and the tunnel host) are not instrumented: Windows
# searches System32 only for their DLLs, does not find the sanitizer runtime
# and shows an error message that blocks them instead of starting them.
add_compile_options(
  "$<$<AND:$<COMPILE_LANGUAGE:C,CXX>,$<NOT:$<IN_LIST:/DEPENDENTLOADFLAG:0x800,$<TARGET_PROPERTY:LINK_OPTIONS>>>>:/fsanitize=address>"
  # Symbolized reports; also avoids warning C5072 under the tree's /WX.
  "$<$<COMPILE_LANGUAGE:C,CXX>:/Zi>")
if(FUZEVPN_ASAN_DISABLE_CONTAINER_ANNOTATIONS)
  add_compile_definitions(_DISABLE_VECTOR_ANNOTATION _DISABLE_STRING_ANNOTATION)
endif()
# ASan is incompatible with incremental linking and /RTC; keep PDBs.
add_link_options(/INCREMENTAL:NO /DEBUG)
foreach(language C CXX)
  foreach(configuration DEBUG RELEASE PROFILE RELWITHDEBINFO MINSIZEREL)
    string(REGEX REPLACE "/RTC[1csu]+" "" CMAKE_${language}_FLAGS_${configuration}
      "${CMAKE_${language}_FLAGS_${configuration}}")
    string(REPLACE "/ZI" "/Zi" CMAKE_${language}_FLAGS_${configuration}
      "${CMAKE_${language}_FLAGS_${configuration}}")
  endforeach()
  foreach(kind EXE SHARED MODULE)
    foreach(configuration DEBUG RELEASE PROFILE RELWITHDEBINFO MINSIZEREL)
      string(REGEX REPLACE "/INCREMENTAL(:YES)?( |$)" "/INCREMENTAL:NO " CMAKE_${kind}_LINKER_FLAGS_${configuration}
        "${CMAKE_${kind}_LINKER_FLAGS_${configuration}}")
    endforeach()
  endforeach()
endforeach()

# Instrumented executables need the dynamic ASan runtime at load time. The
# runner script prepends its directory to PATH for CTest; record it here.
get_filename_component(_fuzevpn_asan_compiler_dir "${CMAKE_CXX_COMPILER}" DIRECTORY)
find_file(FUZEVPN_ASAN_RUNTIME clang_rt.asan_dynamic-x86_64.dll
  HINTS "${_fuzevpn_asan_compiler_dir}" NO_DEFAULT_PATH)
if(NOT FUZEVPN_ASAN_RUNTIME)
  message(FATAL_ERROR "clang_rt.asan_dynamic-x86_64.dll not found next to ${CMAKE_CXX_COMPILER}; install the "
    "C++ AddressSanitizer component of Visual Studio.")
endif()
get_filename_component(_fuzevpn_asan_runtime_dir "${FUZEVPN_ASAN_RUNTIME}" DIRECTORY)
file(WRITE "${CMAKE_BINARY_DIR}/fuzevpn-asan-runtime-dir.txt" "${_fuzevpn_asan_runtime_dir}")

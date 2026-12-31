cmake_minimum_required(VERSION 3.14)
project(runner LANGUAGES CXX)

option(FUZEVPN_ALLOW_PORTABLE_DEV
  "Allow paired unsigned local VPN test executables outside a protected installation" OFF)
if(FUZEVPN_ALLOW_PORTABLE_DEV)
  message(WARNING "Portable unsigned development broker enabled; this build is for local testing only.")
endif()

# Define the application target. To change its name, change BINARY_NAME in the
# top-level CMakeLists.txt, not the value here, or `flutter run` will no longer
# work.
#
# Any new source files that you add to the application should be added here.
add_executable(${BINARY_NAME} WIN32
  "diagnostics_local.cpp"
  "diagnostics_store.cpp"
  "diagnostics_snapshot.cpp"
  "diagnostics_snapshot_encoding.cpp"
  "diagnostics_network.cpp"
  "api_bootstrap_resolver.cpp"
  "distribution_mode.cpp"
  "portable_runtime.cpp"
  "portable_runtime_client.cpp"
  "flutter_window.cpp"
  "main.cpp"
  "maintenance_state.cpp"
  "maintenance_network_state.cpp"
  "network_protection.cpp"
  "secure_store_channel.cpp"
  "tls_trust.cpp"
  "tls_trust_channel.cpp"
  "openvpn_tunnel.cpp"
  "privileged_broker.cpp"
  "privileged_runtime.cpp"
  "split_tunnel_domains.cpp"
  "split_tunnel_driver.cpp"
  "wireguard_tunnel.cpp"
  "utils.cpp"
  "update_channel.cpp"
  "update_download.cpp"
  "update_security.cpp"
  "portable_update.cpp"
  "miniz_inflate.cpp"
  "win32_window.cpp"
  "${FLUTTER_MANAGED_DIR}/generated_plugin_registrant.cc"
  "Runner.rc"
  "runner.exe.manifest"
)

# The privileged runtime is a separate native executable. It reuses Flutter's
# small, source-built StandardMethodCodec only as the existing IPC wire format;
# it does not link flutter_windows.dll or any UI/plugin library.
set(FUZEVPN_FLUTTER_WRAPPER_DIR
    "${FLUTTER_MANAGED_DIR}/ephemeral/cpp_client_wrapper")
set_source_files_properties(
  "${FUZEVPN_FLUTTER_WRAPPER_DIR}/standard_codec.cc"
  PROPERTIES GENERATED TRUE)
add_library(fuzevpn_service_codec STATIC
  "${FUZEVPN_FLUTTER_WRAPPER_DIR}/standard_codec.cc")
set_target_properties(fuzevpn_service_codec PROPERTIES
  ARCHIVE_OUTPUT_DIRECTORY "${CMAKE_CURRENT_BINARY_DIR}/native-libs")
apply_standard_settings(fuzevpn_service_codec)
target_include_directories(fuzevpn_service_codec PUBLIC
  "${FUZEVPN_FLUTTER_WRAPPER_DIR}/include")
add_dependencies(fuzevpn_service_codec flutter_assemble)

add_executable(${FUZEVPN_SERVICE_TARGET} WIN32
  "diagnostics_snapshot.cpp"
  "diagnostics_snapshot_encoding.cpp"
  "diagnostics_network.cpp"
  "api_bootstrap_resolver.cpp"
  "distribution_mode.cpp"
  "portable_runtime.cpp"
  "portable_runtime_client.cpp"
  "update_security.cpp"
  "service_main.cpp"
  "maintenance_state.cpp"
  "maintenance_network_state.cpp"
  "network_protection.cpp"
  "secure_store_channel.cpp"
  "openvpn_tunnel.cpp"
  "privileged_broker.cpp"
  "privileged_runtime.cpp"
  "split_tunnel_domains.cpp"
  "split_tunnel_driver.cpp"
  "wireguard_tunnel.cpp"
  "Runner.rc"
  "service.exe.manifest")
set_target_properties(${FUZEVPN_SERVICE_TARGET} PROPERTIES
  OUTPUT_NAME "fuzevpn-service")
apply_standard_settings(${FUZEVPN_SERVICE_TARGET})
target_compile_features(${FUZEVPN_SERVICE_TARGET} PRIVATE cxx_std_20)
target_compile_definitions(${FUZEVPN_SERVICE_TARGET} PRIVATE
  "NOMINMAX" "WIN32_LEAN_AND_MEAN" "FUZEVPN_SERVICE_PROCESS"
  CERT_CHAIN_PARA_HAS_EXTRA_FIELDS
  "FUZEVPN_ALLOW_PORTABLE_DEV=$<BOOL:${FUZEVPN_ALLOW_PORTABLE_DEV}>"
  "FLUTTER_VERSION_MAJOR=${FLUTTER_VERSION_MAJOR}"
  "FLUTTER_VERSION_MINOR=${FLUTTER_VERSION_MINOR}"
  "FLUTTER_VERSION_PATCH=${FLUTTER_VERSION_PATCH}"
  "FLUTTER_VERSION_BUILD=0"
  "FUZEVPN_INTERNAL_NAME=\"fuzevpn-service\""
  "FUZEVPN_ORIGINAL_FILENAME=\"fuzevpn-service.exe\""
  "FUZEVPN_FILE_DESCRIPTION=\"FuzeVPN service\"")
target_link_libraries(${FUZEVPN_SERVICE_TARGET} PRIVATE
  fuzevpn_service_codec
  "crypt32.lib" "shell32.lib" "advapi32.lib" "fwpuclnt.lib"
  "iphlpapi.lib" "rpcrt4.lib" "ws2_32.lib" "wintrust.lib" "bcrypt.lib" "version.lib" "ole32.lib" "msi.lib")
target_include_directories(${FUZEVPN_SERVICE_TARGET} PRIVATE
  "${CMAKE_SOURCE_DIR}")

# The helpers Windows starts elevated can sit in a folder other programs can
# write to (portable copies): no DLL may come from it. The loader resolves
# their own imports in System32 only (/DEPENDENTLOADFLAG). Their entry point
# extends this to every later load (elevated_dll_search.h). In between, a DLL
# that is not in Windows' KnownDLLs could still load others from the
# application folder while it initializes, as crypt32.dll does with
# msasn1.dll: those imports are delay-loaded, hence after the entry point.
set(FUZEVPN_ELEVATED_LINK_OPTIONS /DEPENDENTLOADFLAG:0x800
  /DELAYLOAD:bcrypt.dll /DELAYLOAD:crypt32.dll /DELAYLOAD:version.dll /DELAYLOAD:wintrust.dll)

# Small signed elevation entry point. It has no Flutter/VPN DLL imports and
# exits as soon as the verified installer is launched from protected storage.
add_executable(fuzevpn_update WIN32 "update_main.cpp" "update_security.cpp" "distribution_mode.cpp"
  "portable_update.cpp" "portable_runtime.cpp" "miniz_inflate.cpp"
  "Runner.rc" "update.exe.manifest")
apply_standard_settings(fuzevpn_update)
set_target_properties(fuzevpn_update PROPERTIES OUTPUT_NAME "fuzevpn-update"
  MSVC_RUNTIME_LIBRARY "MultiThreaded$<$<CONFIG:Debug>:Debug>")
target_compile_definitions(fuzevpn_update PRIVATE NOMINMAX WIN32_LEAN_AND_MEAN
  CERT_CHAIN_PARA_HAS_EXTRA_FIELDS
  "FLUTTER_VERSION_MAJOR=${FLUTTER_VERSION_MAJOR}"
  "FLUTTER_VERSION_MINOR=${FLUTTER_VERSION_MINOR}"
  "FLUTTER_VERSION_PATCH=${FLUTTER_VERSION_PATCH}"
  "FLUTTER_VERSION_BUILD=0"
  "FUZEVPN_INTERNAL_NAME=\"fuzevpn-update\""
  "FUZEVPN_ORIGINAL_FILENAME=\"fuzevpn-update.exe\""
  "FUZEVPN_FILE_DESCRIPTION=\"FuzeVPN update\"")
target_compile_options(fuzevpn_update PRIVATE
  "$<$<CONFIG:Debug>:/MTd>" "$<$<NOT:$<CONFIG:Debug>>:/MT>")
target_link_libraries(fuzevpn_update PRIVATE advapi32 bcrypt crypt32 shell32 ole32 wintrust version msi comctl32
  delayimp)
target_link_options(fuzevpn_update PRIVATE ${FUZEVPN_ELEVATED_LINK_OPTIONS}
  /DELAYLOAD:comctl32.dll /DELAYLOAD:msi.dll)
add_dependencies(${BINARY_NAME} fuzevpn_update)

# The unmodified miniz inflater builds cleanly at each target's /W4 /WX.
set_source_files_properties("miniz_inflate.cpp" PROPERTIES
  COMPILE_OPTIONS "/utf-8")

# The portable bootstrap must import only OS DLLs before its entry point:
# static CRT plus the DLL search rules above.
add_executable(fuzevpn_runtime WIN32 "portable_runtime_main.cpp"
  "portable_runtime.cpp" "portable_service_lease.cpp" "runtime_network_recovery.cpp"
  "maintenance_network_state.cpp" "update_security.cpp" "Runner.rc" "runtime.exe.manifest")
apply_standard_settings(fuzevpn_runtime)
target_compile_features(fuzevpn_runtime PRIVATE cxx_std_20)
set_target_properties(fuzevpn_runtime PROPERTIES OUTPUT_NAME "fuzevpn-runtime"
  MSVC_RUNTIME_LIBRARY "MultiThreaded$<$<CONFIG:Debug>:Debug>")
target_compile_options(fuzevpn_runtime PRIVATE
  "$<$<CONFIG:Debug>:/MTd>" "$<$<NOT:$<CONFIG:Debug>>:/MT>")
target_link_options(fuzevpn_runtime PRIVATE ${FUZEVPN_ELEVATED_LINK_OPTIONS}
  /DELAYLOAD:fwpuclnt.dll /DELAYLOAD:iphlpapi.dll)
target_compile_definitions(fuzevpn_runtime PRIVATE NOMINMAX WIN32_LEAN_AND_MEAN
  CERT_CHAIN_PARA_HAS_EXTRA_FIELDS
  "FUZEVPN_ALLOW_PORTABLE_DEV=$<BOOL:${FUZEVPN_ALLOW_PORTABLE_DEV}>"
  "FLUTTER_VERSION_MAJOR=${FLUTTER_VERSION_MAJOR}"
  "FLUTTER_VERSION_MINOR=${FLUTTER_VERSION_MINOR}"
  "FLUTTER_VERSION_PATCH=${FLUTTER_VERSION_PATCH}"
  "FLUTTER_VERSION_BUILD=0"
  "FUZEVPN_INTERNAL_NAME=\"fuzevpn-runtime\""
  "FUZEVPN_ORIGINAL_FILENAME=\"fuzevpn-runtime.exe\""
  "FUZEVPN_FILE_DESCRIPTION=\"FuzeVPN portable runtime\"")
target_link_libraries(fuzevpn_runtime PRIVATE advapi32 bcrypt crypt32 shell32 ole32 wintrust version
  fwpuclnt iphlpapi rpcrt4 ws2_32 delayimp)
add_dependencies(${BINARY_NAME} fuzevpn_runtime)

# WireGuard tunnel service image (wireguard_tunnel_host.h): the only FuzeVPN
# process that maps the Go tunnel.dll, registered by the broker as the
# WireGuardTunnel$FuzeVPN service binary. Static CRT and System32-only import
# resolution; no Flutter, OpenSSL, OpenVPN, IPC or key-store code.
add_executable(fuzevpn_tunnel WIN32 "tunnel_host_main.cpp" "Runner.rc" "service.exe.manifest")
apply_standard_settings(fuzevpn_tunnel)
target_compile_features(fuzevpn_tunnel PRIVATE cxx_std_20)
set_target_properties(fuzevpn_tunnel PROPERTIES OUTPUT_NAME "fuzevpn-tunnel"
  MSVC_RUNTIME_LIBRARY "MultiThreaded$<$<CONFIG:Debug>:Debug>")
target_compile_options(fuzevpn_tunnel PRIVATE
  "$<$<CONFIG:Debug>:/MTd>" "$<$<NOT:$<CONFIG:Debug>>:/MT>")
target_link_options(fuzevpn_tunnel PRIVATE /DEPENDENTLOADFLAG:0x800)
target_compile_definitions(fuzevpn_tunnel PRIVATE NOMINMAX WIN32_LEAN_AND_MEAN
  "FLUTTER_VERSION_MAJOR=${FLUTTER_VERSION_MAJOR}"
  "FLUTTER_VERSION_MINOR=${FLUTTER_VERSION_MINOR}"
  "FLUTTER_VERSION_PATCH=${FLUTTER_VERSION_PATCH}"
  "FLUTTER_VERSION_BUILD=0"
  "FUZEVPN_INTERNAL_NAME=\"fuzevpn-tunnel\""
  "FUZEVPN_ORIGINAL_FILENAME=\"fuzevpn-tunnel.exe\""
  "FUZEVPN_FILE_DESCRIPTION=\"FuzeVPN WireGuard tunnel\"")
# No SHELL32 (it pulls in user32, which loads AppInit_DLLs before the host can
# disable extension points): pe_hardening asserts KERNEL32 is the only import.
add_dependencies(${BINARY_NAME} fuzevpn_tunnel)
add_dependencies(${FUZEVPN_SERVICE_TARGET} fuzevpn_tunnel)

# Bind the resource attestation to the actual compiler architecture and policy
# for every application executable, including the standalone update helper.
foreach(application_target IN ITEMS ${BINARY_NAME} ${FUZEVPN_SERVICE_TARGET}
    fuzevpn_update fuzevpn_runtime fuzevpn_tunnel)
  target_compile_definitions(${application_target} PRIVATE
    "FUZEVPN_BUILD_ARCH_ARM64=$<STREQUAL:${FUZEVPN_TARGET_ARCH},arm64>"
    "FUZEVPN_ALLOW_PORTABLE_DEV=$<BOOL:${FUZEVPN_ALLOW_PORTABLE_DEV}>")
endforeach()

# CET shadow stacks (x64 only; windows/CMakeLists.txt links every image with
# /CETCOMPAT). The service executable (the broker, OpenVPN 3 and the WireGuard
# key and adapter management) is CET-compatible: it no longer maps tunnel.dll.
# Two executables host runtimes whose control flow does not keep one
# call/return stack, and neither runtime is marked CET-compatible upstream:
# - fuzevpn-tunnel.exe, the WireGuard tunnel service image, hosts tunnel.dll's
#   Go runtime (goroutine stack switches, goroutines resumed on other
#   threads). It is always linked /CETCOMPAT:NO.
# - The UI hosts the Dart VM: flutter_windows.dll (every x64 engine variant of
#   the pinned Flutter SDK) has no CET-compatible characteristic. It keeps
#   /CETCOMPAT:NO unless FUZEVPN_CETCOMPAT_FOREIGN_RUNTIME_HOSTS is set, which
#   must wait for a CET-compatible engine exercised on CET hardware
#   (fuzevpn_pe_hardening_test then requires the flag on the UI too).
# A shadow-stack fault would end the tunnel or the UI. Both keep CFG.
option(FUZEVPN_CETCOMPAT_FOREIGN_RUNTIME_HOSTS
  "Also mark the UI (Dart VM host) CET shadow-stack compatible" OFF)
set(FUZEVPN_CET_FOREIGN_RUNTIME_TARGETS ${BINARY_NAME})
set(FUZEVPN_CET_INCOMPATIBLE_TARGETS fuzevpn_tunnel)
if(FUZEVPN_TARGET_ARCH STREQUAL "x64")
  if(NOT FUZEVPN_CETCOMPAT_FOREIGN_RUNTIME_HOSTS)
    list(APPEND FUZEVPN_CET_INCOMPATIBLE_TARGETS ${FUZEVPN_CET_FOREIGN_RUNTIME_TARGETS})
  endif()
  foreach(foreign_runtime_target IN LISTS FUZEVPN_CET_INCOMPATIBLE_TARGETS)
    target_link_options(${foreign_runtime_target} PRIVATE /CETCOMPAT:NO)
  endforeach()
endif()

# Manual administrator integration probe, never part of CTest or INSTALL.
# It exercises production signed-service validation, idle SCM handoff and
# restoration without starting a VPN, the GUI or a portable engine.
add_executable(fuzevpn_service_handoff_probe EXCLUDE_FROM_ALL
  "../tests/service_idle_handoff_probe.cpp" "portable_service_lease.cpp"
  "portable_runtime.cpp" "update_security.cpp")
apply_standard_settings(fuzevpn_service_handoff_probe)
set_target_properties(fuzevpn_service_handoff_probe PROPERTIES
  MSVC_RUNTIME_LIBRARY "MultiThreaded$<$<CONFIG:Debug>:Debug>"
  RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/native-tests")
target_compile_options(fuzevpn_service_handoff_probe PRIVATE
  "$<$<CONFIG:Debug>:/MTd>" "$<$<NOT:$<CONFIG:Debug>>:/MT>")
target_compile_definitions(fuzevpn_service_handoff_probe PRIVATE
  NOMINMAX WIN32_LEAN_AND_MEAN CERT_CHAIN_PARA_HAS_EXTRA_FIELDS
  "FUZEVPN_ALLOW_PORTABLE_DEV=$<BOOL:${FUZEVPN_ALLOW_PORTABLE_DEV}>")
target_link_libraries(fuzevpn_service_handoff_probe PRIVATE
  advapi32 bcrypt crypt32 shell32 ole32 wintrust version)

# Manual administrator probe of the split tunnel driver (phase 0 VM checks),
# never part of CTest, INSTALL or a release. Built after the driver payload
# section below has defined the image digest of split_tunnel_driver.cpp.
add_executable(fuzevpn_split_tunnel_probe EXCLUDE_FROM_ALL
  "../tests/split_tunnel_driver_probe.cpp" "split_tunnel_driver.cpp")
apply_standard_settings(fuzevpn_split_tunnel_probe)
target_compile_features(fuzevpn_split_tunnel_probe PRIVATE cxx_std_20)
set_target_properties(fuzevpn_split_tunnel_probe PROPERTIES
  OUTPUT_NAME "fuzevpn-split-tunnel-probe"
  RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/native-tests")
target_compile_definitions(fuzevpn_split_tunnel_probe PRIVATE NOMINMAX WIN32_LEAN_AND_MEAN UNICODE _UNICODE)
target_link_libraries(fuzevpn_split_tunnel_probe PRIVATE
  advapi32 bcrypt fwpuclnt iphlpapi rpcrt4 ws2_32)

# Apply the standard set of build settings. This can be removed for applications
# that need different build settings.
apply_standard_settings(${BINARY_NAME})
target_compile_features(${BINARY_NAME} PRIVATE cxx_std_20)

# Flutter and the network/API surface always run as the signed-in user. Only
# the narrowly scoped native VPN broker is started through UAC when a tunnel
# operation actually needs Windows administrator privileges.

# Add preprocessor definitions for the build version.
target_compile_definitions(${BINARY_NAME} PRIVATE "FLUTTER_VERSION=\"${FLUTTER_VERSION}\"")
target_compile_definitions(${BINARY_NAME} PRIVATE "FLUTTER_VERSION_MAJOR=${FLUTTER_VERSION_MAJOR}")
target_compile_definitions(${BINARY_NAME} PRIVATE "FLUTTER_VERSION_MINOR=${FLUTTER_VERSION_MINOR}")
target_compile_definitions(${BINARY_NAME} PRIVATE "FLUTTER_VERSION_PATCH=${FLUTTER_VERSION_PATCH}")
target_compile_definitions(${BINARY_NAME} PRIVATE "FLUTTER_VERSION_BUILD=${FLUTTER_VERSION_BUILD}")

# Disable Windows macros that collide with C++ standard library functions.
target_compile_definitions(${BINARY_NAME} PRIVATE "NOMINMAX" "WIN32_LEAN_AND_MEAN"
  "FUZEVPN_ALLOW_PORTABLE_DEV=$<BOOL:${FUZEVPN_ALLOW_PORTABLE_DEV}>"
  CERT_CHAIN_PARA_HAS_EXTRA_FIELDS)

# Add dependency libraries and include directories. Add any application-specific
# dependencies here.
target_link_libraries(${BINARY_NAME} PRIVATE flutter flutter_wrapper_app)
target_link_libraries(${BINARY_NAME} PRIVATE "dwmapi.lib" "crypt32.lib" "shell32.lib" "advapi32.lib" "msi.lib" "comctl32.lib"
  "fwpuclnt.lib" "iphlpapi.lib" "rpcrt4.lib" "ws2_32.lib" "wintrust.lib"
  "winhttp.lib" "bcrypt.lib" "version.lib" "ole32.lib")
target_include_directories(${BINARY_NAME} PRIVATE "${CMAKE_SOURCE_DIR}")

# OpenVPN 3 Core is vendored inside the Windows project so a clean machine no
# longer depends on the historical Codex workspace layout.
set(FUZEVPN_OPENVPN3_CORE_DIR "${CMAKE_CURRENT_SOURCE_DIR}/../../third_party/openvpn3-core"
    CACHE PATH "Pinned OpenVPN 3 Core source directory")
option(FUZEVPN_ENABLE_OPENVPN3 "Compile the reviewed OpenVPN 3 Core integration" ON)

# The split-tunnel domain resolver journals its routes in the OpenVPN
# runtime's volatile network journal (Windows-only FuzeVPN headers), so the
# same recovery removes them after an abnormal exit.
set_source_files_properties("split_tunnel_domains.cpp" PROPERTIES
  INCLUDE_DIRECTORIES "${FUZEVPN_OPENVPN3_CORE_DIR}")

# WireGuard key pairs are generated in-process with this pinned OpenSSL 3
# (wireguard_keypair.h): the GUI, service and portable engine must never load
# tunnel.dll's Go runtime. It is required even without OpenVPN 3 Core and
# there is deliberately no tunnel.dll fallback.
set(FUZEVPN_OPENVPN3_VCPKG_DIR
    "${FUZEVPN_OPENVPN3_CORE_DIR}/vcpkg_installed/${FUZEVPN_TARGET_ARCH}-windows")
if(NOT EXISTS "${FUZEVPN_OPENVPN3_VCPKG_DIR}/include/openssl")
  message(FATAL_ERROR "OpenVPN 3 Core dependencies have not been built for Windows ${FUZEVPN_TARGET_ARCH}. WireGuard key generation also requires their pinned OpenSSL 3.")
endif()
file(GLOB FUZEVPN_SSL_DLL_CANDIDATES "${FUZEVPN_OPENVPN3_VCPKG_DIR}/bin/libssl-3*.dll")
file(GLOB FUZEVPN_CRYPTO_DLL_CANDIDATES "${FUZEVPN_OPENVPN3_VCPKG_DIR}/bin/libcrypto-3*.dll")
list(LENGTH FUZEVPN_SSL_DLL_CANDIDATES FUZEVPN_SSL_DLL_COUNT)
list(LENGTH FUZEVPN_CRYPTO_DLL_CANDIDATES FUZEVPN_CRYPTO_DLL_COUNT)
if(NOT FUZEVPN_SSL_DLL_COUNT EQUAL 1 OR NOT FUZEVPN_CRYPTO_DLL_COUNT EQUAL 1)
  message(FATAL_ERROR "Exactly one OpenSSL 3 DLL pair is required for ${FUZEVPN_TARGET_ARCH}.")
endif()
list(GET FUZEVPN_SSL_DLL_CANDIDATES 0 FUZEVPN_SSL_DLL_PATH)
list(GET FUZEVPN_CRYPTO_DLL_CANDIDATES 0 FUZEVPN_CRYPTO_DLL_PATH)
get_filename_component(FUZEVPN_SSL_DLL_NAME "${FUZEVPN_SSL_DLL_PATH}" NAME)
get_filename_component(FUZEVPN_CRYPTO_DLL_NAME "${FUZEVPN_CRYPTO_DLL_PATH}" NAME)
add_compile_definitions(
  "FUZEVPN_OPENSSL_SSL_DLL=\"${FUZEVPN_SSL_DLL_NAME}\""
  "FUZEVPN_OPENSSL_CRYPTO_DLL=\"${FUZEVPN_CRYPTO_DLL_NAME}\"")
set(FUZEVPN_OPENSSL_VERSION_FILE
    "${FUZEVPN_OPENVPN3_VCPKG_DIR}/share/openssl/OpenSSLConfigVersion.cmake")
if(NOT EXISTS "${FUZEVPN_OPENSSL_VERSION_FILE}")
  message(FATAL_ERROR "The pinned OpenSSL version metadata is missing.")
endif()
file(READ "${FUZEVPN_OPENSSL_VERSION_FILE}" FUZEVPN_OPENSSL_VERSION_METADATA)
if(NOT FUZEVPN_OPENSSL_VERSION_METADATA MATCHES
    "set\\(PACKAGE_VERSION 3\\.5\\.10\\)")
  message(FATAL_ERROR
    "OpenSSL 3.5.10 is required. Rebuild the pinned vcpkg dependencies.")
endif()
# The OpenVPN core keeps its OpenSSL usage PRIVATE; every target compiling
# wireguard_tunnel.cpp links this explicitly.
add_library(fuzevpn_openssl_crypto INTERFACE)
target_include_directories(fuzevpn_openssl_crypto INTERFACE
  "${FUZEVPN_OPENVPN3_VCPKG_DIR}/include")
target_link_libraries(fuzevpn_openssl_crypto INTERFACE
  "$<IF:$<CONFIG:Debug>,${FUZEVPN_OPENVPN3_VCPKG_DIR}/debug/lib/libcrypto.lib,${FUZEVPN_OPENVPN3_VCPKG_DIR}/lib/libcrypto.lib>")
set(FUZEVPN_CRYPTO_DLL_SOURCE
  "$<IF:$<CONFIG:Debug>,${FUZEVPN_OPENVPN3_VCPKG_DIR}/debug/bin/${FUZEVPN_CRYPTO_DLL_NAME},${FUZEVPN_OPENVPN3_VCPKG_DIR}/bin/${FUZEVPN_CRYPTO_DLL_NAME}>")
function(fuzevpn_copy_openssl_crypto target)
  add_custom_command(TARGET ${target} POST_BUILD
    COMMAND ${CMAKE_COMMAND} -E copy_if_different
      "${FUZEVPN_CRYPTO_DLL_SOURCE}"
      "$<TARGET_FILE_DIR:${target}>/${FUZEVPN_CRYPTO_DLL_NAME}")
endfunction()
# Native tests share one output folder. Parallel POST_BUILD copies of the same
# DLL there could collide on a clean build, so a single target copies it and
# every native test loading OpenSSL depends on it. Multi-config generators
# append the configuration to that folder, as for the test executables.
get_property(FUZEVPN_MULTI_CONFIG GLOBAL PROPERTY GENERATOR_IS_MULTI_CONFIG)
if(FUZEVPN_MULTI_CONFIG)
  set(FUZEVPN_NATIVE_TESTS_RUNTIME_DIR "${CMAKE_BINARY_DIR}/native-tests/$<CONFIG>")
else()
  set(FUZEVPN_NATIVE_TESTS_RUNTIME_DIR "${CMAKE_BINARY_DIR}/native-tests")
endif()
add_custom_target(fuzevpn_native_tests_openssl_runtime
  COMMAND ${CMAKE_COMMAND} -E make_directory "${FUZEVPN_NATIVE_TESTS_RUNTIME_DIR}"
  COMMAND ${CMAKE_COMMAND} -E copy_if_different
    "${FUZEVPN_CRYPTO_DLL_SOURCE}"
    "${FUZEVPN_NATIVE_TESTS_RUNTIME_DIR}/${FUZEVPN_CRYPTO_DLL_NAME}"
  # openvpn_remote_cert also imports libssl.
  COMMAND ${CMAKE_COMMAND} -E copy_if_different
    "$<IF:$<CONFIG:Debug>,${FUZEVPN_OPENVPN3_VCPKG_DIR}/debug/bin/${FUZEVPN_SSL_DLL_NAME},${FUZEVPN_OPENVPN3_VCPKG_DIR}/bin/${FUZEVPN_SSL_DLL_NAME}>"
    "${FUZEVPN_NATIVE_TESTS_RUNTIME_DIR}/${FUZEVPN_SSL_DLL_NAME}"
  VERBATIM)
target_link_libraries(${BINARY_NAME} PRIVATE fuzevpn_openssl_crypto)
target_link_libraries(${FUZEVPN_SERVICE_TARGET} PRIVATE fuzevpn_openssl_crypto)
# The service is built beside the GUI and loads the same copy.
fuzevpn_copy_openssl_crypto(${BINARY_NAME})

if(FUZEVPN_ENABLE_OPENVPN3 AND EXISTS "${FUZEVPN_OPENVPN3_CORE_DIR}/client/ovpncli.cpp")
  set(FUZEVPN_ASIO_VERSION_FILE
      "${FUZEVPN_OPENVPN3_VCPKG_DIR}/include/asio/version.hpp")
  if(NOT EXISTS "${FUZEVPN_ASIO_VERSION_FILE}")
    message(FATAL_ERROR "The pinned Asio version metadata is missing.")
  endif()
  file(READ "${FUZEVPN_ASIO_VERSION_FILE}" FUZEVPN_ASIO_VERSION_METADATA)
  if(NOT FUZEVPN_ASIO_VERSION_METADATA MATCHES
      "#define ASIO_VERSION 103600")
    message(FATAL_ERROR
      "Asio 1.36.0 is required for the reviewed OpenVPN lifecycle.")
  endif()

  add_library(fuzevpn_openvpn_core STATIC
    "openvpn_core_module.cpp"
    "openvpn_dco_driver.cpp"
    "${FUZEVPN_OPENVPN3_CORE_DIR}/openvpn/crypto/data_epoch.cpp"
    "${FUZEVPN_OPENVPN3_CORE_DIR}/openvpn/openssl/xkey/xkey_helper.c"
    "${FUZEVPN_OPENVPN3_CORE_DIR}/openvpn/openssl/xkey/xkey_provider.c")
  set_target_properties(fuzevpn_openvpn_core PROPERTIES
    ARCHIVE_OUTPUT_DIRECTORY "${CMAKE_CURRENT_BINARY_DIR}/native-libs")
  # First-party settings (/W4 /WX, /EHsc, _HAS_EXCEPTIONS=1) for the whole
  # library, including openvpn_dco_driver.cpp; the upstream and integration
  # sources below refine their warning options per file.
  apply_standard_settings(fuzevpn_openvpn_core)
  target_compile_features(fuzevpn_openvpn_core PRIVATE cxx_std_20)
  set(FUZEVPN_OPENVPN3_DEFINITIONS
    FUZEVPN_ENABLE_OPENVPN3_CORE
    OPENVPN_CORE_API_VISIBILITY_HIDDEN
    ASIO_STANDALONE
    USE_ASIO
    HAVE_LZ4
    USE_OPENSSL
    ENABLE_OVPNDCOWIN
    _WIN32_WINNT=0x0600
    TAP_WIN_COMPONENT_ID=tap0901
    _CRT_SECURE_NO_WARNINGS
    ASIO_DISABLE_LOCAL_SOCKETS
    ENABLE_EXTERNAL_PKI
    FMT_SHARED
    NOMINMAX
    _HAS_EXCEPTIONS=1)
  target_include_directories(fuzevpn_openvpn_core PRIVATE
    "${FUZEVPN_OPENVPN3_CORE_DIR}"
    "${FUZEVPN_OPENVPN3_VCPKG_DIR}/include")
  target_link_libraries(fuzevpn_openvpn_core PRIVATE
    debug "${FUZEVPN_OPENVPN3_VCPKG_DIR}/debug/lib/lz4d.lib"
    optimized "${FUZEVPN_OPENVPN3_VCPKG_DIR}/lib/lz4.lib"
    debug "${FUZEVPN_OPENVPN3_VCPKG_DIR}/debug/lib/fmtd.lib"
    optimized "${FUZEVPN_OPENVPN3_VCPKG_DIR}/lib/fmt.lib"
    debug "${FUZEVPN_OPENVPN3_VCPKG_DIR}/debug/lib/libssl.lib"
    optimized "${FUZEVPN_OPENVPN3_VCPKG_DIR}/lib/libssl.lib"
    debug "${FUZEVPN_OPENVPN3_VCPKG_DIR}/debug/lib/libcrypto.lib"
    optimized "${FUZEVPN_OPENVPN3_VCPKG_DIR}/lib/libcrypto.lib"
    "fwpuclnt.lib" "iphlpapi.lib" "wininet.lib" "setupapi.lib"
    "rpcrt4.lib" "wtsapi32.lib" "bcrypt.lib" "newdev.lib" "cfgmgr32.lib")
  set_source_files_properties(
    "openvpn_core_module.cpp"
    "${FUZEVPN_OPENVPN3_CORE_DIR}/openvpn/crypto/data_epoch.cpp"
    "${FUZEVPN_OPENVPN3_CORE_DIR}/openvpn/openssl/xkey/xkey_helper.c"
    "${FUZEVPN_OPENVPN3_CORE_DIR}/openvpn/openssl/xkey/xkey_provider.c"
    PROPERTIES
      COMPILE_DEFINITIONS "${FUZEVPN_OPENVPN3_DEFINITIONS}")
  # Warning policy without modifying upstream sources (checked with MSVC 14.50,
  # x64 and ARM64, Debug and Release):
  # - openvpn_core_module.cpp is FuzeVPN code: /W4 /WX. The OpenVPN 3 and
  #   vcpkg headers it includes are external at level 1, still errors under
  #   /WX. C4701/C4702 are back-end diagnostics that /external:W1 does not
  #   filter; MSVC reports exactly two inside upstream inline code
  #   (tun/win/winproxy.hpp C4701 at /Od, addr/addrpair.hpp C4702 at /O2).
  #   They must be silenced only around the upstream includes, with
  #   #pragma warning(push) / disable : 4701 4702 / pop in the source (verified
  #   to build at /W4 /WX, Debug and Release), so FuzeVPN's own code keeps
  #   both diagnostics. Until that file carries the scoped pragma, the
  #   file-wide /wd4701 /wd4702 fallback below keeps the build working and a
  #   configure message reports the gap.
  # - Upstream translation units: /W4 /WX, minus the upstream-only C4100
  #   (unused parameter), C4458 (member shadowing) and C4152 (function/data
  #   pointer conversion in the OpenSSL provider table) warnings they emit.
  set(FUZEVPN_OPENVPN3_COMMON_OPTIONS /bigobj /utf-8 /UUNICODE /U_UNICODE /W4 /WX)
  file(READ "${CMAKE_CURRENT_SOURCE_DIR}/openvpn_core_module.cpp"
    FUZEVPN_OPENVPN_CORE_MODULE_SOURCE)
  string(REGEX MATCH
    "#pragma warning\\(push\\)[\r\n]+#pragma warning\\(disable *: *4701 4702\\)[\r\n]+#include <client/ovpncli.cpp>"
    FUZEVPN_OPENVPN_CORE_MODULE_SCOPED_PRAGMA "${FUZEVPN_OPENVPN_CORE_MODULE_SOURCE}")
  unset(FUZEVPN_OPENVPN_CORE_MODULE_SOURCE)
  set(FUZEVPN_OPENVPN_CORE_MODULE_OPTIONS ${FUZEVPN_OPENVPN3_COMMON_OPTIONS})
  if(NOT FUZEVPN_OPENVPN_CORE_MODULE_SCOPED_PRAGMA)
    list(APPEND FUZEVPN_OPENVPN_CORE_MODULE_OPTIONS /wd4701 /wd4702)
    message(STATUS "openvpn_core_module.cpp has no scoped #pragma warning around "
      "<client/ovpncli.cpp>; C4701/C4702 are disabled for the whole file")
  endif()
  list(APPEND FUZEVPN_OPENVPN_CORE_MODULE_OPTIONS
    "/external:I${FUZEVPN_OPENVPN3_CORE_DIR}"
    "/external:I${FUZEVPN_OPENVPN3_VCPKG_DIR}/include"
    /external:W1)
  set_source_files_properties("openvpn_core_module.cpp" PROPERTIES COMPILE_OPTIONS
    "${FUZEVPN_OPENVPN_CORE_MODULE_OPTIONS}")
  set_source_files_properties("${FUZEVPN_OPENVPN3_CORE_DIR}/openvpn/crypto/data_epoch.cpp"
    PROPERTIES COMPILE_OPTIONS "${FUZEVPN_OPENVPN3_COMMON_OPTIONS};/wd4100;/wd4458;/wd4701;/wd4702")
  set_source_files_properties("${FUZEVPN_OPENVPN3_CORE_DIR}/openvpn/openssl/xkey/xkey_helper.c"
    PROPERTIES COMPILE_OPTIONS "${FUZEVPN_OPENVPN3_COMMON_OPTIONS}")
  set_source_files_properties("${FUZEVPN_OPENVPN3_CORE_DIR}/openvpn/openssl/xkey/xkey_provider.c"
    PROPERTIES COMPILE_OPTIONS "${FUZEVPN_OPENVPN3_COMMON_OPTIONS};/wd4100;/wd4152")
  target_compile_definitions(${BINARY_NAME} PRIVATE FUZEVPN_ENABLE_OPENVPN3_CORE)
  target_link_libraries(${BINARY_NAME} PRIVATE fuzevpn_openvpn_core)
  target_compile_definitions(${FUZEVPN_SERVICE_TARGET} PRIVATE
    FUZEVPN_ENABLE_OPENVPN3_CORE)
  target_link_libraries(${FUZEVPN_SERVICE_TARGET} PRIVATE
    fuzevpn_openvpn_core)
  add_custom_command(TARGET ${BINARY_NAME} POST_BUILD
    COMMAND ${CMAKE_COMMAND} -E copy_if_different
      "$<IF:$<CONFIG:Debug>,${FUZEVPN_OPENVPN3_VCPKG_DIR}/debug/bin/lz4d.dll,${FUZEVPN_OPENVPN3_VCPKG_DIR}/bin/lz4.dll>"
      "$<IF:$<CONFIG:Debug>,$<TARGET_FILE_DIR:${BINARY_NAME}>/lz4d.dll,$<TARGET_FILE_DIR:${BINARY_NAME}>/lz4.dll>"
    COMMAND ${CMAKE_COMMAND} -E copy_if_different
      "$<IF:$<CONFIG:Debug>,${FUZEVPN_OPENVPN3_VCPKG_DIR}/debug/bin/${FUZEVPN_SSL_DLL_NAME},${FUZEVPN_OPENVPN3_VCPKG_DIR}/bin/${FUZEVPN_SSL_DLL_NAME}>"
      "$<TARGET_FILE_DIR:${BINARY_NAME}>/${FUZEVPN_SSL_DLL_NAME}")
  if(FUZEVPN_TARGET_ARCH STREQUAL "x64")
    set(FUZEVPN_DRIVER_ARCH "amd64")
  else()
    set(FUZEVPN_DRIVER_ARCH "arm64")
  endif()
  # The driver payload (and therefore the installer's) follows the single pin
  # in tools/dependency-pins.json, which the bootstrap and notices also read.
  set(FUZEVPN_DEPENDENCY_PINS_FILE "${CMAKE_CURRENT_SOURCE_DIR}/../../tools/dependency-pins.json")
  set_property(DIRECTORY APPEND PROPERTY CMAKE_CONFIGURE_DEPENDS "${FUZEVPN_DEPENDENCY_PINS_FILE}")
  file(READ "${FUZEVPN_DEPENDENCY_PINS_FILE}" FUZEVPN_DEPENDENCY_PINS)
  string(JSON FUZEVPN_DCO_PINNED_DIRECTORY ERROR_VARIABLE FUZEVPN_DCO_PIN_ERROR
    GET "${FUZEVPN_DEPENDENCY_PINS}" openvpn_dco directory)
  if(FUZEVPN_DCO_PIN_ERROR OR NOT FUZEVPN_DCO_PINNED_DIRECTORY MATCHES
      "^third_party/openvpn-dco/[0-9]+\\.[0-9]+\\.[0-9]+$")
    message(FATAL_ERROR "tools/dependency-pins.json must pin openvpn_dco.directory.")
  endif()
  set(OPENVPN_DCO_RUNTIME_ROOT "${CMAKE_CURRENT_SOURCE_DIR}/../../${FUZEVPN_DCO_PINNED_DIRECTORY}")
  set(OPENVPN_DCO_RUNTIME_DIR "${OPENVPN_DCO_RUNTIME_ROOT}/${FUZEVPN_DRIVER_ARCH}")
  if(NOT EXISTS "${OPENVPN_DCO_RUNTIME_DIR}/win10/ovpn-dco.inf" OR
     NOT EXISTS "${OPENVPN_DCO_RUNTIME_DIR}/win11/ovpn-dco.inf")
    message(FATAL_ERROR "The signed OpenVPN DCO driver package is missing.")
  endif()
  add_custom_command(TARGET ${BINARY_NAME} POST_BUILD
    COMMAND ${CMAKE_COMMAND} -E copy_directory
      "${OPENVPN_DCO_RUNTIME_DIR}"
      "$<TARGET_FILE_DIR:${BINARY_NAME}>/openvpn-dco"
    COMMAND ${CMAKE_COMMAND} -E copy_if_different
      "${OPENVPN_DCO_RUNTIME_ROOT}/NOTICE.md"
      "$<TARGET_FILE_DIR:${BINARY_NAME}>/openvpn-dco/NOTICE.md")
else()
  message(STATUS "OpenVPN 3 Core unavailable: OpenVPN stays disabled in this build.")
endif()

# The official embeddable WireGuard runtime is copied beside the executable.
# FuzeVPN dynamically loads it; customers do not install WireGuard.
if(FUZEVPN_TARGET_ARCH STREQUAL "x64")
  set(FUZEVPN_DRIVER_ARCH "amd64")
else()
  set(FUZEVPN_DRIVER_ARCH "arm64")
endif()
set(WIREGUARD_RUNTIME_DIR "${CMAKE_CURRENT_SOURCE_DIR}/../../third_party/wireguard/1.1/${FUZEVPN_DRIVER_ARCH}")
set(WIREGUARD_NOTICE_FILE "${CMAKE_CURRENT_SOURCE_DIR}/../../third_party/wireguard/1.1/NOTICE.md")
add_custom_command(TARGET ${BINARY_NAME} POST_BUILD
  COMMAND ${CMAKE_COMMAND} -E copy_if_different
    "${WIREGUARD_RUNTIME_DIR}/tunnel.dll"
    "$<TARGET_FILE_DIR:${BINARY_NAME}>/tunnel.dll"
  COMMAND ${CMAKE_COMMAND} -E copy_if_different
    "${WIREGUARD_RUNTIME_DIR}/wireguard.dll"
    "$<TARGET_FILE_DIR:${BINARY_NAME}>/wireguard.dll"
  COMMAND ${CMAKE_COMMAND} -E copy_if_different
    "${WIREGUARD_NOTICE_FILE}"
    "$<TARGET_FILE_DIR:${BINARY_NAME}>/WIREGUARD_NOTICE.md"
  COMMAND ${CMAKE_COMMAND} -E copy_if_different
    "${CMAKE_CURRENT_SOURCE_DIR}/resources/tray_icon.ico"
    "$<TARGET_FILE_DIR:${BINARY_NAME}>/fuzevpn_tray.ico"
)

# Mullvad split tunnel driver (excluded applications), loaded by the service
# from <application>/split-tunnel/<version>/ as its own kernel service
# (split_tunnel_driver_package.h). The image is verified against the pinned
# payload manifest before every load; its hash is compiled in.
set(FUZEVPN_DEPENDENCY_PINS_FILE "${CMAKE_CURRENT_SOURCE_DIR}/../../tools/dependency-pins.json")
set_property(DIRECTORY APPEND PROPERTY CMAKE_CONFIGURE_DEPENDS "${FUZEVPN_DEPENDENCY_PINS_FILE}")
file(READ "${FUZEVPN_DEPENDENCY_PINS_FILE}" FUZEVPN_DEPENDENCY_PINS)
string(JSON FUZEVPN_SPLIT_TUNNEL_VERSION ERROR_VARIABLE FUZEVPN_SPLIT_TUNNEL_PIN_ERROR
  GET "${FUZEVPN_DEPENDENCY_PINS}" mullvad_split_tunnel version)
string(JSON FUZEVPN_SPLIT_TUNNEL_DIRECTORY ERROR_VARIABLE FUZEVPN_SPLIT_TUNNEL_DIRECTORY_ERROR
  GET "${FUZEVPN_DEPENDENCY_PINS}" mullvad_split_tunnel directory)
if(FUZEVPN_SPLIT_TUNNEL_PIN_ERROR OR FUZEVPN_SPLIT_TUNNEL_DIRECTORY_ERROR OR
   NOT FUZEVPN_SPLIT_TUNNEL_DIRECTORY STREQUAL
     "third_party/mullvad-split-tunnel/${FUZEVPN_SPLIT_TUNNEL_VERSION}")
  message(FATAL_ERROR "tools/dependency-pins.json must pin mullvad_split_tunnel.")
endif()
file(READ "${CMAKE_CURRENT_SOURCE_DIR}/split_tunnel_driver_package.h" FUZEVPN_SPLIT_TUNNEL_PACKAGE_HEADER)
if(NOT FUZEVPN_SPLIT_TUNNEL_PACKAGE_HEADER MATCHES
    "kDriverVersion\\[\\] = L\"${FUZEVPN_SPLIT_TUNNEL_VERSION}\"")
  message(FATAL_ERROR "split_tunnel_driver_package.h kDriverVersion must equal the "
    "mullvad_split_tunnel pin (${FUZEVPN_SPLIT_TUNNEL_VERSION}).")
endif()
unset(FUZEVPN_SPLIT_TUNNEL_PACKAGE_HEADER)
set(FUZEVPN_SPLIT_TUNNEL_ROOT "${CMAKE_CURRENT_SOURCE_DIR}/../../${FUZEVPN_SPLIT_TUNNEL_DIRECTORY}")
set_property(DIRECTORY APPEND PROPERTY CMAKE_CONFIGURE_DEPENDS
  "${FUZEVPN_SPLIT_TUNNEL_ROOT}/payload-sha256.json")
file(READ "${FUZEVPN_SPLIT_TUNNEL_ROOT}/payload-sha256.json" FUZEVPN_SPLIT_TUNNEL_PAYLOAD)
string(JSON FUZEVPN_SPLIT_TUNNEL_FILE_COUNT LENGTH "${FUZEVPN_SPLIT_TUNNEL_PAYLOAD}" Files)
set(FUZEVPN_SPLIT_TUNNEL_DRIVER_SHA256 "")
math(EXPR FUZEVPN_SPLIT_TUNNEL_LAST_FILE "${FUZEVPN_SPLIT_TUNNEL_FILE_COUNT} - 1")
foreach(FUZEVPN_SPLIT_TUNNEL_INDEX RANGE ${FUZEVPN_SPLIT_TUNNEL_LAST_FILE})
  string(JSON FUZEVPN_SPLIT_TUNNEL_FILE GET "${FUZEVPN_SPLIT_TUNNEL_PAYLOAD}"
    Files ${FUZEVPN_SPLIT_TUNNEL_INDEX} Path)
  if(FUZEVPN_SPLIT_TUNNEL_FILE STREQUAL "${FUZEVPN_DRIVER_ARCH}/mullvad-split-tunnel.sys")
    string(JSON FUZEVPN_SPLIT_TUNNEL_DRIVER_SHA256 GET "${FUZEVPN_SPLIT_TUNNEL_PAYLOAD}"
      Files ${FUZEVPN_SPLIT_TUNNEL_INDEX} Sha256)
  endif()
endforeach()
unset(FUZEVPN_SPLIT_TUNNEL_PAYLOAD)
set(FUZEVPN_SPLIT_TUNNEL_RUNTIME_DIR "${FUZEVPN_SPLIT_TUNNEL_ROOT}/${FUZEVPN_DRIVER_ARCH}")
if(NOT FUZEVPN_SPLIT_TUNNEL_DRIVER_SHA256 MATCHES "^[0-9a-f]+$")
  message(FATAL_ERROR "payload-sha256.json has no ${FUZEVPN_DRIVER_ARCH} split tunnel driver.")
endif()
string(LENGTH "${FUZEVPN_SPLIT_TUNNEL_DRIVER_SHA256}" FUZEVPN_SPLIT_TUNNEL_DIGEST_LENGTH)
file(SHA256 "${FUZEVPN_SPLIT_TUNNEL_RUNTIME_DIR}/mullvad-split-tunnel.sys" FUZEVPN_SPLIT_TUNNEL_ACTUAL_SHA256)
if(NOT FUZEVPN_SPLIT_TUNNEL_DIGEST_LENGTH EQUAL 64 OR
   NOT FUZEVPN_SPLIT_TUNNEL_ACTUAL_SHA256 STREQUAL FUZEVPN_SPLIT_TUNNEL_DRIVER_SHA256)
  message(FATAL_ERROR "The ${FUZEVPN_DRIVER_ARCH} split tunnel driver does not match payload-sha256.json.")
endif()
set_source_files_properties("split_tunnel_driver.cpp" PROPERTIES COMPILE_DEFINITIONS
  "FUZEVPN_SPLIT_TUNNEL_DRIVER_SHA256=\"${FUZEVPN_SPLIT_TUNNEL_DRIVER_SHA256}\"")
set(FUZEVPN_SPLIT_TUNNEL_BUNDLE_DIR
  "$<TARGET_FILE_DIR:${BINARY_NAME}>/split-tunnel/${FUZEVPN_SPLIT_TUNNEL_VERSION}")
add_custom_command(TARGET fuzevpn_split_tunnel_probe POST_BUILD
  COMMAND ${CMAKE_COMMAND} -E make_directory
    "$<TARGET_FILE_DIR:fuzevpn_split_tunnel_probe>/split-tunnel/${FUZEVPN_SPLIT_TUNNEL_VERSION}"
  COMMAND ${CMAKE_COMMAND} -E copy_if_different
    "${FUZEVPN_SPLIT_TUNNEL_RUNTIME_DIR}/mullvad-split-tunnel.sys"
    "$<TARGET_FILE_DIR:fuzevpn_split_tunnel_probe>/split-tunnel/${FUZEVPN_SPLIT_TUNNEL_VERSION}"
  VERBATIM)
add_custom_command(TARGET ${BINARY_NAME} POST_BUILD
  COMMAND ${CMAKE_COMMAND} -E make_directory "${FUZEVPN_SPLIT_TUNNEL_BUNDLE_DIR}"
  COMMAND ${CMAKE_COMMAND} -E copy_if_different
    "${FUZEVPN_SPLIT_TUNNEL_RUNTIME_DIR}/mullvad-split-tunnel.sys"
    "${FUZEVPN_SPLIT_TUNNEL_RUNTIME_DIR}/mullvad-split-tunnel.cat"
    "${FUZEVPN_SPLIT_TUNNEL_RUNTIME_DIR}/mullvad-split-tunnel.inf"
    "${FUZEVPN_SPLIT_TUNNEL_BUNDLE_DIR}"
  VERBATIM)

add_custom_command(TARGET ${BINARY_NAME} POST_BUILD
  COMMAND ${CMAKE_COMMAND}
    "-DSOURCE_ROOT=${CMAKE_CURRENT_SOURCE_DIR}/../.."
    "-DBUNDLE_DIR=$<TARGET_FILE_DIR:${BINARY_NAME}>"
    "-DOPENVPN_ENABLED=${FUZEVPN_ENABLE_OPENVPN3}"
    "-DOPENVPN_VCPKG_DIR=${FUZEVPN_OPENVPN3_VCPKG_DIR}"
    -P "${CMAKE_CURRENT_SOURCE_DIR}/../../tools/package-native-notices.cmake"
  VERBATIM)

# Run the Flutter tool portions of the build. This must not be removed.
add_dependencies(${BINARY_NAME} flutter_assemble)
add_dependencies(${FUZEVPN_SERVICE_TARGET} flutter_assemble)

# Build the userspace tunnel for the target Windows architecture. The bootstrap
# populates the locked Go module cache, so Visual Studio builds stay offline.
get_property(FUZEVPN_MULTI_CONFIG GLOBAL PROPERTY GENERATOR_IS_MULTI_CONFIG)
set(FUZEVPN_AMNEZIAWG_BUNDLE_DIR "${CMAKE_CURRENT_BINARY_DIR}")
if(FUZEVPN_MULTI_CONFIG)
  string(APPEND FUZEVPN_AMNEZIAWG_BUNDLE_DIR "/$<CONFIG>")
endif()
add_custom_target(fuzevpn_amneziawg
  COMMAND "${CMAKE_COMMAND}" -E env --unset=PSModulePath
    "$ENV{SystemRoot}/System32/WindowsPowerShell/v1.0/powershell.exe" -NoProfile -NonInteractive -File
    "${CMAKE_CURRENT_SOURCE_DIR}/../../tools/build-amneziawg.ps1"
    -Architecture "${FUZEVPN_TARGET_ARCH}" -BundleDirectory "${FUZEVPN_AMNEZIAWG_BUNDLE_DIR}"
  COMMENT "Building the pinned AmneziaWG userspace tunnel"
  VERBATIM)
add_dependencies(${BINARY_NAME} fuzevpn_amneziawg)
add_dependencies(${FUZEVPN_SERVICE_TARGET} fuzevpn_amneziawg)

# Isolated regression executables never start a VPN, install a service or
# modify Windows filtering. Keep them out of the distributed application.
include("${CMAKE_CURRENT_SOURCE_DIR}/native_test_registry.cmake")

add_executable(fuzevpn_runtime_architecture_test EXCLUDE_FROM_ALL
  "../tests/runtime_architecture_test.cpp")
apply_standard_settings(fuzevpn_runtime_architecture_test)
target_compile_definitions(fuzevpn_runtime_architecture_test PRIVATE NOMINMAX WIN32_LEAN_AND_MEAN)
target_include_directories(fuzevpn_runtime_architecture_test PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}")
set_target_properties(fuzevpn_runtime_architecture_test PROPERTIES
  RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/native-tests")
fuzevpn_add_native_test(runtime_architecture fuzevpn_runtime_architecture_test)
set_tests_properties(runtime_architecture PROPERTIES TIMEOUT 10)

add_executable(fuzevpn_native_security_test EXCLUDE_FROM_ALL
  "tests/native_security_test.cpp"
  "tests/native_store_test_support.cpp"
  "tests/maintenance_state_test_support.cpp"
  "tests/maintenance_network_test_support.cpp"
  "tests/portable_service_lease_test_support.cpp"
  "distribution_mode.cpp"
  "portable_runtime.cpp"
  "portable_runtime_client.cpp"
  "update_security.cpp"
  "maintenance_state.cpp"
  "maintenance_network_state.cpp"
  "privileged_runtime.cpp")
apply_standard_settings(fuzevpn_native_security_test)
target_compile_features(fuzevpn_native_security_test PRIVATE cxx_std_20)
target_compile_definitions(fuzevpn_native_security_test PRIVATE NOMINMAX WIN32_LEAN_AND_MEAN
  CERT_CHAIN_PARA_HAS_EXTRA_FIELDS
  "FUZEVPN_ALLOW_PORTABLE_DEV=$<BOOL:${FUZEVPN_ALLOW_PORTABLE_DEV}>")
target_include_directories(fuzevpn_native_security_test PRIVATE
  "${CMAKE_CURRENT_SOURCE_DIR}" "${CMAKE_SOURCE_DIR}"
  "${FLUTTER_MANAGED_DIR}/ephemeral")
target_link_libraries(fuzevpn_native_security_test PRIVATE
  fuzevpn_service_codec crypt32 shell32 advapi32 fwpuclnt
  iphlpapi rpcrt4 ws2_32 wintrust ole32 bcrypt version msi)
set_target_properties(fuzevpn_native_security_test PROPERTIES
  RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/native-tests")
fuzevpn_add_native_test(native_security fuzevpn_native_security_test)
set_tests_properties(native_security PROPERTIES TIMEOUT 45)

# The same suite with the production policy (FUZEVPN_ALLOW_PORTABLE_DEV=0),
# whatever this build's option: the broker builds and passes without the
# development broker, which is then compiled out.
get_target_property(fuzevpn_native_security_sources fuzevpn_native_security_test SOURCES)
add_executable(fuzevpn_native_security_production_test EXCLUDE_FROM_ALL
  ${fuzevpn_native_security_sources})
apply_standard_settings(fuzevpn_native_security_production_test)
target_compile_features(fuzevpn_native_security_production_test PRIVATE cxx_std_20)
target_compile_definitions(fuzevpn_native_security_production_test PRIVATE
  NOMINMAX WIN32_LEAN_AND_MEAN CERT_CHAIN_PARA_HAS_EXTRA_FIELDS FUZEVPN_ALLOW_PORTABLE_DEV=0)
target_include_directories(fuzevpn_native_security_production_test PRIVATE
  "${CMAKE_CURRENT_SOURCE_DIR}" "${CMAKE_SOURCE_DIR}"
  "${FLUTTER_MANAGED_DIR}/ephemeral")
target_link_libraries(fuzevpn_native_security_production_test PRIVATE
  fuzevpn_service_codec crypt32 shell32 advapi32 fwpuclnt
  iphlpapi rpcrt4 ws2_32 wintrust ole32 bcrypt version msi)
set_target_properties(fuzevpn_native_security_production_test PROPERTIES
  RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/native-tests")
fuzevpn_add_native_test(native_security_production fuzevpn_native_security_production_test)
set_tests_properties(native_security_production PROPERTIES TIMEOUT 45)

add_executable(fuzevpn_update_security_test EXCLUDE_FROM_ALL
  "../tests/update_security_test.cpp" "update_security.cpp")
add_executable(fuzevpn_update_bundle_probe EXCLUDE_FROM_ALL
  "../tests/update_bundle_probe.cpp" "update_security.cpp")
apply_standard_settings(fuzevpn_update_bundle_probe)
target_compile_definitions(fuzevpn_update_bundle_probe PRIVATE NOMINMAX WIN32_LEAN_AND_MEAN CERT_CHAIN_PARA_HAS_EXTRA_FIELDS)
target_include_directories(fuzevpn_update_bundle_probe PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}")
target_link_libraries(fuzevpn_update_bundle_probe PRIVATE advapi32 bcrypt crypt32 shell32 ole32 wintrust version)
set_target_properties(fuzevpn_update_bundle_probe PROPERTIES RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/native-tests")
apply_standard_settings(fuzevpn_update_security_test)
target_compile_definitions(fuzevpn_update_security_test PRIVATE NOMINMAX WIN32_LEAN_AND_MEAN
  CERT_CHAIN_PARA_HAS_EXTRA_FIELDS)
target_include_directories(fuzevpn_update_security_test PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}")
target_link_libraries(fuzevpn_update_security_test PRIVATE
  advapi32 bcrypt crypt32 shell32 ole32 wintrust version)
set_target_properties(fuzevpn_update_security_test PROPERTIES
  RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/native-tests")
fuzevpn_add_native_test(update_security fuzevpn_update_security_test
  "${CMAKE_BINARY_DIR}/native-tests/update-fixtures")
set_tests_properties(update_security PROPERTIES TIMEOUT 30)

# Signed-package branches of update verification on binaries signed at test
# time with throwaway CurrentUser certificates. The test-only trust injection
# lives in this test translation unit, which includes update_security.cpp;
# no product target contains it (see the .cpp).
add_executable(fuzevpn_update_signed_package_test EXCLUDE_FROM_ALL
  "../tests/update_signed_package_test.cpp" "../tests/update_signed_package_test.rc")
apply_standard_settings(fuzevpn_update_signed_package_test)
target_compile_definitions(fuzevpn_update_signed_package_test PRIVATE NOMINMAX WIN32_LEAN_AND_MEAN
  CERT_CHAIN_PARA_HAS_EXTRA_FIELDS)
target_include_directories(fuzevpn_update_signed_package_test PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}")
target_link_libraries(fuzevpn_update_signed_package_test PRIVATE
  advapi32 bcrypt crypt32 shell32 ole32 wintrust version)
set_target_properties(fuzevpn_update_signed_package_test PROPERTIES
  RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/native-tests")
fuzevpn_add_native_test(update_signed_package fuzevpn_update_signed_package_test
  --driver "${CMAKE_CURRENT_SOURCE_DIR}/../tests/update_signed_package_test.ps1")
set_tests_properties(update_signed_package PROPERTIES TIMEOUT 120)

add_executable(fuzevpn_portable_update_test EXCLUDE_FROM_ALL
  "../tests/portable_update_test.cpp" "portable_update.cpp" "portable_runtime.cpp"
  "miniz_inflate.cpp" "update_security.cpp")
apply_standard_settings(fuzevpn_portable_update_test)
target_compile_definitions(fuzevpn_portable_update_test PRIVATE NOMINMAX WIN32_LEAN_AND_MEAN
  CERT_CHAIN_PARA_HAS_EXTRA_FIELDS FUZEVPN_ALLOW_PORTABLE_DEV=0)
target_include_directories(fuzevpn_portable_update_test PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}")
target_link_libraries(fuzevpn_portable_update_test PRIVATE
  advapi32 bcrypt crypt32 shell32 ole32 wintrust version)
set_target_properties(fuzevpn_portable_update_test PROPERTIES
  RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/native-tests")
fuzevpn_add_native_test(portable_update fuzevpn_portable_update_test
  "${CMAKE_BINARY_DIR}/native-tests/portable-update-fixtures")
set_tests_properties(portable_update PROPERTIES TIMEOUT 45)

# Hostile Deflate input must fail in the vendored inflater, not loop (miniz 3.1.2).
add_executable(fuzevpn_miniz_inflate_test EXCLUDE_FROM_ALL
  "../tests/miniz_inflate_test.cpp" "miniz_inflate.cpp")
apply_standard_settings(fuzevpn_miniz_inflate_test)
target_compile_definitions(fuzevpn_miniz_inflate_test PRIVATE NOMINMAX WIN32_LEAN_AND_MEAN)
set_target_properties(fuzevpn_miniz_inflate_test PROPERTIES
  RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/native-tests")
fuzevpn_add_native_test(miniz_inflate fuzevpn_miniz_inflate_test)
set_tests_properties(miniz_inflate PROPERTIES TIMEOUT 15)

# Runner.rc gives the test the version resource that the publisher check reads.
add_executable(fuzevpn_portable_runtime_test EXCLUDE_FROM_ALL
  "../tests/portable_runtime_test.cpp" "portable_runtime.cpp" "update_security.cpp" "Runner.rc")
apply_standard_settings(fuzevpn_portable_runtime_test)
target_compile_definitions(fuzevpn_portable_runtime_test PRIVATE NOMINMAX WIN32_LEAN_AND_MEAN
  CERT_CHAIN_PARA_HAS_EXTRA_FIELDS
  "FUZEVPN_ALLOW_PORTABLE_DEV=$<BOOL:${FUZEVPN_ALLOW_PORTABLE_DEV}>"
  "FUZEVPN_BUILD_ARCH_ARM64=$<STREQUAL:${FUZEVPN_TARGET_ARCH},arm64>")
target_include_directories(fuzevpn_portable_runtime_test PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}")
target_link_libraries(fuzevpn_portable_runtime_test PRIVATE advapi32 bcrypt crypt32 shell32 ole32 wintrust version)
set_target_properties(fuzevpn_portable_runtime_test PROPERTIES
  RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/native-tests")
fuzevpn_add_native_test(portable_runtime fuzevpn_portable_runtime_test
  "${CMAKE_BINARY_DIR}/native-tests/portable-fixtures")
set_tests_properties(portable_runtime PROPERTIES TIMEOUT 45)

# The same test with the policy of released builds, whatever this build allows.
# ci.yml also runs it with --reject-unsigned-bundle on the unsigned portable
# package, and tools/verify-windows-release.ps1 with --bundle on the signed one.
add_executable(fuzevpn_portable_production_test EXCLUDE_FROM_ALL
  "../tests/portable_runtime_test.cpp" "portable_runtime.cpp" "update_security.cpp" "Runner.rc")
apply_standard_settings(fuzevpn_portable_production_test)
target_compile_definitions(fuzevpn_portable_production_test PRIVATE NOMINMAX WIN32_LEAN_AND_MEAN
  CERT_CHAIN_PARA_HAS_EXTRA_FIELDS FUZEVPN_ALLOW_PORTABLE_DEV=0
  "FUZEVPN_BUILD_ARCH_ARM64=$<STREQUAL:${FUZEVPN_TARGET_ARCH},arm64>")
target_include_directories(fuzevpn_portable_production_test PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}")
target_link_libraries(fuzevpn_portable_production_test PRIVATE advapi32 bcrypt crypt32 shell32 ole32 wintrust version)
set_target_properties(fuzevpn_portable_production_test PROPERTIES
  RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/native-tests")
fuzevpn_add_native_test(portable_runtime_production fuzevpn_portable_production_test
  "${CMAKE_BINARY_DIR}/native-tests/portable-production-fixtures")
set_tests_properties(portable_runtime_production PROPERTIES TIMEOUT 45)

add_executable(fuzevpn_distribution_mode_test EXCLUDE_FROM_ALL
  "../tests/distribution_mode_test.cpp" "../tests/distribution_mode_discovery_test.cpp" "distribution_mode.cpp")
apply_standard_settings(fuzevpn_distribution_mode_test)
target_compile_definitions(fuzevpn_distribution_mode_test PRIVATE NOMINMAX WIN32_LEAN_AND_MEAN)
target_include_directories(fuzevpn_distribution_mode_test PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}")
target_link_libraries(fuzevpn_distribution_mode_test PRIVATE advapi32 msi)
set_target_properties(fuzevpn_distribution_mode_test PROPERTIES
  RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/native-tests")
fuzevpn_add_native_test(distribution_mode fuzevpn_distribution_mode_test)

add_executable(fuzevpn_single_instance_test EXCLUDE_FROM_ALL
  "../tests/single_instance_test.cpp" "win32_window.cpp")
apply_standard_settings(fuzevpn_single_instance_test)
# The test defines the only engine function that the window calls.
target_compile_definitions(fuzevpn_single_instance_test PRIVATE NOMINMAX WIN32_LEAN_AND_MEAN
  FLUTTER_DESKTOP_LIBRARY)
target_include_directories(fuzevpn_single_instance_test PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}"
  "${FLUTTER_MANAGED_DIR}/ephemeral")
target_link_libraries(fuzevpn_single_instance_test PRIVATE advapi32 dwmapi ole32)
set_target_properties(fuzevpn_single_instance_test PROPERTIES
  RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/native-tests")
fuzevpn_add_native_test(single_instance fuzevpn_single_instance_test)
set_tests_properties(single_instance PROPERTIES TIMEOUT 10)

# Includes flutter_window.cpp with a simulated Flutter engine: flutter_windows.dll
# is neither linked nor loaded.
add_executable(fuzevpn_window_answers_test EXCLUDE_FROM_ALL
  "../tests/window_answers_test.cpp" "win32_window.cpp")
apply_standard_settings(fuzevpn_window_answers_test)
target_compile_features(fuzevpn_window_answers_test PRIVATE cxx_std_20)
target_compile_definitions(fuzevpn_window_answers_test PRIVATE NOMINMAX WIN32_LEAN_AND_MEAN
  CERT_CHAIN_PARA_HAS_EXTRA_FIELDS FLUTTER_DESKTOP_LIBRARY)
target_include_directories(fuzevpn_window_answers_test PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}"
  "${CMAKE_SOURCE_DIR}" "${FLUTTER_MANAGED_DIR}/ephemeral")
target_link_libraries(fuzevpn_window_answers_test PRIVATE fuzevpn_service_codec
  advapi32 bcrypt dwmapi iphlpapi ole32 shell32)
set_target_properties(fuzevpn_window_answers_test PROPERTIES
  RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/native-tests")
fuzevpn_add_native_test(window_answers fuzevpn_window_answers_test)
set_tests_properties(window_answers PROPERTIES TIMEOUT 30)

add_executable(fuzevpn_native_dialog_localization_test EXCLUDE_FROM_ALL
  "../tests/native_dialog_localization_test.cpp")
apply_standard_settings(fuzevpn_native_dialog_localization_test)
target_compile_definitions(fuzevpn_native_dialog_localization_test PRIVATE NOMINMAX WIN32_LEAN_AND_MEAN)
# It compares the texts of the installer, which are not escaped.
target_compile_options(fuzevpn_native_dialog_localization_test PRIVATE /utf-8)
target_include_directories(fuzevpn_native_dialog_localization_test PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}")
target_link_libraries(fuzevpn_native_dialog_localization_test PRIVATE comctl32)
set_target_properties(fuzevpn_native_dialog_localization_test PROPERTIES
  RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/native-tests")
fuzevpn_add_native_test(native_dialog_localization fuzevpn_native_dialog_localization_test)
set_tests_properties(native_dialog_localization PROPERTIES TIMEOUT 10)

add_executable(fuzevpn_crash_reports_test EXCLUDE_FROM_ALL
  "../tests/crash_reports_test.cpp")
apply_standard_settings(fuzevpn_crash_reports_test)
target_compile_definitions(fuzevpn_crash_reports_test PRIVATE NOMINMAX WIN32_LEAN_AND_MEAN)
target_include_directories(fuzevpn_crash_reports_test PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}")
set_target_properties(fuzevpn_crash_reports_test PROPERTIES
  RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/native-tests")
fuzevpn_add_native_test(crash_reports fuzevpn_crash_reports_test)
set_tests_properties(crash_reports PROPERTIES TIMEOUT 10)

add_executable(fuzevpn_startup_command_test EXCLUDE_FROM_ALL
  "../tests/startup_command_test.cpp")
apply_standard_settings(fuzevpn_startup_command_test)
target_compile_definitions(fuzevpn_startup_command_test PRIVATE NOMINMAX WIN32_LEAN_AND_MEAN)
target_include_directories(fuzevpn_startup_command_test PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}")
target_link_libraries(fuzevpn_startup_command_test PRIVATE advapi32)
set_target_properties(fuzevpn_startup_command_test PROPERTIES
  RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/native-tests")
fuzevpn_add_native_test(startup_command fuzevpn_startup_command_test)
set_tests_properties(startup_command PROPERTIES TIMEOUT 10)

add_executable(fuzevpn_wireguard_local_identity_test EXCLUDE_FROM_ALL
  "../tests/wireguard_local_identity_test.cpp" "privileged_runtime.cpp")
apply_standard_settings(fuzevpn_wireguard_local_identity_test)
target_compile_features(fuzevpn_wireguard_local_identity_test PRIVATE cxx_std_20)
target_compile_definitions(fuzevpn_wireguard_local_identity_test PRIVATE NOMINMAX WIN32_LEAN_AND_MEAN)
target_compile_options(fuzevpn_wireguard_local_identity_test PRIVATE /Gy)
target_link_options(fuzevpn_wireguard_local_identity_test PRIVATE /OPT:REF)
target_include_directories(fuzevpn_wireguard_local_identity_test PRIVATE
  "${CMAKE_CURRENT_SOURCE_DIR}" "${FLUTTER_MANAGED_DIR}/ephemeral"
  "${FUZEVPN_FLUTTER_WRAPPER_DIR}/include")
target_link_libraries(fuzevpn_wireguard_local_identity_test PRIVATE
  crypt32 advapi32 shell32 ole32 ws2_32 iphlpapi wintrust fwpuclnt rpcrt4 bcrypt user32 version msi
  fuzevpn_openssl_crypto fuzevpn_service_codec)
set_target_properties(fuzevpn_wireguard_local_identity_test PROPERTIES
  RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/native-tests")
add_dependencies(fuzevpn_wireguard_local_identity_test fuzevpn_native_tests_openssl_runtime)
fuzevpn_add_native_test(wireguard_local_identity fuzevpn_wireguard_local_identity_test)
set_tests_properties(wireguard_local_identity PROPERTIES TIMEOUT 60)

add_executable(fuzevpn_wireguard_keypair_test EXCLUDE_FROM_ALL
  "../tests/wireguard_keypair_test.cpp")
apply_standard_settings(fuzevpn_wireguard_keypair_test)
target_compile_features(fuzevpn_wireguard_keypair_test PRIVATE cxx_std_20)
target_compile_definitions(fuzevpn_wireguard_keypair_test PRIVATE NOMINMAX WIN32_LEAN_AND_MEAN)
target_include_directories(fuzevpn_wireguard_keypair_test PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}")
target_link_libraries(fuzevpn_wireguard_keypair_test PRIVATE bcrypt fuzevpn_openssl_crypto)
set_target_properties(fuzevpn_wireguard_keypair_test PROPERTIES
  RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/native-tests")
add_dependencies(fuzevpn_wireguard_keypair_test fuzevpn_native_tests_openssl_runtime)
fuzevpn_add_native_test(wireguard_keypair fuzevpn_wireguard_keypair_test)
set_tests_properties(wireguard_keypair PROPERTIES TIMEOUT 10)

# The tunnel service image contract (wireguard_tunnel_host.h): pure strings.
add_executable(fuzevpn_wireguard_tunnel_host_test EXCLUDE_FROM_ALL
  "../tests/wireguard_tunnel_host_test.cpp")
apply_standard_settings(fuzevpn_wireguard_tunnel_host_test)
target_compile_features(fuzevpn_wireguard_tunnel_host_test PRIVATE cxx_std_20)
target_compile_definitions(fuzevpn_wireguard_tunnel_host_test PRIVATE NOMINMAX WIN32_LEAN_AND_MEAN)
target_include_directories(fuzevpn_wireguard_tunnel_host_test PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}")
target_link_libraries(fuzevpn_wireguard_tunnel_host_test PRIVATE shell32)
set_target_properties(fuzevpn_wireguard_tunnel_host_test PROPERTIES
  RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/native-tests")
fuzevpn_add_native_test(wireguard_tunnel_host fuzevpn_wireguard_tunnel_host_test)
set_tests_properties(wireguard_tunnel_host PROPERTIES TIMEOUT 10)

add_executable(fuzevpn_api_resolver_adapter_test EXCLUDE_FROM_ALL
  "../tests/api_resolver_adapter_test.cpp")
apply_standard_settings(fuzevpn_api_resolver_adapter_test)
target_compile_features(fuzevpn_api_resolver_adapter_test PRIVATE cxx_std_20)
target_compile_definitions(fuzevpn_api_resolver_adapter_test PRIVATE NOMINMAX WIN32_LEAN_AND_MEAN)
target_link_libraries(fuzevpn_api_resolver_adapter_test PRIVATE advapi32 ws2_32 iphlpapi)
set_target_properties(fuzevpn_api_resolver_adapter_test PROPERTIES
  RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/native-tests")
fuzevpn_add_native_test(api_resolver_adapters fuzevpn_api_resolver_adapter_test)
set_tests_properties(api_resolver_adapters PROPERTIES TIMEOUT 10)

# NRPT owner recovery, ovpn-dco upgrade/uninstall policy: no OpenVPN Core or
# OpenSSL dependency, so it also runs when the OpenVPN 3 build is disabled.
add_executable(fuzevpn_openvpn_maintenance_test EXCLUDE_FROM_ALL
  "../tests/openvpn_maintenance_test.cpp"
  "../tests/openvpn_dco_uninstall_test_support.cpp")
apply_standard_settings(fuzevpn_openvpn_maintenance_test)
target_compile_features(fuzevpn_openvpn_maintenance_test PRIVATE cxx_std_20)
target_compile_definitions(fuzevpn_openvpn_maintenance_test PRIVATE NOMINMAX WIN32_LEAN_AND_MEAN)
target_include_directories(fuzevpn_openvpn_maintenance_test PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}")
target_link_libraries(fuzevpn_openvpn_maintenance_test PRIVATE setupapi cfgmgr32 advapi32)
set_target_properties(fuzevpn_openvpn_maintenance_test PROPERTIES
  RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/native-tests")
fuzevpn_add_native_test(openvpn_maintenance fuzevpn_openvpn_maintenance_test)
set_tests_properties(openvpn_maintenance PROPERTIES TIMEOUT 20)

# The connect-time ovpn-dco policy: the real openvpn_dco_driver.cpp, with every
# SetupAPI, installation and registry call answered by the test.
add_executable(fuzevpn_openvpn_dco_driver_test EXCLUDE_FROM_ALL
  "../tests/openvpn_dco_driver_test.cpp")
apply_standard_settings(fuzevpn_openvpn_dco_driver_test)
target_compile_features(fuzevpn_openvpn_dco_driver_test PRIVATE cxx_std_20)
target_compile_definitions(fuzevpn_openvpn_dco_driver_test PRIVATE NOMINMAX WIN32_LEAN_AND_MEAN)
target_include_directories(fuzevpn_openvpn_dco_driver_test PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}")
target_link_libraries(fuzevpn_openvpn_dco_driver_test PRIVATE setupapi newdev cfgmgr32 iphlpapi advapi32)
set_target_properties(fuzevpn_openvpn_dco_driver_test PROPERTIES
  RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/native-tests")
fuzevpn_add_native_test(openvpn_dco_driver fuzevpn_openvpn_dco_driver_test)
set_tests_properties(openvpn_dco_driver PROPERTIES TIMEOUT 10)

add_executable(fuzevpn_diagnostics_snapshot_test EXCLUDE_FROM_ALL
  "../tests/diagnostics_snapshot_test.cpp"
  "diagnostics_snapshot_encoding.cpp" "diagnostics_network.cpp")
apply_standard_settings(fuzevpn_diagnostics_snapshot_test)
target_compile_features(fuzevpn_diagnostics_snapshot_test PRIVATE cxx_std_20)
target_compile_definitions(fuzevpn_diagnostics_snapshot_test PRIVATE
  NOMINMAX WIN32_LEAN_AND_MEAN FUZEVPN_SERVICE_PROCESS)
target_include_directories(fuzevpn_diagnostics_snapshot_test PRIVATE
  "${CMAKE_CURRENT_SOURCE_DIR}" "${FUZEVPN_FLUTTER_WRAPPER_DIR}/include")
target_link_libraries(fuzevpn_diagnostics_snapshot_test PRIVATE iphlpapi ws2_32 advapi32)
set_target_properties(fuzevpn_diagnostics_snapshot_test PROPERTIES
  RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/native-tests")
fuzevpn_add_native_test(diagnostics_snapshot fuzevpn_diagnostics_snapshot_test)
set_tests_properties(diagnostics_snapshot PROPERTIES TIMEOUT 30)

add_executable(fuzevpn_diagnostics_network_test EXCLUDE_FROM_ALL
  "../tests/diagnostics_network_test.cpp")
apply_standard_settings(fuzevpn_diagnostics_network_test)
target_compile_features(fuzevpn_diagnostics_network_test PRIVATE cxx_std_20)
target_compile_definitions(fuzevpn_diagnostics_network_test PRIVATE NOMINMAX WIN32_LEAN_AND_MEAN)
target_include_directories(fuzevpn_diagnostics_network_test PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}")
target_link_libraries(fuzevpn_diagnostics_network_test PRIVATE iphlpapi ws2_32 advapi32)
set_target_properties(fuzevpn_diagnostics_network_test PROPERTIES
  RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/native-tests")
fuzevpn_add_native_test(diagnostics_network fuzevpn_diagnostics_network_test)
set_tests_properties(diagnostics_network PROPERTIES TIMEOUT 30)

add_executable(fuzevpn_wireguard_config_storage_test EXCLUDE_FROM_ALL
  "../tests/wireguard_config_storage_test.cpp")
apply_standard_settings(fuzevpn_wireguard_config_storage_test)
target_compile_features(fuzevpn_wireguard_config_storage_test PRIVATE cxx_std_20)
target_compile_definitions(fuzevpn_wireguard_config_storage_test PRIVATE NOMINMAX WIN32_LEAN_AND_MEAN)
target_include_directories(fuzevpn_wireguard_config_storage_test PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}")
target_link_libraries(fuzevpn_wireguard_config_storage_test PRIVATE advapi32 shell32 ole32)
set_target_properties(fuzevpn_wireguard_config_storage_test PROPERTIES
  RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/native-tests")
fuzevpn_add_native_test(wireguard_config_storage fuzevpn_wireguard_config_storage_test)
set_tests_properties(wireguard_config_storage PROPERTIES TIMEOUT 10)

add_executable(fuzevpn_diagnostics_local_test EXCLUDE_FROM_ALL
  "../tests/diagnostics_local_test.cpp")
apply_standard_settings(fuzevpn_diagnostics_local_test)
target_compile_features(fuzevpn_diagnostics_local_test PRIVATE cxx_std_20)
target_compile_definitions(fuzevpn_diagnostics_local_test PRIVATE NOMINMAX WIN32_LEAN_AND_MEAN)
target_include_directories(fuzevpn_diagnostics_local_test PRIVATE
  "${CMAKE_CURRENT_SOURCE_DIR}" "${FUZEVPN_FLUTTER_WRAPPER_DIR}/include")
target_link_libraries(fuzevpn_diagnostics_local_test PRIVATE advapi32 shell32 ole32 version)
set_target_properties(fuzevpn_diagnostics_local_test PROPERTIES
  RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/native-tests")
fuzevpn_add_native_test(diagnostics_local fuzevpn_diagnostics_local_test
  "${CMAKE_BINARY_DIR}/native-tests/local-diagnostics-fixtures")
set_tests_properties(diagnostics_local PROPERTIES TIMEOUT 30)

add_executable(fuzevpn_diagnostics_store_test EXCLUDE_FROM_ALL
  "../tests/diagnostics_store_test.cpp" "diagnostics_store.cpp")
apply_standard_settings(fuzevpn_diagnostics_store_test)
target_compile_definitions(fuzevpn_diagnostics_store_test PRIVATE
  NOMINMAX WIN32_LEAN_AND_MEAN FUZEVPN_DIAGNOSTICS_STORE_NO_CHANNEL)
target_include_directories(fuzevpn_diagnostics_store_test PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}")
target_link_libraries(fuzevpn_diagnostics_store_test PRIVATE crypt32 advapi32 shell32 ole32 bcrypt)
set_target_properties(fuzevpn_diagnostics_store_test PROPERTIES
  RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/native-tests")
fuzevpn_add_native_test(diagnostics_store fuzevpn_diagnostics_store_test
  "${CMAKE_BINARY_DIR}/native-tests/diagnostics-fixtures")
set_tests_properties(diagnostics_store PROPERTIES TIMEOUT 60)

add_executable(fuzevpn_tls_trust_test EXCLUDE_FROM_ALL
  "../tests/tls_trust_test.cpp" "tls_trust.cpp")
apply_standard_settings(fuzevpn_tls_trust_test)
target_compile_definitions(fuzevpn_tls_trust_test PRIVATE
  NOMINMAX WIN32_LEAN_AND_MEAN CERT_CHAIN_PARA_HAS_EXTRA_FIELDS)
target_include_directories(fuzevpn_tls_trust_test PRIVATE
  "${CMAKE_CURRENT_SOURCE_DIR}")
target_link_libraries(fuzevpn_tls_trust_test PRIVATE crypt32)
set_target_properties(fuzevpn_tls_trust_test PROPERTIES
  RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/native-tests")
fuzevpn_add_native_test(tls_trust fuzevpn_tls_trust_test
  "${CMAKE_CURRENT_SOURCE_DIR}/../tests/fixtures/tls-trust")
set_tests_properties(tls_trust PROPERTIES TIMEOUT 30)

add_executable(fuzevpn_network_filter_test EXCLUDE_FROM_ALL
  "../tests/network_filter_test.cpp")
apply_standard_settings(fuzevpn_network_filter_test)
target_compile_features(fuzevpn_network_filter_test PRIVATE cxx_std_20)
target_compile_definitions(fuzevpn_network_filter_test PRIVATE NOMINMAX)
target_include_directories(fuzevpn_network_filter_test PRIVATE
  "${CMAKE_CURRENT_SOURCE_DIR}")
target_link_libraries(fuzevpn_network_filter_test PRIVATE
  advapi32 fwpuclnt iphlpapi rpcrt4 wintrust ws2_32)
set_target_properties(fuzevpn_network_filter_test PROPERTIES
  RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/native-tests")
fuzevpn_add_native_test(network_filters fuzevpn_network_filter_test
  "${CMAKE_CURRENT_SOURCE_DIR}/openvpn_core_module.cpp")
set_tests_properties(network_filters PROPERTIES TIMEOUT 30)

add_executable(fuzevpn_tray_icon_test EXCLUDE_FROM_ALL
  "../tests/tray_icon_state_test.cpp")
apply_standard_settings(fuzevpn_tray_icon_test)
target_compile_definitions(fuzevpn_tray_icon_test PRIVATE NOMINMAX WIN32_LEAN_AND_MEAN)
target_link_libraries(fuzevpn_tray_icon_test PRIVATE shell32)
set_target_properties(fuzevpn_tray_icon_test PROPERTIES
  RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/native-tests")
fuzevpn_add_native_test(tray_icon fuzevpn_tray_icon_test)
set_tests_properties(tray_icon PROPERTIES TIMEOUT 30)

add_executable(fuzevpn_tray_icon_recovery_test EXCLUDE_FROM_ALL
  "../tests/tray_icon_recovery_test.cpp")
apply_standard_settings(fuzevpn_tray_icon_recovery_test)
target_compile_definitions(fuzevpn_tray_icon_recovery_test PRIVATE NOMINMAX WIN32_LEAN_AND_MEAN)
target_link_libraries(fuzevpn_tray_icon_recovery_test PRIVATE shell32)
set_target_properties(fuzevpn_tray_icon_recovery_test PROPERTIES
  RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/native-tests")
fuzevpn_add_native_test(tray_icon_recovery fuzevpn_tray_icon_recovery_test)
set_tests_properties(tray_icon_recovery PROPERTIES TIMEOUT 30)

add_executable(fuzevpn_window_geometry_test EXCLUDE_FROM_ALL
  "../tests/window_geometry_test.cpp")
apply_standard_settings(fuzevpn_window_geometry_test)
target_compile_definitions(fuzevpn_window_geometry_test PRIVATE NOMINMAX WIN32_LEAN_AND_MEAN)
target_include_directories(fuzevpn_window_geometry_test PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}")
set_target_properties(fuzevpn_window_geometry_test PROPERTIES
  RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/native-tests")
fuzevpn_add_native_test(window_geometry fuzevpn_window_geometry_test)

add_executable(fuzevpn_modal_loops_test EXCLUDE_FROM_ALL
  "../tests/modal_loops_test.cpp")
apply_standard_settings(fuzevpn_modal_loops_test)
target_compile_definitions(fuzevpn_modal_loops_test PRIVATE NOMINMAX WIN32_LEAN_AND_MEAN)
target_include_directories(fuzevpn_modal_loops_test PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}")
target_link_libraries(fuzevpn_modal_loops_test PRIVATE shell32 imm32)
set_target_properties(fuzevpn_modal_loops_test PROPERTIES
  RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/native-tests")
fuzevpn_add_native_test(modal_loops fuzevpn_modal_loops_test)
set_tests_properties(modal_loops PROPERTIES TIMEOUT 90)

add_executable(fuzevpn_session_end_test EXCLUDE_FROM_ALL
  "../tests/session_end_test.cpp")
apply_standard_settings(fuzevpn_session_end_test)
target_compile_definitions(fuzevpn_session_end_test PRIVATE NOMINMAX WIN32_LEAN_AND_MEAN)
target_include_directories(fuzevpn_session_end_test PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}")
set_target_properties(fuzevpn_session_end_test PROPERTIES
  RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/native-tests")
fuzevpn_add_native_test(session_end fuzevpn_session_end_test)
set_tests_properties(session_end PROPERTIES TIMEOUT 30)

# UI-channel answers while no privileged runtime process exists. The persisted
# intent read, the Windows account and the Flutter reply are in-memory doubles.
add_executable(fuzevpn_runtime_absent_channel_test EXCLUDE_FROM_ALL
  "../tests/runtime_absent_channel_test.cpp")
apply_standard_settings(fuzevpn_runtime_absent_channel_test)
target_compile_features(fuzevpn_runtime_absent_channel_test PRIVATE cxx_std_20)
target_compile_definitions(fuzevpn_runtime_absent_channel_test PRIVATE NOMINMAX WIN32_LEAN_AND_MEAN)
target_include_directories(fuzevpn_runtime_absent_channel_test PRIVATE
  "${CMAKE_CURRENT_SOURCE_DIR}" "${FUZEVPN_FLUTTER_WRAPPER_DIR}/include")
set_target_properties(fuzevpn_runtime_absent_channel_test PROPERTIES
  RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/native-tests")
fuzevpn_add_native_test(runtime_absent_channel fuzevpn_runtime_absent_channel_test)
set_tests_properties(runtime_absent_channel PROPERTIES TIMEOUT 10)

# Manually invoked passive Flutter bridge probe; never part of CTest/INSTALL.
# It loads a separate diagnostic Dart AOT entrypoint, not the application.
get_target_property(FUZEVPN_STARTUP_PROBE_SOURCES ${BINARY_NAME} SOURCES)
list(REMOVE_ITEM FUZEVPN_STARTUP_PROBE_SOURCES "main.cpp" "diagnostics_store.cpp")
add_executable(fuzevpn_startup_bridge_test WIN32 EXCLUDE_FROM_ALL
  ${FUZEVPN_STARTUP_PROBE_SOURCES} "../tests/startup_bridge_test.cpp")
apply_standard_settings(fuzevpn_startup_bridge_test)
target_compile_features(fuzevpn_startup_bridge_test PRIVATE cxx_std_20)
target_compile_definitions(fuzevpn_startup_bridge_test PRIVATE
  "$<TARGET_PROPERTY:${BINARY_NAME},COMPILE_DEFINITIONS>")
target_include_directories(fuzevpn_startup_bridge_test PRIVATE
  "${CMAKE_CURRENT_SOURCE_DIR}" "${CMAKE_SOURCE_DIR}")
target_link_libraries(fuzevpn_startup_bridge_test PRIVATE
  "$<TARGET_PROPERTY:${BINARY_NAME},LINK_LIBRARIES>")
set_target_properties(fuzevpn_startup_bridge_test PROPERTIES
  RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/native-tests")
# Hosts the Dart VM like the UI: same CET policy.
if(FUZEVPN_TARGET_ARCH STREQUAL "x64" AND NOT FUZEVPN_CETCOMPAT_FOREIGN_RUNTIME_HOSTS)
  target_link_options(fuzevpn_startup_bridge_test PRIVATE /CETCOMPAT:NO)
endif()

if(FUZEVPN_ENABLE_OPENVPN3 AND TARGET fuzevpn_openvpn_core)
  add_executable(fuzevpn_openvpn_safety_test EXCLUDE_FROM_ALL
    "../tests/openvpn_safety_test.cpp")
  apply_standard_settings(fuzevpn_openvpn_safety_test)
  target_compile_features(fuzevpn_openvpn_safety_test PRIVATE cxx_std_20)
  target_compile_options(fuzevpn_openvpn_safety_test PRIVATE /utf-8)
  target_compile_definitions(fuzevpn_openvpn_safety_test PRIVATE
    NOMINMAX WIN32_LEAN_AND_MEAN _WIN32_WINNT=0x0601 _CRT_SECURE_NO_WARNINGS)
  target_include_directories(fuzevpn_openvpn_safety_test PRIVATE
    "${CMAKE_CURRENT_SOURCE_DIR}" "${FUZEVPN_OPENVPN3_CORE_DIR}"
    "${FUZEVPN_OPENVPN3_VCPKG_DIR}/include")
  target_link_libraries(fuzevpn_openvpn_safety_test PRIVATE ws2_32 iphlpapi)
  set_target_properties(fuzevpn_openvpn_safety_test PROPERTIES
    RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/native-tests")
  fuzevpn_add_native_test(openvpn_safety fuzevpn_openvpn_safety_test
    "${CMAKE_CURRENT_SOURCE_DIR}/openvpn_core_module.cpp")
  set_tests_properties(openvpn_safety PROPERTIES TIMEOUT 45)

  # CVE-2026-106017 regression test: the vendored Core must enforce a
  # profile's remote-cert-tls server. Built with the Core's definitions; with
  # ENABLE_EXTERNAL_PKI it also needs the xkey provider objects.
  add_executable(fuzevpn_openvpn_remote_cert_test EXCLUDE_FROM_ALL
    "${FUZEVPN_OPENVPN3_CORE_DIR}/fuzevpn-patches/tests/remote_cert_tls_test.cpp"
    "${FUZEVPN_OPENVPN3_CORE_DIR}/openvpn/openssl/xkey/xkey_helper.c"
    "${FUZEVPN_OPENVPN3_CORE_DIR}/openvpn/openssl/xkey/xkey_provider.c")
  apply_standard_settings(fuzevpn_openvpn_remote_cert_test)
  target_compile_features(fuzevpn_openvpn_remote_cert_test PRIVATE cxx_std_20)
  target_compile_definitions(fuzevpn_openvpn_remote_cert_test PRIVATE
    ${FUZEVPN_OPENVPN3_DEFINITIONS})
  set_source_files_properties(
    "${FUZEVPN_OPENVPN3_CORE_DIR}/fuzevpn-patches/tests/remote_cert_tls_test.cpp"
    PROPERTIES COMPILE_OPTIONS
      "${FUZEVPN_OPENVPN3_COMMON_OPTIONS};/wd4100;/wd4701;/wd4702;/external:I${FUZEVPN_OPENVPN3_CORE_DIR};/external:I${FUZEVPN_OPENVPN3_VCPKG_DIR}/include;/external:W1")
  target_include_directories(fuzevpn_openvpn_remote_cert_test PRIVATE
    "${FUZEVPN_OPENVPN3_CORE_DIR}"
    "${FUZEVPN_OPENVPN3_VCPKG_DIR}/include")
  target_link_libraries(fuzevpn_openvpn_remote_cert_test PRIVATE
    debug "${FUZEVPN_OPENVPN3_VCPKG_DIR}/debug/lib/libssl.lib"
    optimized "${FUZEVPN_OPENVPN3_VCPKG_DIR}/lib/libssl.lib"
    debug "${FUZEVPN_OPENVPN3_VCPKG_DIR}/debug/lib/libcrypto.lib"
    optimized "${FUZEVPN_OPENVPN3_VCPKG_DIR}/lib/libcrypto.lib"
    ws2_32 crypt32)
  set_target_properties(fuzevpn_openvpn_remote_cert_test PROPERTIES
    RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/native-tests")
  add_dependencies(fuzevpn_openvpn_remote_cert_test fuzevpn_native_tests_openssl_runtime)
  fuzevpn_add_native_test(openvpn_remote_cert fuzevpn_openvpn_remote_cert_test)
  set_tests_properties(openvpn_remote_cert PROPERTIES TIMEOUT 30)

  # Executes the real ConnectLocked / CoreConnectAttempt (the test source
  # includes openvpn_core_module.cpp, compiled exactly like the library's copy)
  # against in-memory doubles of the network protection, protected store,
  # diagnostics and DCO driver, and a scripted OpenVPN 3 run
  # loop (FUZEVPN_OPENVPN_CORE_TEST_RUN_LOOP). No WFP, driver, adapter or
  # socket is touched.
  add_executable(fuzevpn_openvpn_core_connect_test EXCLUDE_FROM_ALL
    "../tests/openvpn_core_connect_test.cpp"
    "${FUZEVPN_OPENVPN3_CORE_DIR}/openvpn/crypto/data_epoch.cpp"
    "${FUZEVPN_OPENVPN3_CORE_DIR}/openvpn/openssl/xkey/xkey_helper.c"
    "${FUZEVPN_OPENVPN3_CORE_DIR}/openvpn/openssl/xkey/xkey_provider.c")
  apply_standard_settings(fuzevpn_openvpn_core_connect_test)
  target_compile_features(fuzevpn_openvpn_core_connect_test PRIVATE cxx_std_20)
  set_source_files_properties("../tests/openvpn_core_connect_test.cpp" PROPERTIES
    COMPILE_DEFINITIONS "${FUZEVPN_OPENVPN3_DEFINITIONS}"
    COMPILE_OPTIONS "${FUZEVPN_OPENVPN_CORE_MODULE_OPTIONS}")
  target_include_directories(fuzevpn_openvpn_core_connect_test PRIVATE
    "${CMAKE_CURRENT_SOURCE_DIR}" "${FUZEVPN_OPENVPN3_CORE_DIR}"
    "${FUZEVPN_OPENVPN3_VCPKG_DIR}/include")
  target_link_libraries(fuzevpn_openvpn_core_connect_test PRIVATE
    debug "${FUZEVPN_OPENVPN3_VCPKG_DIR}/debug/lib/lz4d.lib"
    optimized "${FUZEVPN_OPENVPN3_VCPKG_DIR}/lib/lz4.lib"
    debug "${FUZEVPN_OPENVPN3_VCPKG_DIR}/debug/lib/fmtd.lib"
    optimized "${FUZEVPN_OPENVPN3_VCPKG_DIR}/lib/fmt.lib"
    debug "${FUZEVPN_OPENVPN3_VCPKG_DIR}/debug/lib/libssl.lib"
    optimized "${FUZEVPN_OPENVPN3_VCPKG_DIR}/lib/libssl.lib"
    debug "${FUZEVPN_OPENVPN3_VCPKG_DIR}/debug/lib/libcrypto.lib"
    optimized "${FUZEVPN_OPENVPN3_VCPKG_DIR}/lib/libcrypto.lib"
    fwpuclnt iphlpapi wininet setupapi rpcrt4 wtsapi32 bcrypt newdev cfgmgr32
    ws2_32 crypt32 advapi32 ole32 shell32 user32)
  set_target_properties(fuzevpn_openvpn_core_connect_test PROPERTIES
    RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/native-tests")
  add_dependencies(fuzevpn_openvpn_core_connect_test fuzevpn_native_tests_openssl_runtime)
  # Only this test loads lz4 in the native test folder.
  add_custom_command(TARGET fuzevpn_openvpn_core_connect_test POST_BUILD
    COMMAND ${CMAKE_COMMAND} -E copy_if_different
      "$<IF:$<CONFIG:Debug>,${FUZEVPN_OPENVPN3_VCPKG_DIR}/debug/bin/lz4d.dll,${FUZEVPN_OPENVPN3_VCPKG_DIR}/bin/lz4.dll>"
      "$<TARGET_FILE_DIR:fuzevpn_openvpn_core_connect_test>")
  fuzevpn_add_native_test(openvpn_core_connect fuzevpn_openvpn_core_connect_test)
  set_tests_properties(openvpn_core_connect PROPERTIES TIMEOUT 60)

  add_executable(fuzevpn_network_runtime_test EXCLUDE_FROM_ALL
    "../tests/network_runtime_test.cpp")
  apply_standard_settings(fuzevpn_network_runtime_test)
  target_compile_definitions(fuzevpn_network_runtime_test PRIVATE NOMINMAX)
  target_include_directories(fuzevpn_network_runtime_test PRIVATE
    "${CMAKE_CURRENT_SOURCE_DIR}" "${FUZEVPN_OPENVPN3_VCPKG_DIR}/include")
  target_link_libraries(fuzevpn_network_runtime_test PRIVATE
    ws2_32
    debug "${FUZEVPN_OPENVPN3_VCPKG_DIR}/debug/lib/libcrypto.lib"
    optimized "${FUZEVPN_OPENVPN3_VCPKG_DIR}/lib/libcrypto.lib")
  set_target_properties(fuzevpn_network_runtime_test PROPERTIES
    RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/native-tests")
  add_dependencies(fuzevpn_network_runtime_test fuzevpn_native_tests_openssl_runtime)
  fuzevpn_add_native_test(network_runtime fuzevpn_network_runtime_test)
  set_tests_properties(network_runtime PROPERTIES TIMEOUT 30)
endif()

add_executable(fuzevpn_wireguard_address_validation_test EXCLUDE_FROM_ALL
  "../tests/wireguard_address_validation_test.cpp")
apply_standard_settings(fuzevpn_wireguard_address_validation_test)
target_compile_features(fuzevpn_wireguard_address_validation_test PRIVATE cxx_std_20)
target_compile_definitions(fuzevpn_wireguard_address_validation_test PRIVATE NOMINMAX WIN32_LEAN_AND_MEAN)
target_include_directories(fuzevpn_wireguard_address_validation_test PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}")
target_link_libraries(fuzevpn_wireguard_address_validation_test PRIVATE ws2_32)
set_target_properties(fuzevpn_wireguard_address_validation_test PROPERTIES
  RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/native-tests")
fuzevpn_add_native_test(wireguard_address_validation fuzevpn_wireguard_address_validation_test)
set_tests_properties(wireguard_address_validation PROPERTIES TIMEOUT 10)

add_executable(fuzevpn_split_tunnel_policy_test EXCLUDE_FROM_ALL
  "../tests/split_tunnel_policy_test.cpp")
apply_standard_settings(fuzevpn_split_tunnel_policy_test)
target_compile_features(fuzevpn_split_tunnel_policy_test PRIVATE cxx_std_17)
target_compile_definitions(fuzevpn_split_tunnel_policy_test PRIVATE NOMINMAX WIN32_LEAN_AND_MEAN)
target_include_directories(fuzevpn_split_tunnel_policy_test PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}")
set_target_properties(fuzevpn_split_tunnel_policy_test PROPERTIES
  RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/native-tests")
fuzevpn_add_native_test(split_tunnel_policy fuzevpn_split_tunnel_policy_test)
set_tests_properties(split_tunnel_policy PROPERTIES TIMEOUT 10)

# Excluded applications without a driver: path validation, the driver's
# binary protocol, conflict detection and the controller's sequencing.
add_executable(fuzevpn_split_tunnel_driver_test EXCLUDE_FROM_ALL
  "../tests/split_tunnel_driver_test.cpp")
apply_standard_settings(fuzevpn_split_tunnel_driver_test)
target_compile_features(fuzevpn_split_tunnel_driver_test PRIVATE cxx_std_17)
target_compile_definitions(fuzevpn_split_tunnel_driver_test PRIVATE NOMINMAX WIN32_LEAN_AND_MEAN)
target_include_directories(fuzevpn_split_tunnel_driver_test PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}")
target_link_libraries(fuzevpn_split_tunnel_driver_test PRIVATE
  advapi32 bcrypt fwpuclnt iphlpapi rpcrt4 ws2_32)
set_target_properties(fuzevpn_split_tunnel_driver_test PROPERTIES
  RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/native-tests")
fuzevpn_add_native_test(split_tunnel_driver fuzevpn_split_tunnel_driver_test)
set_tests_properties(split_tunnel_driver PROPERTIES TIMEOUT 10)

# Service request boundary: pipe listening, logoff release, server
# authorization and connect cancellation. Private test pipes only.
add_executable(fuzevpn_broker_service_test EXCLUDE_FROM_ALL
  "../tests/broker_service_test.cpp")
apply_standard_settings(fuzevpn_broker_service_test)
target_compile_features(fuzevpn_broker_service_test PRIVATE cxx_std_20)
target_compile_definitions(fuzevpn_broker_service_test PRIVATE NOMINMAX WIN32_LEAN_AND_MEAN)
target_include_directories(fuzevpn_broker_service_test PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}")
target_link_libraries(fuzevpn_broker_service_test PRIVATE bcrypt advapi32)
set_target_properties(fuzevpn_broker_service_test PROPERTIES
  RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/native-tests")
fuzevpn_add_native_test(broker_service fuzevpn_broker_service_test)
set_tests_properties(broker_service PROPERTIES TIMEOUT 30)

add_executable(fuzevpn_split_tunnel_dns_test EXCLUDE_FROM_ALL
  "../tests/split_tunnel_dns_test.cpp")
apply_standard_settings(fuzevpn_split_tunnel_dns_test)
target_compile_features(fuzevpn_split_tunnel_dns_test PRIVATE cxx_std_17)
target_compile_definitions(fuzevpn_split_tunnel_dns_test PRIVATE NOMINMAX WIN32_LEAN_AND_MEAN)
target_include_directories(fuzevpn_split_tunnel_dns_test PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}")
set_target_properties(fuzevpn_split_tunnel_dns_test PROPERTIES
  RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/native-tests")
fuzevpn_add_native_test(split_tunnel_dns fuzevpn_split_tunnel_dns_test)
set_tests_properties(split_tunnel_dns PROPERTIES TIMEOUT 10)

add_executable(fuzevpn_split_tunnel_sockets_test EXCLUDE_FROM_ALL
  "../tests/split_tunnel_sockets_test.cpp")
apply_standard_settings(fuzevpn_split_tunnel_sockets_test)
target_compile_features(fuzevpn_split_tunnel_sockets_test PRIVATE cxx_std_17)
target_compile_definitions(fuzevpn_split_tunnel_sockets_test PRIVATE NOMINMAX WIN32_LEAN_AND_MEAN)
target_include_directories(fuzevpn_split_tunnel_sockets_test PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}")
target_link_libraries(fuzevpn_split_tunnel_sockets_test PRIVATE ws2_32)
set_target_properties(fuzevpn_split_tunnel_sockets_test PROPERTIES
  RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/native-tests")
fuzevpn_add_native_test(split_tunnel_sockets fuzevpn_split_tunnel_sockets_test
  "${CMAKE_CURRENT_SOURCE_DIR}/split_tunnel_domains.cpp")
set_tests_properties(split_tunnel_sockets PROPERTIES TIMEOUT 60)

add_executable(fuzevpn_portable_service_journal_test EXCLUDE_FROM_ALL
  "../tests/portable_service_journal_test.cpp" "update_security.cpp")
apply_standard_settings(fuzevpn_portable_service_journal_test)
target_compile_features(fuzevpn_portable_service_journal_test PRIVATE cxx_std_17)
target_compile_definitions(fuzevpn_portable_service_journal_test PRIVATE
  NOMINMAX WIN32_LEAN_AND_MEAN CERT_CHAIN_PARA_HAS_EXTRA_FIELDS)
target_include_directories(fuzevpn_portable_service_journal_test PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}")
target_link_libraries(fuzevpn_portable_service_journal_test PRIVATE
  advapi32 bcrypt crypt32 shell32 ole32 wintrust version)
set_target_properties(fuzevpn_portable_service_journal_test PROPERTIES
  RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/native-tests")
fuzevpn_add_native_test(portable_service_journal fuzevpn_portable_service_journal_test)
set_tests_properties(portable_service_journal PROPERTIES TIMEOUT 10)

add_executable(fuzevpn_update_download_test EXCLUDE_FROM_ALL
  "../tests/update_download_test.cpp" "update_security.cpp")
apply_standard_settings(fuzevpn_update_download_test)
target_compile_features(fuzevpn_update_download_test PRIVATE cxx_std_20)
target_compile_definitions(fuzevpn_update_download_test PRIVATE NOMINMAX WIN32_LEAN_AND_MEAN
  CERT_CHAIN_PARA_HAS_EXTRA_FIELDS)
target_include_directories(fuzevpn_update_download_test PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}")
target_link_libraries(fuzevpn_update_download_test PRIVATE
  winhttp wintrust crypt32 bcrypt ole32 advapi32 shell32 version)
set_target_properties(fuzevpn_update_download_test PROPERTIES
  RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/native-tests")
fuzevpn_add_native_test(update_download fuzevpn_update_download_test)
set_tests_properties(update_download PROPERTIES TIMEOUT 20)

# Includes update_security.cpp and update_channel.cpp with a simulated Flutter
# engine: flutter_windows.dll is neither linked nor loaded.
add_executable(fuzevpn_update_channel_test EXCLUDE_FROM_ALL
  "../tests/update_channel_test.cpp" "portable_update.cpp" "portable_runtime.cpp"
  "miniz_inflate.cpp")
apply_standard_settings(fuzevpn_update_channel_test)
target_compile_definitions(fuzevpn_update_channel_test PRIVATE NOMINMAX WIN32_LEAN_AND_MEAN
  CERT_CHAIN_PARA_HAS_EXTRA_FIELDS FUZEVPN_ALLOW_PORTABLE_DEV=0)
target_include_directories(fuzevpn_update_channel_test PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}")
target_link_libraries(fuzevpn_update_channel_test PRIVATE fuzevpn_service_codec
  advapi32 bcrypt comctl32 crypt32 shell32 ole32 user32 wintrust version)
set_target_properties(fuzevpn_update_channel_test PROPERTIES
  RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/native-tests")
fuzevpn_add_native_test(update_channel fuzevpn_update_channel_test)
set_tests_properties(update_channel PROPERTIES TIMEOUT 60)

add_executable(fuzevpn_portable_engine_job_test EXCLUDE_FROM_ALL
  "../tests/portable_engine_job_test.cpp")
apply_standard_settings(fuzevpn_portable_engine_job_test)
target_compile_features(fuzevpn_portable_engine_job_test PRIVATE cxx_std_17)
target_compile_definitions(fuzevpn_portable_engine_job_test PRIVATE NOMINMAX WIN32_LEAN_AND_MEAN)
target_include_directories(fuzevpn_portable_engine_job_test PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}")
set_target_properties(fuzevpn_portable_engine_job_test PROPERTIES
  RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/native-tests")
fuzevpn_add_native_test(portable_engine_job fuzevpn_portable_engine_job_test)
set_tests_properties(portable_engine_job PROPERTIES TIMEOUT 10)

add_executable(fuzevpn_runtime_network_recovery_test EXCLUDE_FROM_ALL
  "../tests/runtime_network_recovery_test.cpp")
apply_standard_settings(fuzevpn_runtime_network_recovery_test)
target_compile_features(fuzevpn_runtime_network_recovery_test PRIVATE cxx_std_20)
target_compile_definitions(fuzevpn_runtime_network_recovery_test PRIVATE NOMINMAX WIN32_LEAN_AND_MEAN)
target_include_directories(fuzevpn_runtime_network_recovery_test PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}")
target_link_libraries(fuzevpn_runtime_network_recovery_test PRIVATE advapi32 fwpuclnt rpcrt4)
set_target_properties(fuzevpn_runtime_network_recovery_test PROPERTIES
  RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/native-tests")
fuzevpn_add_native_test(runtime_network_recovery fuzevpn_runtime_network_recovery_test)
set_tests_properties(runtime_network_recovery PROPERTIES TIMEOUT 30)

# The MSI's process-disappearance proof (maintenance_process_wait.h) against
# synthetic Toolhelp snapshots; it opens, stops or terminates no process.
add_executable(fuzevpn_maintenance_process_wait_test EXCLUDE_FROM_ALL
  "tests/maintenance_process_wait_test.cpp")
apply_standard_settings(fuzevpn_maintenance_process_wait_test)
target_compile_features(fuzevpn_maintenance_process_wait_test PRIVATE cxx_std_17)
target_compile_definitions(fuzevpn_maintenance_process_wait_test PRIVATE NOMINMAX WIN32_LEAN_AND_MEAN)
target_include_directories(fuzevpn_maintenance_process_wait_test PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}")
set_target_properties(fuzevpn_maintenance_process_wait_test PROPERTIES
  RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/native-tests")
fuzevpn_add_native_test(maintenance_process_wait fuzevpn_maintenance_process_wait_test)
set_tests_properties(maintenance_process_wait PROPERTIES TIMEOUT 10)

# Reads the linked application executables as data (after the application
# build) and requires ASLR, DEP, CFG and EH continuation metadata on every
# image and, on x64, the exact CET state each one is linked with: --cet where
# enabled, --no-cet for the foreign-runtime hosts (a CET-marked tunnel host
# would end the tunnel at the first goroutine switch).
add_executable(fuzevpn_pe_hardening_test EXCLUDE_FROM_ALL "../tests/pe_hardening_test.cpp")
apply_standard_settings(fuzevpn_pe_hardening_test)
target_compile_features(fuzevpn_pe_hardening_test PRIVATE cxx_std_20)
target_compile_definitions(fuzevpn_pe_hardening_test PRIVATE NOMINMAX WIN32_LEAN_AND_MEAN
  "FUZEVPN_EXPECT_CETCOMPAT=$<STREQUAL:${FUZEVPN_TARGET_ARCH},x64>"
  "FUZEVPN_EXPECT_EHCONT=1")
set_target_properties(fuzevpn_pe_hardening_test PROPERTIES
  RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/native-tests")
set(FUZEVPN_PE_HARDENING_ARGUMENTS)
foreach(hardened_target IN ITEMS ${BINARY_NAME} ${FUZEVPN_SERVICE_TARGET}
    fuzevpn_update fuzevpn_runtime fuzevpn_tunnel)
  set(hardened_cet_flag)
  if(FUZEVPN_TARGET_ARCH STREQUAL "x64")
    if(hardened_target IN_LIST FUZEVPN_CET_INCOMPATIBLE_TARGETS)
      set(hardened_cet_flag "--no-cet")
    else()
      set(hardened_cet_flag "--cet")
    endif()
  endif()
  set(hardened_go_tunnel_flag)
  if(NOT hardened_target STREQUAL "fuzevpn_tunnel")
    # Only the tunnel service host may resolve tunnel.dll's Go entry point.
    set(hardened_go_tunnel_flag "--no-go-tunnel")
  else()
    # The tunnel host maps no user32 (AppInit_DLLs) before its mitigations.
    set(hardened_go_tunnel_flag "--kernel32-only")
  endif()
  set(hardened_dll_search_flag)
  if(hardened_target MATCHES "^fuzevpn_(update|runtime)$")
    set(hardened_dll_search_flag "--system32-dlls")
  endif()
  set(hardened_console_flag)
  if(hardened_target STREQUAL "${BINARY_NAME}")
    set(hardened_console_flag "--no-console")
  endif()
  set(hardened_crash_flag)
  if(NOT hardened_target MATCHES "^fuzevpn_(update|runtime)$")
    # These hold the session token or VPN keys.
    set(hardened_crash_flag "--no-crash-heap")
  endif()
  set(hardened_window_flag)
  if(hardened_target MATCHES "^(${BINARY_NAME}|fuzevpn_update)$")
    # These show windows (ShowNativeError).
    set(hardened_window_flag "--dpi-aware")
  endif()
  set(hardened_shutdown_flag)
  if(hardened_target MATCHES "^(${FUZEVPN_SERVICE_TARGET}|fuzevpn_runtime)$")
    set(hardened_shutdown_flag "--late-shutdown")
  endif()
  list(APPEND FUZEVPN_PE_HARDENING_ARGUMENTS ${hardened_cet_flag} "--ehcont"
    ${hardened_go_tunnel_flag} ${hardened_dll_search_flag} ${hardened_console_flag}
    ${hardened_crash_flag} ${hardened_window_flag} ${hardened_shutdown_flag}
    "$<TARGET_FILE:${hardened_target}>")
endforeach()
fuzevpn_add_native_test(pe_hardening fuzevpn_pe_hardening_test ${FUZEVPN_PE_HARDENING_ARGUMENTS})
set_tests_properties(pe_hardening PROPERTIES TIMEOUT 30)

# Starts the elevated helpers (unelevated, without a command: they exit at
# once) and a probe linked like them beside copies of Windows DLLs, and
# requires that no DLL is mapped from that folder.
add_executable(fuzevpn_elevated_dll_search_test EXCLUDE_FROM_ALL
  "../tests/elevated_dll_search_test.cpp" "update_security.cpp" "update.exe.manifest")
apply_standard_settings(fuzevpn_elevated_dll_search_test)
target_compile_definitions(fuzevpn_elevated_dll_search_test PRIVATE NOMINMAX WIN32_LEAN_AND_MEAN
  CERT_CHAIN_PARA_HAS_EXTRA_FIELDS)
target_include_directories(fuzevpn_elevated_dll_search_test PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}")
target_compile_options(fuzevpn_elevated_dll_search_test PRIVATE
  "$<$<CONFIG:Debug>:/MTd>" "$<$<NOT:$<CONFIG:Debug>>:/MT>")
target_link_libraries(fuzevpn_elevated_dll_search_test PRIVATE
  advapi32 bcrypt crypt32 shell32 ole32 wintrust version comctl32 delayimp)
target_link_options(fuzevpn_elevated_dll_search_test PRIVATE ${FUZEVPN_ELEVATED_LINK_OPTIONS}
  /DELAYLOAD:comctl32.dll)
set_target_properties(fuzevpn_elevated_dll_search_test PROPERTIES
  MSVC_RUNTIME_LIBRARY "MultiThreaded$<$<CONFIG:Debug>:Debug>"
  RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/native-tests")
fuzevpn_add_native_test(elevated_dll_search fuzevpn_elevated_dll_search_test
  "${CMAKE_BINARY_DIR}/native-tests/elevated-dll-search-fixtures"
  "${WIREGUARD_RUNTIME_DIR}/wireguard.dll"
  "$<TARGET_FILE:fuzevpn_runtime>" "$<TARGET_FILE:fuzevpn_update>")
set_tests_properties(elevated_dll_search PROPERTIES TIMEOUT 120)

# These host-side contracts only compile synthetic PE fixtures or exercise
# release metadata. They do not sign, publish, install or run the application.
if(FUZEVPN_TARGET_ARCH STREQUAL "x64")
  fuzevpn_add_native_script_test(release_audit
    "${CMAKE_CURRENT_SOURCE_DIR}/../../tools/tests/release-audit-test.ps1")
  set_tests_properties(release_audit PROPERTIES TIMEOUT 60)
  fuzevpn_add_native_script_test(build_provenance
    "${CMAKE_CURRENT_SOURCE_DIR}/../../tools/tests/build-provenance-test.ps1")
  set_tests_properties(build_provenance PROPERTIES TIMEOUT 90)
  # Bootstrap caches upstream so CTest works without a network connection.
  # The fork verifier independently checks the SHA-256 before extraction.
  fuzevpn_add_native_script_test(tray_manager_fork
    "${CMAKE_CURRENT_SOURCE_DIR}/../../third_party/tray_manager/fuzevpn-verify-upstream.ps1"
    -Archive "${CMAKE_CURRENT_SOURCE_DIR}/../../.toolchain/downloads/tray_manager-0.5.3.tar.gz")
  set_tests_properties(tray_manager_fork PROPERTIES TIMEOUT 120)
endif()

# These tests include the generated Flutter C++ wrapper headers
# (windows/flutter/ephemeral): building fuzevpn_native_tests alone on a fresh
# checkout must generate them first.
foreach(fuzevpn_flutter_header_test IN ITEMS
    fuzevpn_native_security_test fuzevpn_native_security_production_test
    fuzevpn_wireguard_local_identity_test
    fuzevpn_diagnostics_snapshot_test fuzevpn_diagnostics_local_test
    fuzevpn_runtime_absent_channel_test fuzevpn_update_channel_test
    fuzevpn_single_instance_test fuzevpn_window_answers_test)
  add_dependencies(${fuzevpn_flutter_header_test} flutter_assemble)
endforeach()

fuzevpn_validate_native_test_registry()

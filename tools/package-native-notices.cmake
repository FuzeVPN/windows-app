# SPDX-License-Identifier: MPL-2.0
# Executed after linking, using the exact local source tree used by the build.
if(NOT DEFINED SOURCE_ROOT OR NOT DEFINED BUNDLE_DIR)
  message(FATAL_ERROR "SOURCE_ROOT and BUNDLE_DIR are required")
endif()
set(CORE "${SOURCE_ROOT}/third_party/openvpn3-core")
set(WIREGUARD "${SOURCE_ROOT}/third_party/wireguard/1.1")
# The ovpn-dco payload follows the single pin in tools/dependency-pins.json.
file(READ "${SOURCE_ROOT}/tools/dependency-pins.json" DEPENDENCY_PINS)
string(JSON DCO_VERSION ERROR_VARIABLE DCO_PIN_ERROR GET "${DEPENDENCY_PINS}" openvpn_dco version)
if(DCO_PIN_ERROR OR NOT DCO_VERSION MATCHES "^[0-9]+\\.[0-9]+\\.[0-9]+$")
  message(FATAL_ERROR "tools/dependency-pins.json has no valid openvpn_dco version.")
endif()
string(JSON DCO_DIRECTORY ERROR_VARIABLE DCO_PIN_ERROR GET "${DEPENDENCY_PINS}" openvpn_dco directory)
if(DCO_PIN_ERROR OR NOT DCO_DIRECTORY STREQUAL "third_party/openvpn-dco/${DCO_VERSION}")
  message(FATAL_ERROR "tools/dependency-pins.json openvpn_dco directory does not match its version.")
endif()
set(DCO "${SOURCE_ROOT}/${DCO_DIRECTORY}")
# The split tunnel driver follows its pin in the same file.
string(JSON SPLIT_TUNNEL_VERSION ERROR_VARIABLE SPLIT_TUNNEL_PIN_ERROR
  GET "${DEPENDENCY_PINS}" mullvad_split_tunnel version)
if(SPLIT_TUNNEL_PIN_ERROR OR NOT SPLIT_TUNNEL_VERSION MATCHES "^[0-9]+\\.[0-9]+\\.[0-9]+\\.[0-9]+$")
  message(FATAL_ERROR "tools/dependency-pins.json has no valid mullvad_split_tunnel version.")
endif()
string(JSON SPLIT_TUNNEL_DIRECTORY ERROR_VARIABLE SPLIT_TUNNEL_PIN_ERROR
  GET "${DEPENDENCY_PINS}" mullvad_split_tunnel directory)
if(SPLIT_TUNNEL_PIN_ERROR OR
   NOT SPLIT_TUNNEL_DIRECTORY STREQUAL "third_party/mullvad-split-tunnel/${SPLIT_TUNNEL_VERSION}")
  message(FATAL_ERROR "tools/dependency-pins.json mullvad_split_tunnel directory does not match its version.")
endif()
set(SPLIT_TUNNEL "${SOURCE_ROOT}/${SPLIT_TUNNEL_DIRECTORY}")
set(LICENSE_DIR "${BUNDLE_DIR}/licenses")
file(MAKE_DIRECTORY "${LICENSE_DIR}")
configure_file("${SOURCE_ROOT}/third_party/miniz/LICENSE"
  "${LICENSE_DIR}/miniz-LICENSE.txt" COPYONLY)
configure_file("${SOURCE_ROOT}/third_party/tray_manager/LICENSE"
  "${LICENSE_DIR}/tray_manager-LICENSE.txt" COPYONLY)
configure_file("${SOURCE_ROOT}/third_party/tray_manager/FUZEVPN-PATCHES.md"
  "${LICENSE_DIR}/tray_manager-local-changes.md" COPYONLY)
configure_file("${SOURCE_ROOT}/THIRD_PARTY_NOTICES.md"
  "${BUNDLE_DIR}/THIRD_PARTY_NOTICES.md" COPYONLY)
# The Windows runner is derived from the Flutter templates (BSD-3-Clause),
# whose notice must accompany binary redistributions (MSI and portable ZIP).
configure_file("${SOURCE_ROOT}/licenses/Flutter-BSD-3-Clause.txt"
  "${LICENSE_DIR}/Flutter-BSD-3-Clause.txt" COPYONLY)
configure_file("${WIREGUARD}/NOTICE.md"
  "${LICENSE_DIR}/WireGuard-NOTICE.md" COPYONLY)
configure_file("${WIREGUARD}/NOTICE.md"
  "${BUNDLE_DIR}/WIREGUARD_NOTICE.md" COPYONLY)
configure_file("${WIREGUARD}/LICENSE-WireGuardNT.txt"
  "${LICENSE_DIR}/WireGuardNT-LICENSE.txt" COPYONLY)
configure_file("${WIREGUARD}/LICENSE-WireGuardWindows.txt"
  "${LICENSE_DIR}/WireGuardWindows-LICENSE.txt" COPYONLY)
configure_file("${WIREGUARD}/wireguard-windows-1.1.1-source.zip"
  "${LICENSE_DIR}/wireguard-windows-1.1.1-source.zip" COPYONLY)
# Beside the driver it covers, like the ovpn-dco notice.
set(SPLIT_TUNNEL_BUNDLE "${BUNDLE_DIR}/split-tunnel")
file(MAKE_DIRECTORY "${SPLIT_TUNNEL_BUNDLE}")
configure_file("${SPLIT_TUNNEL}/NOTICE.md"
  "${SPLIT_TUNNEL_BUNDLE}/NOTICE.md" COPYONLY)
configure_file("${SPLIT_TUNNEL}/LICENSE-MPL.txt"
  "${SPLIT_TUNNEL_BUNDLE}/LICENSE-MPL.txt" COPYONLY)
configure_file("${SPLIT_TUNNEL}/source-${SPLIT_TUNNEL_VERSION}.zip"
  "${SPLIT_TUNNEL_BUNDLE}/source-${SPLIT_TUNNEL_VERSION}.zip" COPYONLY)
if(OPENVPN_ENABLED)
  # The runner passes the exact prefix selected for its target architecture.
  # Keep x64 as the fallback for standalone invocations of this helper.
  if(NOT DEFINED OPENVPN_VCPKG_DIR OR OPENVPN_VCPKG_DIR STREQUAL "")
    set(OPENVPN_VCPKG_DIR "${CORE}/vcpkg_installed/x64-windows")
  endif()
  file(MAKE_DIRECTORY "${BUNDLE_DIR}/openvpn-dco")
  configure_file("${DCO}/NOTICE.md"
    "${BUNDLE_DIR}/openvpn-dco/NOTICE.md" COPYONLY)
  configure_file("${DCO}/LICENSE.txt"
    "${BUNDLE_DIR}/openvpn-dco/LICENSE.txt" COPYONLY)
  configure_file("${DCO}/source-${DCO_VERSION}.zip"
    "${BUNDLE_DIR}/openvpn-dco/source-${DCO_VERSION}.zip" COPYONLY)
  configure_file("${CORE}/LICENSES/MPL-2.0.txt"
    "${LICENSE_DIR}/OpenVPN3-MPL-2.0.txt" COPYONLY)
  configure_file("${CORE}/FUZEVPN-PINNED-VERSION.txt"
    "${LICENSE_DIR}/OpenVPN3-version.txt" COPYONLY)
  foreach(COMPONENT asio fmt jsoncpp lz4 openssl xxhash tap-windows6)
    configure_file("${OPENVPN_VCPKG_DIR}/share/${COMPONENT}/copyright"
      "${LICENSE_DIR}/${COMPONENT}-copyright.txt" COPYONLY)
  endforeach()
  # Do not include the prebuilt vcpkg tree. Include every local Core source,
  # build recipe and license, including local changes, without downloading.
  file(GLOB CORE_ENTRIES RELATIVE "${CORE}" "${CORE}/*" "${CORE}/.clang-format"
    "${CORE}/.gitattributes" "${CORE}/.gitignore")
  list(REMOVE_ITEM CORE_ENTRIES "vcpkg_installed" ".git")
  execute_process(
    COMMAND "${CMAKE_COMMAND}" -E tar cf
      "${LICENSE_DIR}/OpenVPN3-corresponding-source.zip" --format=zip --
      ${CORE_ENTRIES}
    WORKING_DIRECTORY "${CORE}"
    RESULT_VARIABLE ARCHIVE_RESULT)
  if(NOT ARCHIVE_RESULT EQUAL 0)
    message(FATAL_ERROR "Could not package the corresponding OpenVPN3 source")
  endif()
endif()

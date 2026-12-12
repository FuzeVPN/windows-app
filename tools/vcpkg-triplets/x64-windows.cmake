# SPDX-License-Identifier: MPL-2.0
# FuzeVPN overlay of the pinned vcpkg x64-windows triplet (same name, same
# linkage). libssl, libcrypto, lz4 and fmt are loaded into the SYSTEM
# service: build them with Control Flow Guard and CET shadow-stack
# compatibility like the first-party binaries. Passed by
# tools/bootstrap-windows.ps1 with --overlay-triplets.
set(VCPKG_TARGET_ARCHITECTURE x64)
set(VCPKG_CRT_LINKAGE dynamic)
set(VCPKG_LIBRARY_LINKAGE dynamic)
set(VCPKG_PROVIDED_FORTRAN ON)
set(VCPKG_C_FLAGS "/guard:cf")
set(VCPKG_CXX_FLAGS "/guard:cf")
set(VCPKG_LINKER_FLAGS "/guard:cf /CETCOMPAT")

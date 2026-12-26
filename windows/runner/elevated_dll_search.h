// SPDX-License-Identifier: MPL-2.0
#pragma once

#include <windows.h>

// First statement of wWinMain in the helpers Windows starts elevated
// (portable_runtime_main.cpp, update_main.cpp). Other programs can write to
// the portable folder: a DLL dropped there must never run in them.
// /DEPENDENTLOADFLAG covers only the image's own imports. The DLLs Windows
// components load on demand (cryptsp.dll and cryptbase.dll for a signature
// check) are still searched in the application folder first, until this call.
// The imports whose initialization already does so are delay-loaded
// (FUZEVPN_ELEVATED_LINK_OPTIONS in CMakeLists.txt), hence after it.
// Returns false, with the last error set, when the search is not restricted:
// the helper must then exit.
inline bool RestrictDllSearchToSystem32() {
  if (!SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_SYSTEM32)) return false;
  // Defence in depth: a failure keeps the default. No AppInit, global-hook or
  // legacy IME DLL. No image-load policy here: child processes inherit it, and
  // the engine or the interface these helpers start must load the DLLs of its
  // own folder, which may be on a network share.
  PROCESS_MITIGATION_EXTENSION_POINT_DISABLE_POLICY extension_points{};
  extension_points.DisableExtensionPoints = 1;
  SetProcessMitigationPolicy(ProcessExtensionPointDisablePolicy, &extension_points,
                             sizeof(extension_points));
  return true;
}

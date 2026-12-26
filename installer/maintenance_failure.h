// SPDX-License-Identifier: MPL-2.0
#pragma once
#include <windows.h>
#include <string_view>

#include "l10n/generated/installer_catalogs.h"

namespace fuzevpn::installer {
struct MaintenanceFailure {
  l10n::Message message;
  bool show_code;
};
// A portable copy holds the machine runtime until its window is quit, even
// while disconnected, and may own the tunnel service. Setup never stops it: the
// user has to. A refused folder has nothing to do with the VPN: the message
// says which folders are accepted, or which object of an existing installation
// (`refused_object`) has to be corrected. Any other failure keeps its Windows
// code.
inline MaintenanceFailure DescribeMaintenanceFailure(std::wstring_view stage, DWORD error,
                                                     bool refused_object = false) {
  if (error == ERROR_BUSY && (stage == L"runtime_mutex" || stage == L"wireguard_state"))
    return {l10n::Message::Native11, false};
  if (stage == L"target_security")
    return {refused_object ? l10n::Message::Native16 : l10n::Message::Native6, false};
  if (stage == L"filtering_engine") return {l10n::Message::Native15, true};
  return {l10n::Message::Native10, true};
}
}  // namespace fuzevpn::installer

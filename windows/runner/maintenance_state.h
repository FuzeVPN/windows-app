// SPDX-License-Identifier: MPL-2.0
#ifndef RUNNER_MAINTENANCE_STATE_H_
#define RUNNER_MAINTENANCE_STATE_H_

#include <windows.h>
#include <string>

namespace fuzevpn_maintenance {
// Read errors are blocking. The gate is machine-wide and only writable by
// administrators/SYSTEM; a failed installer cannot accidentally reopen VPNs.
bool IsBlocked();
// The gate also stays closed after an interrupted installation, and only the
// next one reopens it. This tells whether Windows Installer is really working
// now. A state that cannot be read counts as working.
bool InstallerRunning();
// The persistent gate can outlive a crashed installer. The UI observes the
// transaction for its own directory, independently of the runtime's gate.
class UiMaintenance {
 public:
  bool ShouldExit(const std::wstring& executable) noexcept;
 private:
  std::wstring previous_;
  bool initialized_ = false;
};
inline std::wstring ExitEvent(const std::wstring& transaction) {
  return L"Global\\FuzeVPN-MaintenanceExit-" + transaction;
}
// `rejected` receives the object of the folder that is not protected, when the
// "target_security" stage fails because of one.
bool BeginInstallerMaintenance(const std::wstring& transaction,
                               const std::wstring& installation_directory,
                               DWORD* error, bool uninstalling = false,
                               std::wstring* rejected = nullptr);
// Same-thread diagnostic only; fixed literals contain no transaction/path data.
const wchar_t* LastInstallerMaintenanceStage();
bool EndInstallerMaintenance(const std::wstring& transaction,
                             bool restart_service, DWORD* error,
                             bool* restart_attempted = nullptr);
constexpr wchar_t kServiceName[] = L"FuzeVPNService";
}  // namespace fuzevpn_maintenance
#endif

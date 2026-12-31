#include "flutter_window.h"

#include <winsock2.h>
#include <ws2tcpip.h>
#include <iphlpapi.h>
#include <bcrypt.h>
#include <netlistmgr.h>
#include <shellapi.h>
#include <shobjidl.h>
#include <wrl/client.h>

#include <algorithm>
#include <chrono>
#include <optional>
#include <string>
#include <thread>
#include <vector>

#include <flutter/method_channel.h>
#include <flutter/method_result_functions.h>
#include <flutter/standard_method_codec.h>

#include "flutter/generated_plugin_registrant.h"
#include "openvpn_tunnel.h"
#include "privileged_broker.h"
#include "secure_store_channel.h"
#include "diagnostics_snapshot.h"
#include "diagnostics_local.h"
#include "distribution_mode.h"
#include "modal_loops.h"
#include "portable_update.h"
#include "single_instance.h"
#include "split_tunnel_apps.h"
#include "split_tunnel_driver_package.h"
#include "startup_command.h"
#include "utils.h"
#include "window_close_policy.h"
#include "wireguard_tunnel.h"

namespace {

constexpr UINT kConnectivityRestoredMessage = WM_APP + 41;
constexpr UINT kBackgroundAnswerMessage = WM_APP + 46;
constexpr UINT_PTR kMaintenanceTimer = 0x4655;
constexpr size_t kMaximumShutdownReasonLength = 256;

std::wstring ExecutablePath() {
  std::vector<wchar_t> buffer(32768);
  const DWORD length = GetModuleFileNameW(
      nullptr, buffer.data(), static_cast<DWORD>(buffer.size()));
  if (length == 0 || length >= buffer.size()) return {};
  return std::wstring(buffer.data(), length);
}

bool IsProcessElevated() {
  HANDLE token = nullptr;
  if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token)) return false;
  TOKEN_ELEVATION elevation{};
  DWORD size = 0;
  const bool elevated = GetTokenInformation(token, TokenElevation, &elevation,
                                            sizeof(elevation), &size) &&
                        elevation.TokenIsElevated != 0;
  CloseHandle(token);
  return elevated;
}

std::string ApplicationVersion() {
#ifdef FLUTTER_VERSION
  std::string version = FLUTTER_VERSION;
#else
  std::string version;
#endif
  const auto build_separator = version.find('+');
  if (build_separator != std::string::npos) {
    version.erase(build_separator);
  }
  return version;
}

std::string WindowsVersionLabel() {
  OSVERSIONINFOEXW version = {};
  version.dwOSVersionInfoSize = sizeof(version);
  using RtlGetVersion = LONG(WINAPI*)(OSVERSIONINFOEXW*);
  const HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
  const auto get_version = ntdll == nullptr
      ? nullptr
      : reinterpret_cast<RtlGetVersion>(
            GetProcAddress(ntdll, "RtlGetVersion"));
  if (get_version != nullptr && get_version(&version) == 0 &&
      version.dwMajorVersion == 10) {
    return version.dwBuildNumber >= 22000 ? "Windows 11" : "Windows 10";
  }
  return "Windows";
}

std::string DeviceName() {
  const auto version = ApplicationVersion();
  return (version.empty() ? std::string("FuzeVPN") : "FuzeVPN " + version) +
         " -- " + WindowsVersionLabel();
}

// Ignore the VPN's routes, including after a tunnel has just come up. A
// different preferred adapter per address family or a tie makes the physical
// network ambiguous. In that case the caller starts with direct WireGuard.
std::optional<GUID> PhysicalAdapter() {
  PMIB_IPFORWARD_TABLE2 routes = nullptr;
  if (GetIpForwardTable2(AF_UNSPEC, &routes) != NO_ERROR || !routes) return {};
  struct Choice {
    ULONG64 metric = MAXULONGLONG;
    GUID adapter{};
    bool tied = false;
  } v4, v6;
  for (ULONG i = 0; i < routes->NumEntries; ++i) {
    const auto& route = routes->Table[i];
    if (route.DestinationPrefix.PrefixLength != 0 || !route.ValidLifetime ||
        route.Loopback) continue;
    MIB_IF_ROW2 adapter{};
    adapter.InterfaceLuid = route.InterfaceLuid;
    if (GetIfEntry2(&adapter) != NO_ERROR || adapter.OperStatus != IfOperStatusUp ||
        (adapter.Type != IF_TYPE_IEEE80211 && adapter.Type != IF_TYPE_WWANPP &&
         adapter.Type != IF_TYPE_WWANPP2 &&
         !(adapter.Type == IF_TYPE_ETHERNET_CSMACD &&
           adapter.InterfaceAndOperStatusFlags.HardwareInterface))) continue;
    MIB_IPINTERFACE_ROW ip{};
    InitializeIpInterfaceEntry(&ip);
    ip.Family = route.DestinationPrefix.Prefix.si_family;
    ip.InterfaceLuid = route.InterfaceLuid;
    if (GetIpInterfaceEntry(&ip) != NO_ERROR || !ip.Connected) continue;
    const auto metric = static_cast<ULONG64>(route.Metric) + ip.Metric;
    auto& best = ip.Family == AF_INET ? v4 : v6;
    if (metric < best.metric) {
      best = {metric, adapter.InterfaceGuid, false};
    } else if (metric == best.metric && best.adapter != adapter.InterfaceGuid) {
      best.tied = true;
    }
  }
  FreeMibTable(routes);
  if (v4.tied || v6.tied || (v4.adapter != GUID{} && v6.adapter != GUID{} &&
                            v4.adapter != v6.adapter)) return {};
  if (v4.adapter != GUID{}) return v4.adapter;
  if (v6.adapter != GUID{}) return v6.adapter;
  return {};
}

// Use Windows' per-network profile, which changes when a Wi-Fi adapter
// joins another network. No network names or hardware addresses are read.
std::optional<std::string> PhysicalNetworkId() {
  using Microsoft::WRL::ComPtr;
  const auto adapter = PhysicalAdapter();
  if (!adapter) return {};
  ComPtr<INetworkListManager> manager;
  ComPtr<IEnumNetworkConnections> connections;
  if (FAILED(CoCreateInstance(__uuidof(NetworkListManager), nullptr, CLSCTX_ALL,
                              IID_PPV_ARGS(&manager))) ||
      FAILED(manager->GetNetworkConnections(&connections)) || !connections) return {};
  GUID id{};
  for (;;) {
    ComPtr<INetworkConnection> connection;
    ULONG count = 0;
    const HRESULT next = connections->Next(1, &connection, &count);
    if (next == S_FALSE) break;
    if (next != S_OK || !count || !connection) return {};
    GUID candidate{};
    VARIANT_BOOL connected = VARIANT_FALSE;
    if (FAILED(connection->GetAdapterId(&candidate)) || candidate != *adapter ||
        FAILED(connection->get_IsConnected(&connected)) || !connected) continue;
    ComPtr<INetwork> network;
    GUID profile{};
    if (FAILED(connection->GetNetwork(&network)) || !network ||
        FAILED(network->GetNetworkId(&profile)) || profile == GUID{} ||
        (id != GUID{} && id != profile)) return {};
    id = profile;
  }
  BYTE digest[32]{};
  if (id == GUID{} ||
      BCryptHash(BCRYPT_SHA256_ALG_HANDLE, nullptr, 0,
                 reinterpret_cast<PUCHAR>(&id), sizeof(id), digest, sizeof(digest)) < 0) return {};
  constexpr char hex[] = "0123456789abcdef";
  std::string key;
  key.reserve(64);
  for (const BYTE byte : digest) {
    key += hex[byte >> 4];
    key += hex[byte & 15];
  }
  return key;
}

bool IsLaunchAtStartupEnabled() {
  wchar_t stored[32768] = {};
  DWORD size = sizeof(stored);
  const LSTATUS status = RegGetValueW(
      HKEY_CURRENT_USER, fuzevpn_startup::kRegistryPath, fuzevpn_startup::kValueName,
      RRF_RT_REG_SZ | RRF_NOEXPAND, nullptr, stored, &size);
  return status == ERROR_SUCCESS &&
      fuzevpn_startup::Matches(fuzevpn_startup::Command(ExecutablePath()), stored, size);
}

// Sign-in starts another copy of FuzeVPN, which then stands in for this one:
// a single copy runs at a time.
bool IsOtherCopyLaunchedAtStartup() {
  const auto other = fuzevpn_startup::OtherCopy(
      HKEY_CURRENT_USER, fuzevpn_startup::Command(ExecutablePath()), RegGetValueW);
  if (other.empty() || fuzevpn_startup::BlockedByWindows(HKEY_CURRENT_USER, RegGetValueW)) return false;
  // A deleted copy starts nothing. A network folder is not asked: it can take
  // long to answer.
  wchar_t root[] = L"?:\\";
  root[0] = other[0];
  return other[1] != L':' || GetDriveTypeW(root) == DRIVE_REMOTE ||
      GetFileAttributesW(other.c_str()) != INVALID_FILE_ATTRIBUTES;
}

bool SetLaunchAtStartupEnabled(bool enabled) {
  const auto command = fuzevpn_startup::Command(ExecutablePath());
  if (command.empty()) return false;
  if (!enabled) return fuzevpn_startup::Remove(HKEY_CURRENT_USER, command) == ERROR_SUCCESS;
  HKEY key = nullptr;
  const LSTATUS open_status = RegCreateKeyExW(
      HKEY_CURRENT_USER, fuzevpn_startup::kRegistryPath, 0, nullptr, 0,
      KEY_SET_VALUE, nullptr, &key, nullptr);
  if (open_status != ERROR_SUCCESS) return false;
  const LSTATUS update_status = RegSetValueExW(
      key, fuzevpn_startup::kValueName, 0, REG_SZ,
      reinterpret_cast<const BYTE*>(command.c_str()),
      static_cast<DWORD>((command.size() + 1) * sizeof(wchar_t)));
  RegCloseKey(key);
  return update_status == ERROR_SUCCESS;
}

std::wstring Utf16FromUtf8(const std::string& value) {
  if (value.empty() || value.size() > 1024) return {};
  const int length = MultiByteToWideChar(
      CP_UTF8, MB_ERR_INVALID_CHARS, value.data(),
      static_cast<int>(value.size()), nullptr, 0);
  if (length <= 0) return {};
  std::wstring result(length, L'\0');
  if (MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, value.data(),
                          static_cast<int>(value.size()), result.data(),
                          length) != length) {
    return {};
  }
  return result;
}

const std::string* StringArgument(const flutter::EncodableValue* arguments,
                                  const char* key) {
  if (arguments == nullptr) return nullptr;
  const auto* map = std::get_if<flutter::EncodableMap>(arguments);
  if (map == nullptr) return nullptr;
  const auto found = map->find(flutter::EncodableValue(key));
  return found == map->end() ? nullptr : std::get_if<std::string>(&found->second);
}

const bool* BoolArgument(const flutter::EncodableValue* arguments,
                         const char* key) {
  if (arguments == nullptr) return nullptr;
  const auto* map = std::get_if<flutter::EncodableMap>(arguments);
  if (map == nullptr) return nullptr;
  const auto found = map->find(flutter::EncodableValue(key));
  return found == map->end() ? nullptr : std::get_if<bool>(&found->second);
}

// Excluded applications (split tunnelling, exclusion mode). The picker and
// the availability check run in the UI as the signed-in user; the service
// validates the list again and resolves it (split_tunnel_driver.cpp).
enum class PickedApplication { cancelled, selected, invalid, forbidden, failed };

PickedApplication PickSplitTunnelApplication(HWND owner, const std::wstring& title,
                                             std::wstring* path) {
  Microsoft::WRL::ComPtr<IFileOpenDialog> dialog;
  if (FAILED(CoCreateInstance(CLSID_FileOpenDialog, nullptr, CLSCTX_INPROC_SERVER,
                              IID_PPV_ARGS(&dialog))))
    return PickedApplication::failed;
  FILEOPENDIALOGOPTIONS options = 0;
  dialog->GetOptions(&options);
  dialog->SetOptions(options | FOS_FORCEFILESYSTEM | FOS_FILEMUSTEXIST | FOS_PATHMUSTEXIST |
                     FOS_NOCHANGEDIR | FOS_DONTADDTORECENT);
  static const COMDLG_FILTERSPEC kFilter[] = {{L"*.exe", L"*.exe"}};
  dialog->SetFileTypes(1, kFilter);
  dialog->SetDefaultExtension(L"exe");
  if (!title.empty()) dialog->SetTitle(title.c_str());
  const HRESULT shown = dialog->Show(owner);
  if (shown == HRESULT_FROM_WIN32(ERROR_CANCELLED)) return PickedApplication::cancelled;
  if (FAILED(shown)) return PickedApplication::failed;
  Microsoft::WRL::ComPtr<IShellItem> item;
  PWSTR selected = nullptr;
  if (FAILED(dialog->GetResult(&item)) || FAILED(item->GetDisplayName(SIGDN_FILESYSPATH, &selected)) ||
      !selected)
    return PickedApplication::failed;
  *path = selected;
  CoTaskMemFree(selected);
  if (!fuzevpn::IsCanonicalSplitTunnelAppPath(*path)) return PickedApplication::invalid;
  if (fuzevpn::IsForbiddenSplitTunnelApp(*path)) return PickedApplication::forbidden;
  // FuzeVPN's own files never leave the tunnel.
  auto directory = ExecutablePath();
  const auto separator = directory.find_last_of(L'\\');
  directory = separator == std::wstring::npos ? std::wstring() : directory.substr(0, separator + 1);
  if (!directory.empty() && path->size() > directory.size() &&
      fuzevpn::SameSplitTunnelAppPath(std::wstring_view(*path).substr(0, directory.size()), directory))
    return PickedApplication::forbidden;
  return PickedApplication::selected;
}

flutter::EncodableValue SplitTunnelAppsAvailability() {
  namespace package = fuzevpn::split_tunnel_package;
  auto directory = ExecutablePath();
  const auto separator = directory.find_last_of(L'\\');
  directory = separator == std::wstring::npos ? std::wstring() : directory.substr(0, separator);
  const bool portable = fuzevpn_distribution::CurrentMode() != fuzevpn_distribution::Mode::installed;
  const auto facts = package::ObserveAvailability(directory, portable);
  const auto availability = package::Classify(facts);
  flutter::EncodableList products;
  if (availability == package::Availability::conflict) {
    const auto installed = package::InstalledProducts();
    std::vector<std::wstring> labels;
    for (const auto& conflict : facts.conflicts) {
      const auto label = package::ConflictLabel(conflict, installed);
      if (!label.empty() && std::find(labels.begin(), labels.end(), label) == labels.end())
        labels.push_back(label);
    }
    for (const auto& label : labels) {
      const auto text = Utf8FromUtf16(label.c_str());
      if (!text.empty()) products.emplace_back(text);
    }
  }
  return flutter::EncodableValue(flutter::EncodableMap{
      {flutter::EncodableValue("status"),
       flutter::EncodableValue(std::string(package::AvailabilityCode(availability)))},
      {flutter::EncodableValue("products"), flutter::EncodableValue(std::move(products))}});
}

void CALLBACK ConnectivityHintChanged(
    PVOID context, NL_NETWORK_CONNECTIVITY_HINT hint) {
  if (hint.ConnectivityLevel != NetworkConnectivityLevelHintInternetAccess &&
      hint.ConnectivityLevel !=
          NetworkConnectivityLevelHintConstrainedInternetAccess) {
    return;
  }
  auto* window = static_cast<FlutterWindow*>(context);
  if (window != nullptr && window->GetHandle() != nullptr) {
    PostMessageW(window->GetHandle(), kConnectivityRestoredMessage, 0, 0);
  }
}

void CancelConnectivityNotification(HANDLE notification) {
  const HMODULE library = GetModuleHandleW(L"iphlpapi.dll");
  if (library == nullptr) {
    return;
  }
  using CancelNotification = NETIO_STATUS(WINAPI*)(HANDLE);
  const auto cancel = reinterpret_cast<CancelNotification>(
      GetProcAddress(library, "CancelMibChangeNotify2"));
  if (cancel != nullptr) {
    cancel(notification);
  }
}

void CALLBACK IpInterfaceChanged(PVOID context, PMIB_IPINTERFACE_ROW row,
                                 MIB_NOTIFICATION_TYPE type) {
  if (row == nullptr || type == MibDeleteInstance) return;
  MIB_IPINTERFACE_ROW current = {};
  InitializeIpInterfaceEntry(&current);
  current.Family = row->Family;
  current.InterfaceLuid = row->InterfaceLuid;
  current.InterfaceIndex = row->InterfaceIndex;
  if (GetIpInterfaceEntry(&current) != NO_ERROR || !current.Connected) return;
  auto* window = static_cast<FlutterWindow*>(context);
  if (window != nullptr && window->GetHandle() != nullptr) {
    PostMessageW(window->GetHandle(), kConnectivityRestoredMessage, 0, 0);
  }
}

// A PC with modern standby (S0) has no classic sleep. Its applications are
// suspended while the screen is off, and only those that register learn of it.
HPOWERNOTIFY RegisterStandbyNotification(HWND window) {
  const HMODULE library =
      LoadLibraryExW(L"powrprof.dll", nullptr, LOAD_LIBRARY_SEARCH_SYSTEM32);
  if (library == nullptr) return nullptr;
  using PowerCapabilities = BOOLEAN(WINAPI*)(PSYSTEM_POWER_CAPABILITIES);
  const auto capabilities = reinterpret_cast<PowerCapabilities>(
      GetProcAddress(library, "GetPwrCapabilities"));
  SYSTEM_POWER_CAPABILITIES power{};
  const bool modern_standby =
      capabilities != nullptr && capabilities(&power) && power.AoAc;
  FreeLibrary(library);
  return modern_standby ? RegisterSuspendResumeNotification(
                              window, DEVICE_NOTIFY_WINDOW_HANDLE)
                        : nullptr;
}

HANDLE RegisterConnectivityNotification(FlutterWindow* window) {
  HANDLE notification = nullptr;
  // This export was introduced in Windows 10 2004. Do not add it to the
  // executable import table: older Windows 10 releases must still load.
  using NotifyHint = NETIO_STATUS(WINAPI*)(
      PNETWORK_CONNECTIVITY_HINT_CHANGE_CALLBACK, PVOID, BOOLEAN, PHANDLE);
  const HMODULE library = GetModuleHandleW(L"iphlpapi.dll");
  const auto notify_hint = library == nullptr ? nullptr :
      reinterpret_cast<NotifyHint>(
          GetProcAddress(library, "NotifyNetworkConnectivityHintChange"));
  if (notify_hint != nullptr &&
      notify_hint(ConnectivityHintChanged, window, FALSE, &notification) ==
          NO_ERROR) {
    return notification;
  }
  notification = nullptr;
  if (NotifyIpInterfaceChange(AF_UNSPEC, IpInterfaceChanged, window, FALSE,
                             &notification) != NO_ERROR) {
    return nullptr;
  }
  return notification;
}

void AnswerSplitTunnelPicker(HWND window, const flutter::EncodableValue* arguments,
                             flutter::MethodResult<flutter::EncodableValue>* result) {
  // Null when cancelled; otherwise the chosen executable's path.
  const auto* title_value = StringArgument(arguments, "title");
  const auto title = title_value == nullptr ? std::wstring() : Utf16FromUtf8(*title_value);
  std::wstring path;
  switch (PickSplitTunnelApplication(window, title, &path)) {
    case PickedApplication::cancelled:
      result->Success();
      break;
    case PickedApplication::selected:
      result->Success(flutter::EncodableValue(Utf8FromUtf16(path.c_str())));
      break;
    case PickedApplication::invalid:
      result->Error("split_tunnel_app_invalid");
      break;
    case PickedApplication::forbidden:
      result->Error("split_tunnel_app_forbidden");
      break;
    case PickedApplication::failed:
      result->Error("split_tunnel_app_picker_failed");
      break;
  }
}

void ShowTrayNotification(HWND window, const flutter::EncodableValue* arguments,
                          flutter::MethodResult<flutter::EncodableValue>* result) {
  const auto* title_value = StringArgument(arguments, "title");
  const auto* message_value = StringArgument(arguments, "message");
  if (title_value == nullptr || message_value == nullptr) {
    result->Error("invalid_argument");
    return;
  }
  const auto title = Utf16FromUtf8(*title_value);
  const auto message = Utf16FromUtf8(*message_value);
  if (title.empty() || message.empty()) {
    result->Error("invalid_argument");
    return;
  }
  NOTIFYICONDATAW notification = {};
  notification.cbSize = sizeof(notification);
  notification.hWnd = window;
  notification.uID = 1;
  notification.uFlags = NIF_INFO;
  notification.dwInfoFlags = NIIF_INFO | NIIF_RESPECT_QUIET_TIME;
  wcsncpy_s(notification.szInfoTitle, title.c_str(), _TRUNCATE);
  wcsncpy_s(notification.szInfo, message.c_str(), _TRUNCATE);
  result->Success(flutter::EncodableValue(
      Shell_NotifyIconW(NIM_MODIFY, &notification) == TRUE));
}

// Answers the calls that need no window. False for any other one.
bool AnswerApplicationCall(const flutter::MethodCall<flutter::EncodableValue>& call,
                           flutter::MethodResult<flutter::EncodableValue>* result) {
  if (call.method_name() == "isLaunchAtStartupEnabled") {
    result->Success(flutter::EncodableValue(IsLaunchAtStartupEnabled()));
    return true;
  }
  if (call.method_name() == "isLaunchAtStartupBlocked") {
    result->Success(flutter::EncodableValue(IsLaunchAtStartupEnabled() &&
        fuzevpn_startup::BlockedByWindows(HKEY_CURRENT_USER, RegGetValueW)));
    return true;
  }
  if (call.method_name() == "isOtherCopyLaunchedAtStartup") {
    result->Success(flutter::EncodableValue(IsOtherCopyLaunchedAtStartup()));
    return true;
  }
  if (call.method_name() == "setLaunchAtStartup") {
    const bool* enabled = BoolArgument(call.arguments(), "enabled");
    if (enabled == nullptr) {
      result->Error("invalid_argument");
    } else if (!SetLaunchAtStartupEnabled(*enabled)) {
      result->Error("startup_update_failed");
    } else {
      result->Success();
    }
    return true;
  }
  if (call.method_name() == "getDeviceName") {
    result->Success(flutter::EncodableValue(DeviceName()));
    return true;
  }
  if (call.method_name() == "physicalNetworkId") {
    const auto id = PhysicalNetworkId();
    if (id) result->Success(flutter::EncodableValue(*id));
    else result->Success();
    return true;
  }
  return false;
}

}  // namespace

FlutterWindow::FlutterWindow(const flutter::DartProject& project)
    : project_(project) {}

FlutterWindow::~FlutterWindow() {}

bool FlutterWindow::OnCreate() {
  if (!Win32Window::OnCreate()) {
    return false;
  }

  // MSI registration may be temporarily unavailable while files are being
  // replaced. Match the installer transaction's executable path directly.
  maintenance_image_ = ExecutablePath();
  exit_requested_ = maintenance_.ShouldExit(maintenance_image_);
  if (exit_requested_) return false;
  // Another launch, with normal rights, must be able to show this window.
  if (IsProcessElevated()) AllowFuzeVpnActivation(GetHandle());

  RECT frame = GetClientArea();

  // The size here must match the window dimensions to avoid unnecessary surface
  // creation / destruction in the startup path.
  flutter_controller_ = std::make_unique<flutter::FlutterViewController>(
      frame.right - frame.left, frame.bottom - frame.top, project_);
  // Ensure that basic setup of the controller was successful.
  if (!flutter_controller_->engine() || !flutter_controller_->view()) {
    return false;
  }
  if (!InitializePrivilegedCallDispatcher(GetHandle())) return false;
  RegisterPlugins(flutter_controller_->engine());
  RegisterSecureStoreChannel(flutter_controller_->engine());
  RegisterOpenVpnChannel(flutter_controller_->engine());
  RegisterWireGuardChannel(flutter_controller_->engine());
  RegisterDiagnosticsChannel(flutter_controller_->engine());
  RegisterWindowChannel();
  update_channel_ = std::make_unique<UpdateChannel>(flutter_controller_->engine(), GetHandle());
  diagnostics_store_channel_ = std::make_unique<DiagnosticsStoreChannel>(
      flutter_controller_->engine(), GetHandle());
  tls_trust_channel_ = std::make_unique<TlsTrustChannel>(
      flutter_controller_->engine(), GetHandle());
  connectivity_notification_ = RegisterConnectivityNotification(this);
  standby_notification_ = RegisterStandbyNotification(GetHandle());
  SetTimer(GetHandle(), kMaintenanceTimer, 1000, nullptr);
  SetChildContent(flutter_controller_->view()->GetNativeWindow());

  const bool started_minimized = FuzeVpnStartedMinimized(GetCommandLineArguments());
  flutter_controller_->engine()->SetNextFrameCallback([this, started_minimized]() {
    if (!started_minimized || !tray_available_) this->Show();
    fuzevpn_portable_update::CompletePortableStart(GetCommandLineArguments(),
        std::filesystem::path(maintenance_image_).parent_path());
  });

  // Flutter can complete the first frame before the "show window" callback is
  // registered. The following call ensures a frame is pending to ensure the
  // window is shown. It is a no-op if the first frame hasn't completed yet.
  flutter_controller_->ForceRedraw();

  return true;
}

void FlutterWindow::RegisterWindowChannel() {
  window_channel_ =
      std::make_unique<flutter::MethodChannel<flutter::EncodableValue>>(
          flutter_controller_->engine()->messenger(), "fuzevpn/window",
          &flutter::StandardMethodCodec::GetInstance());
  window_channel_->SetMethodCallHandler([this](const auto& call, auto result) {
    if (AnswerApplicationCall(call, result.get())) return;
    HWND window = GetHandle();
    if (window == nullptr) {
      result->Error("window_unavailable");
      return;
    }
    HandleWindowCall(window, call, std::move(result));
  });
}

void FlutterWindow::HandleWindowCall(
    HWND window, const flutter::MethodCall<flutter::EncodableValue>& call,
    std::unique_ptr<flutter::MethodResult<flutter::EncodableValue>> result) {
  if (call.method_name() == "show") {
    ActivateFuzeVpnWindow(window);
    result->Success();
    return;
  }
  if (call.method_name() == "setTheme") {
    const auto* theme = StringArgument(call.arguments(), "theme");
    if (theme == nullptr) {
      result->Error("invalid_argument");
      return;
    }
    SetFrameTheme(*theme == "dark"    ? FrameTheme::dark
                  : *theme == "light" ? FrameTheme::light
                                      : FrameTheme::system);
    result->Success();
    return;
  }
  if (call.method_name() == "splitTunnelAppsAvailability") {
    // Reads every driver service of the PC.
    AnswerInBackground(SplitTunnelAppsAvailability, std::move(result));
    return;
  }
  if (call.method_name() == "pickSplitTunnelApplication") {
    AnswerSplitTunnelPicker(window, call.arguments(), result.get());
    return;
  }
  if (call.method_name() == "releaseRuntimeAsAdministrator") {
    // Shared-PC recovery: a UAC prompt parented to this window
    // relaunches the signed UI elevated; only the service decides whether
    // the other account's runtime is released. Answered asynchronously.
    RequestElevatedRuntimeRelease(std::move(result));
    return;
  }
  if (call.method_name() == "quit") {
    if (PostMessage(window, WM_APP + 98, 0, 0)) result->Success();
    else result->Error("window_unavailable");
    return;
  }
  if (call.method_name() == "setTrayAvailable") {
    const bool* available = BoolArgument(call.arguments(), "available");
    if (available == nullptr) {
      result->Error("invalid_argument");
      return;
    }
    tray_available_ = *available;
    if (!tray_available_) ActivateFuzeVpnWindow(window);
    result->Success();
    return;
  }
  if (call.method_name() == "beginSessionEndCleanup") {
    BeginSessionEndCleanup(window, call.arguments(), result.get());
    return;
  }
  if (call.method_name() == "endSessionEndCleanup") {
    if (session_end_.running()) ShutdownBlockReasonDestroy(window);
    session_end_.SetRunning(false);
    result->Success();
    return;
  }
  if (call.method_name() == "showNotification") {
    ShowTrayNotification(window, call.arguments(), result.get());
    return;
  }
  result->NotImplemented();
}

void FlutterWindow::BeginSessionEndCleanup(HWND window,
                                           const flutter::EncodableValue* arguments,
                                           flutter::MethodResult<flutter::EncodableValue>* result) {
  // Dart stops the VPN before the session ends; Windows shows why it
  // waits. The reason is localized by Dart.
  const auto* reason_value = StringArgument(arguments, "reason");
  auto reason =
      reason_value == nullptr ? std::wstring() : Utf16FromUtf8(*reason_value);
  if (reason.empty()) {
    result->Error("invalid_argument");
    return;
  }
  if (reason.size() > kMaximumShutdownReasonLength) {
    reason.resize(kMaximumShutdownReasonLength);
  }
  session_end_.SetRunning(true);
  ShutdownBlockReasonCreate(window, reason.c_str());
  result->Success();
}

void FlutterWindow::AnswerInBackground(
    flutter::EncodableValue (*compute)(),
    std::unique_ptr<flutter::MethodResult<flutter::EncodableValue>> result) {
  std::packaged_task<flutter::EncodableValue()> task(compute);
  background_answers_.push_back({task.get_future(), std::move(result)});
  std::thread([task = std::move(task), window = GetHandle()]() mutable {
    task();
    PostMessageW(window, kBackgroundAnswerMessage, 0, 0);
  }).detach();
}

void FlutterWindow::SendBackgroundAnswers() {
  for (auto answer = background_answers_.begin(); answer != background_answers_.end();) {
    if (answer->value.wait_for(std::chrono::seconds(0)) != std::future_status::ready) {
      ++answer;
      continue;
    }
    answer->result->Success(answer->value.get());
    answer = background_answers_.erase(answer);
  }
}

void FlutterWindow::NotifyDart(const char* method) {
  if (window_channel_ == nullptr) {
    return;
  }
  window_channel_->InvokeMethod(
      method, std::make_unique<flutter::EncodableValue>());
}

void FlutterWindow::RequestExit() {
  exit_requested_ = true;
  fuzevpn_window::EndModalLoops();
  // The main loop only looks at the request after a message.
  PostMessageW(GetHandle(), WM_NULL, 0, 0);
}

void FlutterWindow::DestroyIfRequested() {
  if (exit_requested_ && GetHandle() != nullptr) DestroyWindow(GetHandle());
}

bool FlutterWindow::BeginSessionEnd() {
  const unsigned event = session_end_.Begin();
  if (event == 0) return false;
  if (window_channel_ == nullptr) {
    session_end_.Answer(event);
    return true;
  }
  // Dart answers once it has decided, and has called beginSessionEndCleanup
  // first when a cleanup runs. Any answer, an error included, ends the wait.
  auto acknowledge = [this, event](const flutter::EncodableValue*) {
    session_end_.Answer(event);
  };
  window_channel_->InvokeMethod(
      "sessionEnding", std::make_unique<flutter::EncodableValue>(),
      std::make_unique<flutter::MethodResultFunctions<flutter::EncodableValue>>(
          acknowledge,
          [this, event](const std::string&, const std::string&,
                        const flutter::EncodableValue*) {
            session_end_.Answer(event);
          },
          [this, event]() { session_end_.Answer(event); }));
  return true;
}

void FlutterWindow::WaitForSessionEndCleanup() {
  // The process may end as soon as WM_ENDSESSION returns: pump this thread's
  // messages, which run Flutter's tasks and channel replies, until Dart's
  // cleanup is over or its deadline passes.
  bool quit_posted = false;
  int quit_code = 0;
  const ULONGLONG started = GetTickCount64();
  while (session_end_.MustWait(GetTickCount64() - started)) {
    MsgWaitForMultipleObjects(0, nullptr, FALSE, 50, QS_ALLINPUT);
    MSG message;
    while (PeekMessageW(&message, nullptr, 0, 0, PM_REMOVE)) {
      if (message.message == WM_QUIT) {
        quit_posted = true;
        quit_code = static_cast<int>(message.wParam);
        continue;
      }
      TranslateMessage(&message);
      DispatchMessageW(&message);
    }
  }
  if (session_end_.running() && GetHandle() != nullptr) {
    ShutdownBlockReasonDestroy(GetHandle());
  }
  session_end_.End();
  if (quit_posted) PostQuitMessage(quit_code);
}

void FlutterWindow::OnDestroy() {
  // What follows can wait for a request in progress. After a failed start the
  // window still exists here; WM_DESTROY marks it otherwise.
  MarkFuzeVpnWindowClosing(GetHandle());
  fuzevpn_diagnostics::ShutdownLocalDiagnostics();
  // A thread still at work completes a future that nobody reads any more.
  for (const auto& answer : background_answers_) answer.result->Error("window_unavailable");
  background_answers_.clear();
  tls_trust_channel_.reset();
  diagnostics_store_channel_.reset();
  update_channel_.reset();
  ShutdownPrivilegedCallDispatcher();
  if (connectivity_notification_ != nullptr) {
    CancelConnectivityNotification(connectivity_notification_);
    connectivity_notification_ = nullptr;
  }
  if (standby_notification_ != nullptr) {
    UnregisterSuspendResumeNotification(standby_notification_);
    standby_notification_ = nullptr;
  }
  window_channel_ = nullptr;
  if (flutter_controller_) {
    flutter_controller_ = nullptr;
  }

  Win32Window::OnDestroy();
}

LRESULT
FlutterWindow::MessageHandler(HWND hwnd, UINT const message,
                              WPARAM const wparam,
                              LPARAM const lparam) noexcept {
  if (message == FuzeVpnSingleInstanceMessage()) {
    ActivateFuzeVpnWindow(hwnd);
    return 0;
  }

  // Give Flutter, including plugins, an opportunity to handle window messages.
  if (flutter_controller_) {
    std::optional<LRESULT> result =
        flutter_controller_->HandleTopLevelWindowProc(hwnd, message, wparam,
                                                      lparam);
    if (result) {
      return *result;
    }
  }

  switch (message) {
    case WM_APP + 98:
      RequestExit();
      return 0;
    case WM_QUERYENDSESSION:
      // Refused, or the installer would wait for an exit that never comes.
      if (fuzevpn_window::IsInstallerCloseRequest(
              lparam, GetSystemMetrics(SM_SHUTTINGDOWN) != 0)) {
        return FALSE;
      }
      // Otherwise never vetoed, and nothing irreversible here: the session may
      // still be cancelled (by the user or another application), and a portable
      // copy must not lift its protection for a shutdown that does not happen.
      // The clean shutdown starts only on WM_ENDSESSION(TRUE).
      return TRUE;
    case WM_ENDSESSION:
      // Another application cancelled the end of the session.
      if (wparam == FALSE) return 0;
      if (BeginSessionEnd()) WaitForSessionEndCleanup();
      // Windows expects this process to leave, although the session goes on.
      if ((lparam & ENDSESSION_CLOSEAPP) != 0) RequestExit();
      return 0;
    case WM_TIMER:
      if (wparam == kMaintenanceTimer) {
        // Asked again every second: one dialog can hide another.
        if (exit_requested_ || maintenance_.ShouldExit(maintenance_image_))
          RequestExit();
        return 0;
      }
      break;
    case kPrivilegedCallCompletedMessage:
      ProcessPrivilegedCallCompletions();
      return 0;
    case kUpdateCompletedMessage:
      if (update_channel_) update_channel_->ProcessCompletions();
      return 0;
    case kDiagnosticsStoreCompletedMessage:
      if (diagnostics_store_channel_) diagnostics_store_channel_->ProcessCompletions();
      return 0;
    case kTlsTrustCompletedMessage:
      if (tls_trust_channel_) tls_trust_channel_->ProcessCompletions();
      return 0;
    case kBackgroundAnswerMessage:
      SendBackgroundAnswers();
      return 0;
    case WM_CLOSE:
      if (fuzevpn_window::DecideClose(tray_available_) ==
          fuzevpn_window::CloseAction::hide_to_tray) {
        ShowWindow(hwnd, SW_HIDE);
      } else {
        // No tray icon: the window is the only way back in and the only place
        // left to quit from. Keep it and let Dart open its Quit dialog; the
        // close request itself still changes nothing in the VPN.
        ActivateFuzeVpnWindow(hwnd);
        NotifyDart("closeRequested");
      }
      return 0;
    case kConnectivityRestoredMessage:
      if (diagnostics_store_channel_) diagnostics_store_channel_->PurgeExpired();
      NotifyDart("networkAvailable");
      return 0;
    case WM_POWERBROADCAST:
      if (wparam == PBT_APMRESUMEAUTOMATIC ||
          wparam == PBT_APMRESUMESUSPEND ||
          wparam == PBT_APMRESUMECRITICAL) {
        if (diagnostics_store_channel_) diagnostics_store_channel_->PurgeExpired();
        // Modern standby starts each time the screen turns off, often without
        // breaking the tunnel: Dart checks it before anything else. After a
        // classic sleep, PBT_APMRESUMEAUTOMATIC comes with every wake-up, then
        // PBT_APMRESUMESUSPEND once a person is back, sometimes hours later: a
        // tunnel that still runs is then left alone.
        if (standby_notification_ != nullptr) {
          NotifyDart("standbyEnded");
        } else if (wparam == PBT_APMRESUMESUSPEND) {
          NotifyDart("userResumed");
        } else {
          NotifyDart("systemResumed");
        }
      }
      return TRUE;
    case WM_FONTCHANGE:
      flutter_controller_->engine()->ReloadSystemFonts();
      break;
  }

  return Win32Window::MessageHandler(hwnd, message, wparam, lparam);
}

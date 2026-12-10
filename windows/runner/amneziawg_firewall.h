// SPDX-License-Identifier: MPL-2.0
#ifndef RUNNER_AMNEZIAWG_FIREWALL_H_
#define RUNNER_AMNEZIAWG_FIREWALL_H_

#include <windows.h>

#include <objbase.h>
#include <oleauto.h>

#include <netfw.h>
#include <wrl/client.h>

#include <filesystem>

#pragma comment(lib, "ole32.lib")
#pragma comment(lib, "oleaut32.lib")

// The AmneziaWG engine binds its UDP socket on every address. When no rule
// of Windows Firewall names the program, Windows asks the user whether to
// allow inbound connections to it, in a dialog over the application. The
// tunnel only answers traffic it sent, so the rule this file adds blocks
// unsolicited inbound traffic, which is what the dialog does when the user
// dismisses it. The rule exists while the engine runs.
namespace fuzevpn_awg {

inline constexpr wchar_t kFirewallRule[] = L"FuzeVPN AmneziaWG";

namespace firewall_detail {

class Apartment final {
 public:
  Apartment() : result_(CoInitializeEx(nullptr, COINIT_MULTITHREADED)) {}
  ~Apartment() {
    if (SUCCEEDED(result_)) CoUninitialize();
  }
  Apartment(const Apartment&) = delete;
  Apartment& operator=(const Apartment&) = delete;
  // A thread that already chose the other model can still call the firewall.
  bool Usable() const { return SUCCEEDED(result_) || result_ == RPC_E_CHANGED_MODE; }

 private:
  HRESULT result_;
};

class Text final {
 public:
  explicit Text(const wchar_t* value) : value_(SysAllocString(value)) {}
  ~Text() { SysFreeString(value_); }
  Text(const Text&) = delete;
  Text& operator=(const Text&) = delete;
  BSTR Get() const { return value_; }
  explicit operator bool() const { return value_ != nullptr; }

 private:
  BSTR value_;
};

inline bool OpenRules(Microsoft::WRL::ComPtr<INetFwRules>* rules) {
  Microsoft::WRL::ComPtr<INetFwPolicy2> policy;
  return SUCCEEDED(CoCreateInstance(__uuidof(NetFwPolicy2), nullptr, CLSCTX_INPROC_SERVER,
                                    IID_PPV_ARGS(&policy))) &&
      SUCCEEDED(policy->get_Rules(rules->ReleaseAndGetAddressOf()));
}

// Remove deletes one rule per call. A crash or a moved portable copy can
// leave an older rule of this name behind.
inline bool RemoveNamed(INetFwRules* rules, BSTR name) {
  for (int remaining = 8; remaining > 0; --remaining) {
    Microsoft::WRL::ComPtr<INetFwRule> existing;
    if (FAILED(rules->Item(name, &existing))) return true;
    if (FAILED(rules->Remove(name))) return false;
  }
  return false;
}

}  // namespace firewall_detail

inline bool RemoveInboundBlockRule() {
  firewall_detail::Apartment apartment;
  firewall_detail::Text name(kFirewallRule);
  Microsoft::WRL::ComPtr<INetFwRules> rules;
  return apartment.Usable() && name && firewall_detail::OpenRules(&rules) &&
      firewall_detail::RemoveNamed(rules.Get(), name.Get());
}

inline bool AddInboundBlockRule(const std::filesystem::path& executable) {
  firewall_detail::Apartment apartment;
  firewall_detail::Text name(kFirewallRule);
  firewall_detail::Text description(
      L"Blocks unsolicited inbound connections to the AmneziaWG tunnel engine of FuzeVPN.");
  firewall_detail::Text application(executable.c_str());
  Microsoft::WRL::ComPtr<INetFwRules> rules;
  Microsoft::WRL::ComPtr<INetFwRule> rule;
  return apartment.Usable() && name && description && application &&
      firewall_detail::OpenRules(&rules) &&
      firewall_detail::RemoveNamed(rules.Get(), name.Get()) &&
      SUCCEEDED(CoCreateInstance(__uuidof(NetFwRule), nullptr, CLSCTX_INPROC_SERVER,
                                 IID_PPV_ARGS(&rule))) &&
      SUCCEEDED(rule->put_Name(name.Get())) &&
      SUCCEEDED(rule->put_Description(description.Get())) &&
      SUCCEEDED(rule->put_ApplicationName(application.Get())) &&
      SUCCEEDED(rule->put_Direction(NET_FW_RULE_DIR_IN)) &&
      SUCCEEDED(rule->put_Action(NET_FW_ACTION_BLOCK)) &&
      SUCCEEDED(rule->put_Profiles(NET_FW_PROFILE2_ALL)) &&
      SUCCEEDED(rule->put_Enabled(VARIANT_TRUE)) &&
      SUCCEEDED(rules->Add(rule.Get()));
}

}  // namespace fuzevpn_awg
#endif  // RUNNER_AMNEZIAWG_FIREWALL_H_

// SPDX-License-Identifier: MPL-2.0
// In-memory replacement of openvpn/win/fuze_network_journal.hpp for
// network_filter_test. The production journal writes the registry; this one
// only satisfies split_tunnel_domains.cpp and touches nothing.
#ifndef TESTS_NETWORK_JOURNAL_STUB_H_
#define TESTS_NETWORK_JOURNAL_STUB_H_

#include <windows.h>
#include <iphlpapi.h>

#include <cstdint>
#include <string_view>

namespace openvpn::Win {
struct JournalOwner { DWORD pid = 0; std::uint64_t created = 0; };
enum class NrptProcessState { alive, orphaned, unavailable };
inline bool ParseJournalOwnerName(std::wstring_view, JournalOwner*) { return true; }
inline NrptProcessState ProbeJournalOwner(const JournalOwner&) { return NrptProcessState::alive; }
inline std::uint64_t ProcessCreationValue(HANDLE) { return 1; }
inline void JournalOwnedRoute(const MIB_IPFORWARD_ROW2&, bool) noexcept {}
inline void RecoverOrphanedRoutes() noexcept {}
}  // namespace openvpn::Win

#endif  // TESTS_NETWORK_JOURNAL_STUB_H_

// SPDX-License-Identifier: MPL-2.0
#ifndef RUNNER_OPENVPN_DCO_RECLAIM_H_
#define RUNNER_OPENVPN_DCO_RECLAIM_H_

// Owner probe of the OpenVPN 3 network journal (fuze_network_journal.hpp in
// the FuzeVPN overlay of OpenVPN 3 Core). openvpn_core_module.cpp defines
// FUZEVPN_OPENVPN_JOURNAL_OWNER_GONE(pid, created) as a call to
// OpenVpnJournalOwnerGone, so that ReclaimOrphanedDcoAdapter and
// RecoverOrphanedRoutes judge a journal owner exactly like an NRPT rule owner:
// a PID that Windows reused for a process this runtime cannot open is
// identified from the creation time in the kernel's process list, and the
// orphaned DCO adapter is still reclaimed. A live, matching or unprovable
// owner is never gone (fail closed). fuze_network_journal.hpp refuses to
// compile without the hook, so no build can fall back to the handle-only
// probe. Exercised by openvpn_safety, with a process it cannot open.

#include <cstdint>

#include "openvpn_nrpt_owner.h"

namespace fuzevpn {

inline bool OpenVpnJournalOwnerGone(unsigned long pid, std::uint64_t created) noexcept {
  try {
    NrptOwnerProber probe;
    return probe(static_cast<DWORD>(pid), created) == NrptOwnerState::orphaned;
  } catch (...) {
    return false;
  }
}

}  // namespace fuzevpn

#endif  // RUNNER_OPENVPN_DCO_RECLAIM_H_

// SPDX-License-Identifier: MPL-2.0
#ifndef RUNNER_CRASH_REPORTS_H_
#define RUNNER_CRASH_REPORTS_H_

#include <windows.h>
#include <werapi.h>

// After a crash, Windows can write part of the memory of the process to a
// report and, depending on the settings of the PC, send it to Microsoft. Keep
// the heap, where the session token and the VPN keys live, out of it. The
// stacks remain: this reduces what a report can reveal, it does not prevent
// the report.
inline void ExcludeHeapFromCrashReports() noexcept {
  DWORD flags = 0;
  if (FAILED(WerGetFlags(GetCurrentProcess(), &flags))) flags = 0;
  WerSetFlags(flags | WER_FAULT_REPORTING_FLAG_NOHEAP);
}

#endif  // RUNNER_CRASH_REPORTS_H_

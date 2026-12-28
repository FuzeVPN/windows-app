// SPDX-License-Identifier: MPL-2.0
// Reads back what Windows keeps for its reports about this test process. No
// crash is provoked and no report is created.
#include "crash_reports.h"

#include <iostream>

namespace {
DWORD Flags() {
  DWORD flags = 0;
  return SUCCEEDED(WerGetFlags(GetCurrentProcess(), &flags)) ? flags : 0;
}
}  // namespace

int main() {
  // The Go runtime of a tunnel and Windows itself can set other flags.
  if (FAILED(WerSetFlags(WER_FAULT_REPORTING_FLAG_QUEUE))) {
    std::cerr << "crash report flags unavailable\n";
    return 1;
  }
  ExcludeHeapFromCrashReports();
  if ((Flags() & WER_FAULT_REPORTING_FLAG_NOHEAP) == 0) {
    std::cerr << "AUDIT8516-327: a crash report may contain the session token and the VPN keys\n";
    return 1;
  }
  if ((Flags() & WER_FAULT_REPORTING_FLAG_QUEUE) == 0) {
    std::cerr << "AUDIT8516-327: the other crash report settings were lost\n";
    return 1;
  }
  std::cout << "PASS: the heap stays out of Windows crash reports\n";
  return 0;
}

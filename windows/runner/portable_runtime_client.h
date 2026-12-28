// SPDX-License-Identifier: MPL-2.0
#ifndef RUNNER_PORTABLE_RUNTIME_CLIENT_H_
#define RUNNER_PORTABLE_RUNTIME_CLIENT_H_
#include <windows.h>
#include <filesystem>

// Returns a retained QUERY_LIMITED_INFORMATION|SYNCHRONIZE handle to the
// protected engine, or nullptr. Never returns the short-lived helper handle.
// Writes a Win32 elevation error only when the shell fails to start the helper,
// or ERROR_REPARSE_POINT_ENCOUNTERED when it cannot run from this folder.
// Otherwise GetLastError tells what stopped it, the helper's own error included.
HANDLE LaunchPortableRuntime(HANDLE cancelled,
                             std::filesystem::path* engine_path,
                             DWORD* elevation_error);

namespace fuzevpn_portable {
// Waits for one overlapped operation on the pipe of the elevated helper, and
// transfers a whole buffer on it. When the process `helper` ended first, the
// last error is the one it ended with, never a cancellation nobody asked for.
bool WaitForHelper(HANDLE pipe, OVERLAPPED* io, HANDLE helper, HANDLE cancelled,
                   DWORD* transferred);
bool TransferWithHelper(HANDLE pipe, void* bytes, DWORD size, bool write,
                        HANDLE helper, HANDLE cancelled);
}  // namespace fuzevpn_portable
#endif

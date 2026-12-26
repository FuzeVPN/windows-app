// SPDX-License-Identifier: MPL-2.0
// The production download, against a simulated server and clock: no request
// leaves this process.
#include <windows.h>
#include <winhttp.h>
#include <algorithm>
#include <deque>
#include <fstream>
#include <iostream>
#include <iterator>
#include <stdexcept>
#include "update_download.h"

namespace {
void Check(bool value, const std::string& message) {
  if (!value) throw std::runtime_error(message);
}

// One answer of the server. `error` replaces the answer when `sent` is false,
// or ends its body after `bytes` when it is true.
struct Reply {
  bool sent = true;
  DWORD error = ERROR_SUCCESS;
  size_t bytes = SIZE_MAX;
  DWORD status = 0;  // 0: 200, or 206 for a range
};
struct Server {
  std::string content;
  std::deque<Reply> replies;
  bool ranges = true;
  // Requested offsets, -1 without a range.
  std::vector<long long> requests;
  Reply current;
  size_t position = 0;
  size_t limit = 0;
  ULONGLONG now = 1000000;
  ULONGLONG paused = 0;
  ULONGLONG read_ms = 1;
  std::atomic<bool> cancelled{false};
  bool cancel_on_failure = false;
  int handles = 0;
} server;

HINTERNET FakeHandle() { ++server.handles; return reinterpret_cast<HINTERNET>(static_cast<ULONG_PTR>(0x1000)); }
HINTERNET WINAPI FakeOpen(LPCWSTR, DWORD, LPCWSTR, LPCWSTR, DWORD) { return FakeHandle(); }
HINTERNET WINAPI FakeConnect(HINTERNET, LPCWSTR, INTERNET_PORT, DWORD) { return FakeHandle(); }
HINTERNET WINAPI FakeOpenRequest(HINTERNET, LPCWSTR, LPCWSTR, LPCWSTR, LPCWSTR, LPCWSTR*, DWORD) { return FakeHandle(); }
BOOL WINAPI FakeClose(HINTERNET) { --server.handles; return TRUE; }
BOOL WINAPI FakeTimeouts(HINTERNET, int, int, int, int) { return TRUE; }
BOOL WINAPI FakeOption(HINTERNET, DWORD, LPVOID, DWORD) { return TRUE; }
BOOL FakeFailure(DWORD error) {
  // The production receive timeout.
  if (error == ERROR_WINHTTP_TIMEOUT) server.now += 5000;
  if (server.cancel_on_failure) server.cancelled = true;
  SetLastError(error);
  return FALSE;
}
BOOL WINAPI FakeSend(HINTERNET, LPCWSTR headers, DWORD, LPVOID, DWORD, DWORD, DWORD_PTR) {
  long long offset = -1;
  const std::wstring text = headers ? headers : L"";
  const std::wstring prefix = L"Range: bytes=";
  if (!text.empty()) {
    Check(text.rfind(prefix, 0) == 0 && text.back() == L'-', "only an open range may be requested");
    offset = std::stoll(text.substr(prefix.size()));
  }
  server.requests.push_back(offset);
  server.current = {};
  if (!server.replies.empty()) { server.current = server.replies.front(); server.replies.pop_front(); }
  if (!server.current.sent) return FakeFailure(server.current.error);
  const bool partial = server.ranges && offset >= 0;
  if (server.current.status == 0) server.current.status = partial ? 206 : 200;
  server.position = partial ? static_cast<size_t>(offset) : 0;
  server.limit = server.current.bytes == SIZE_MAX ? server.content.size()
      : (std::min)(server.content.size(), server.position + server.current.bytes);
  return TRUE;
}
BOOL WINAPI FakeReceive(HINTERNET, LPVOID) { return TRUE; }
BOOL WINAPI FakeHeaders(HINTERNET, DWORD, LPCWSTR, LPVOID buffer, LPDWORD, LPDWORD) {
  *static_cast<DWORD*>(buffer) = server.current.status;
  return TRUE;
}
BOOL WINAPI FakeRead(HINTERNET, LPVOID buffer, DWORD size, LPDWORD read) {
  const size_t count = (std::min)({static_cast<size_t>(size), server.limit - server.position, size_t{1000}});
  if (count == 0 && server.current.error != ERROR_SUCCESS) return FakeFailure(server.current.error);
  std::copy_n(server.content.data() + server.position, count, static_cast<char*>(buffer));
  server.position += count;
  server.now += server.read_ms;
  *read = static_cast<DWORD>(count);
  return TRUE;
}
ULONGLONG WINAPI FakeNow() { return server.now; }
void WINAPI FakeSleep(DWORD milliseconds) { server.now += milliseconds; server.paused += milliseconds; }
}  // namespace

#define WinHttpOpen FakeOpen
#define WinHttpConnect FakeConnect
#define WinHttpOpenRequest FakeOpenRequest
#define WinHttpCloseHandle FakeClose
#define WinHttpSetTimeouts FakeTimeouts
#define WinHttpSetOption FakeOption
#define WinHttpSendRequest FakeSend
#define WinHttpReceiveResponse FakeReceive
#define WinHttpQueryHeaders FakeHeaders
#define WinHttpReadData FakeRead
#define GetTickCount64 FakeNow
#define Sleep FakeSleep
#include "../runner/update_download.cpp"
#undef Sleep
#undef GetTickCount64

namespace {
using fuzevpn_update::Failure;
constexpr DWORD kTimeout = ERROR_WINHTTP_TIMEOUT;
constexpr DWORD kReset = ERROR_WINHTTP_CONNECTION_ERROR;
constexpr DWORD kNoName = ERROR_WINHTTP_NAME_NOT_RESOLVED;

std::filesystem::path target;
Failure Run(std::deque<Reply> replies, bool ranges = true, bool cancel_on_failure = false) {
  std::error_code ignored;
  std::filesystem::remove(target, ignored);
  server.replies = std::move(replies);
  server.ranges = ranges;
  server.cancel_on_failure = cancel_on_failure;
  server.cancelled = false;
  server.requests.clear();
  server.paused = 0;
  const Failure failure = fuzevpn_update::Download("https://updates.example.test/FuzeVPN.msi", target, server.cancelled);
  Check(server.handles == 0, "every network handle is closed");
  return failure;
}
bool Complete() {
  std::ifstream input(target, std::ios::binary);
  return std::string(std::istreambuf_iterator<char>(input), {}) == server.content;
}
std::string Text(const Failure& failure) {
  return failure.code + "/" + failure.stage + "/" + std::to_string(failure.windows_error);
}

void RunCases() {
  for (size_t index = 0; index < 200000; ++index) server.content.push_back(static_cast<char>(index * 31 + index / 251));
  Failure failure = Run({});
  Check(failure.code.empty() && Complete() && server.requests == std::vector<long long>{-1},
        "an ordinary download is one request");
  // A slow connection that never stops: about thirteen minutes in all.
  server.read_ms = 4000;
  failure = Run({});
  server.read_ms = 1;
  Check(failure.code.empty() && Complete(),
        "AUDIT151-11: a slow download is cut while it progresses, " + Text(failure));

  for (const DWORD error : {kTimeout, kReset}) {
    failure = Run({{true, error, 150000}});
    Check(failure.code.empty(), "AUDIT8516-309: a silence of a few seconds ends the download, " + Text(failure));
    Check(Complete() && server.requests == std::vector<long long>{-1, 150000},
          "AUDIT8516-309: the download must go on where it stopped");
  }
  // The new network is not usable at once, then the server pauses again.
  failure = Run({{true, kReset, 1000}, {false, kNoName}, {false, kNoName}, {true, kTimeout, 5000}, {true, kTimeout, 0}});
  Check(failure.code.empty() && Complete() &&
        server.requests == std::vector<long long>{-1, 1000, 1000, 1000, 6000, 6000},
        "AUDIT8516-309: another failure while resuming is waited out, " + Text(failure));
  failure = Run({{true, kTimeout, 1000}, {true, ERROR_SUCCESS, SIZE_MAX, 503}});
  Check(failure.code.empty() && Complete(), "a busy server is asked again, " + Text(failure));
  failure = Run({{true, kTimeout, 150000}}, false);
  Check(failure.code.empty() && Complete(), "a server without ranges starts the file again, " + Text(failure));

  // Nothing more ever comes: the wait is bounded and the reason is kept.
  std::deque<Reply> silent{{true, kTimeout, 1000}};
  for (int index = 0; index < 100; ++index) silent.push_back({true, kTimeout, 0});
  ULONGLONG started = server.now;
  failure = Run(silent);
  Check(failure.code == "update_download_timeout" && failure.stage == "download_read" &&
        failure.windows_error == kTimeout && server.now - started >= 60000 && server.now - started < 75000,
        "a lasting silence ends the download after a minute, " + Text(failure));
  // Neither do a few bytes at a time extend the total limit.
  std::deque<Reply> dripping;
  for (int index = 0; index < 400; ++index) dripping.push_back({true, kTimeout, 10});
  started = server.now;
  failure = Run(dripping);
  Check(failure.code == "update_download_timeout" && failure.stage == "download_deadline" &&
        server.now - started < fuzevpn_update::kDownloadDeadlineMs + 10000,
        "the total limit still applies, " + Text(failure));

  // Before the first byte nothing is lost: the person is told at once.
  failure = Run({{false, kNoName}});
  Check(failure.code == "update_download_network_error" && failure.stage == "download_send" &&
        server.requests.size() == 1 && server.paused == 0, "a server out of reach is reported at once, " + Text(failure));
  failure = Run({{true, kTimeout, 1000}, {true, ERROR_SUCCESS, SIZE_MAX, 404}});
  Check(failure.code == "update_download_http_error" && failure.http_status == 404,
        "a withdrawn file is not asked again, " + Text(failure));
  failure = Run({{true, kTimeout, 1000}}, true, true);
  Check(failure.code == "update_cancelled" && server.paused <= 100,
        "Quit does not wait for the network to come back, " + Text(failure));
}
}  // namespace

int wmain() {
  std::error_code ignored;
  const auto root = std::filesystem::temp_directory_path() /
      (L"fuzevpn-download-test-" + std::to_wstring(GetCurrentProcessId()));
  int result = 1;
  try {
    std::filesystem::create_directory(root);
    target = root / L"package.bin";
    RunCases();
    std::cout << "PASS: interrupted downloads resume, within a minute of silence and the total limit\n";
    result = 0;
  } catch (const std::exception& error) {
    std::cerr << error.what() << '\n';
  }
  std::filesystem::remove_all(root, ignored);
  return result;
}

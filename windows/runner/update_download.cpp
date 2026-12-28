// SPDX-License-Identifier: MPL-2.0
#include "update_download.h"
#include <winhttp.h>
#include <array>

namespace fuzevpn_update {
namespace {
struct Internet {
  HINTERNET value = nullptr;
  ~Internet() { Reset(); }
  void Reset(HINTERNET next = nullptr) {
    if (value) WinHttpCloseHandle(value);
    value = next;
  }
};
struct FileHandle {
  HANDLE value = INVALID_HANDLE_VALUE;
  ~FileHandle() { if (value && value != INVALID_HANDLE_VALUE) CloseHandle(value); }
};
Failure Failed(const char* code, const char* stage, DWORD windows_error = ERROR_SUCCESS,
               DWORD http_status = 0) {
  return {code, stage, windows_error, http_status, ERROR_SUCCESS};
}
Failure NetworkFailure(const char* stage) {
  const DWORD error = GetLastError();
  return Failed(error == ERROR_WINHTTP_TIMEOUT ? "update_download_timeout" :
      "update_download_network_error", stage, error);
}
// Release hosts such as GitHub answer with a redirect to a short-lived CDN
// link. The package is authenticated afterwards (SHA-256 from the API,
// Authenticode publisher and version), so the serving host is not trusted.
constexpr int kMaximumDownloadRedirects = 5;

// Accepts an absolute HTTPS URL without credentials or fragment.
bool DownloadTarget(const std::wstring& url, std::wstring* host, INTERNET_PORT* port,
                    std::wstring* object) {
  if (url.empty() || url.size() > 8192 || url.find_first_of(L"\r\n\t#") != std::wstring::npos)
    return false;
  URL_COMPONENTS parts{};
  parts.dwStructSize = sizeof(parts);
  parts.dwHostNameLength = parts.dwUrlPathLength = parts.dwExtraInfoLength =
      parts.dwUserNameLength = parts.dwPasswordLength = static_cast<DWORD>(-1);
  if (!WinHttpCrackUrl(url.c_str(), static_cast<DWORD>(url.size()), 0, &parts) ||
      parts.nScheme != INTERNET_SCHEME_HTTPS || parts.dwHostNameLength == 0 ||
      parts.dwUserNameLength != 0 || parts.dwPasswordLength != 0)
    return false;
  host->assign(parts.lpszHostName, parts.dwHostNameLength);
  *port = parts.nPort;
  if (parts.dwUrlPathLength) object->assign(parts.lpszUrlPath, parts.dwUrlPathLength);
  else object->assign(L"/");
  if (parts.dwExtraInfoLength) object->append(parts.lpszExtraInfo, parts.dwExtraInfoLength);
  return true;
}
bool RedirectLocation(HINTERNET request, std::wstring* location) {
  DWORD bytes = 0;
  if (WinHttpQueryHeaders(request, WINHTTP_QUERY_LOCATION, WINHTTP_HEADER_NAME_BY_INDEX,
          WINHTTP_NO_OUTPUT_BUFFER, &bytes, WINHTTP_NO_HEADER_INDEX) ||
      GetLastError() != ERROR_INSUFFICIENT_BUFFER || bytes < sizeof(wchar_t) ||
      bytes > (8192 + 1) * sizeof(wchar_t))
    return false;
  std::wstring value(bytes / sizeof(wchar_t), L'\0');
  if (!WinHttpQueryHeaders(request, WINHTTP_QUERY_LOCATION, WINHTTP_HEADER_NAME_BY_INDEX,
          value.data(), &bytes, WINHTTP_NO_HEADER_INDEX))
    return false;
  value.resize(bytes / sizeof(wchar_t));
  *location = std::move(value);
  return true;
}
// How long the network may stay silent before the download is given up.
constexpr DWORD kDownloadSilenceMs = 60000;
constexpr DWORD kDownloadRetryMs = 1000;

// The network or the server may answer again soon. Not so for a refusal, this
// PC's disk or the end of the time allowed.
bool MayRecover(const Failure& failure) {
  if (failure.stage == "download_deadline") return false;
  return failure.code == "update_download_network_error" || failure.code == "update_download_timeout" ||
      (failure.code == "update_download_http_error" && failure.http_status >= 500);
}
// False when the person quits meanwhile.
bool PauseBeforeRetry(const std::atomic<bool>& cancelled) {
  for (DWORD waited = 0; waited < kDownloadRetryMs && !cancelled; waited += 50) Sleep(50);
  return !cancelled;
}
struct Transfer {
  Internet connection, request;
  // The server sends the end of the file only, as asked.
  bool resumed = false;
};
// Asks for the file from `offset`, up to the final answer.
Failure Request(HINTERNET session, const std::string& source, uint64_t offset, ULONGLONG deadline,
                const std::atomic<bool>& cancelled, Transfer* transfer) {
  std::wstring url = Wide(source);
  std::wstring host, object;
  INTERNET_PORT port = 0;
  if (!DownloadTarget(url, &host, &port, &object))
    return Failed("update_download_url_invalid", "download_url");
  const std::wstring range = offset ? L"Range: bytes=" + std::to_wstring(offset) + L"-" : L"";
  auto& connection = transfer->connection;
  auto& request = transfer->request;
  for (int redirects = 0;; ++redirects) {
    // Previous hop handles are closed first so GetLastError stays accurate.
    request.Reset();
    connection.Reset();
    connection.Reset(WinHttpConnect(session, host.c_str(), port, 0));
    if (!connection.value) return NetworkFailure("download_connect");
    request.Reset(WinHttpOpenRequest(connection.value, L"GET", object.c_str(), nullptr,
        WINHTTP_NO_REFERER, WINHTTP_DEFAULT_ACCEPT_TYPES, WINHTTP_FLAG_SECURE));
    if (!request.value) return NetworkFailure("download_request");
    // Redirects are followed below, one validated hop at a time.
    DWORD redirect = WINHTTP_OPTION_REDIRECT_POLICY_NEVER;
    DWORD disabled = WINHTTP_DISABLE_COOKIES | WINHTTP_DISABLE_AUTHENTICATION;
    DWORD logon = WINHTTP_AUTOLOGON_SECURITY_LEVEL_HIGH;
    if (!WinHttpSetOption(request.value, WINHTTP_OPTION_REDIRECT_POLICY, &redirect, sizeof(redirect)) ||
        !WinHttpSetOption(request.value, WINHTTP_OPTION_DISABLE_FEATURE, &disabled, sizeof(disabled)) ||
        !WinHttpSetOption(request.value, WINHTTP_OPTION_AUTOLOGON_POLICY, &logon, sizeof(logon)))
      return NetworkFailure("download_options");
    if (cancelled) return Failed("update_cancelled", "download_send");
    if (GetTickCount64() >= deadline)
      return Failed("update_download_timeout", "download_deadline", ERROR_TIMEOUT);
    if (!WinHttpSendRequest(request.value, range.empty() ? WINHTTP_NO_ADDITIONAL_HEADERS : range.c_str(),
        static_cast<DWORD>(range.size()), WINHTTP_NO_REQUEST_DATA, 0, 0, 0)) return NetworkFailure("download_send");
    if (!WinHttpReceiveResponse(request.value, nullptr)) return NetworkFailure("download_receive");
    DWORD status = 0, length = sizeof(status);
    if (!WinHttpQueryHeaders(request.value, WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
        WINHTTP_HEADER_NAME_BY_INDEX, &status, &length, WINHTTP_NO_HEADER_INDEX))
      return NetworkFailure("download_headers");
    if (status == 301 || status == 302 || status == 303 || status == 307 || status == 308) {
      if (redirects >= kMaximumDownloadRedirects || !RedirectLocation(request.value, &url) ||
          !DownloadTarget(url, &host, &port, &object))
        return Failed("update_download_redirect_rejected", "download_http", 0, status);
      continue;
    }
    transfer->resumed = offset != 0 && status == 206;
    if (status != 200 && !transfer->resumed) return Failed(status >= 300 && status < 400 ?
        "update_download_redirect_rejected" : "update_download_http_error", "download_http", 0, status);
    return {};
  }
}
// Appends the answer to the file. `last_byte` is the time of the last data.
Failure Receive(const Transfer& transfer, const std::filesystem::path& path, ULONGLONG deadline,
                const std::atomic<bool>& cancelled, FileHandle* file, uint64_t* total, ULONGLONG* last_byte) {
  if (file->value == INVALID_HANDLE_VALUE) {
    file->value = CreateFileW(path.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_NEW,
        FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
    if (file->value == INVALID_HANDLE_VALUE)
      return Failed("update_storage_failed", "download_create_file", GetLastError());
  } else if (!transfer.resumed) {
    // This server only sends whole files.
    if (!SetFilePointerEx(file->value, {}, nullptr, FILE_BEGIN) || !SetEndOfFile(file->value))
      return Failed("update_storage_failed", "download_write", GetLastError());
    *total = 0;
  }
  std::array<BYTE, 65536> buffer{};
  for (;;) {
    if (cancelled) return Failed("update_cancelled", "download_read");
    if (GetTickCount64() >= deadline)
      return Failed("update_download_timeout", "download_deadline", ERROR_TIMEOUT);
    DWORD read = 0, written = 0;
    if (!WinHttpReadData(transfer.request.value, buffer.data(), static_cast<DWORD>(buffer.size()), &read))
      return NetworkFailure("download_read");
    if (!read) return {};
    *last_byte = GetTickCount64();
    *total += read;
    if (*total > kMaximumDownloadBytes) return Failed("update_download_too_large", "download_size");
    if (!WriteFile(file->value, buffer.data(), read, &written, nullptr))
      return Failed("update_storage_failed", "download_write", GetLastError());
    if (written != read) return Failed("update_storage_failed", "download_write", ERROR_WRITE_FAULT);
  }
}
}  // namespace

Failure Download(const std::string& source, const std::filesystem::path& path,
                 const std::atomic<bool>& cancelled) {
  // No cookies, credentials or ambient proxy authentication are attached.
  Internet session{WinHttpOpen(L"FuzeVPN-Updater/1", WINHTTP_ACCESS_TYPE_NO_PROXY,
      WINHTTP_NO_PROXY_NAME, WINHTTP_NO_PROXY_BYPASS, 0)};
  if (!session.value) return NetworkFailure("download_session");
  // Short, so that Quit is noticed between two calls: a longer silence of the
  // network is waited out below.
  if (!WinHttpSetTimeouts(session.value, 5000, 5000, 5000, 5000))
    return NetworkFailure("download_options");
  const ULONGLONG deadline = GetTickCount64() + kDownloadDeadlineMs;
  FileHandle file;
  uint64_t total = 0;
  ULONGLONG last_byte = 0;
  for (;;) {
    Transfer transfer;
    Failure failure = Request(session.value, source, total, deadline, cancelled, &transfer);
    if (failure.code.empty())
      failure = Receive(transfer, path, deadline, cancelled, &file, &total, &last_byte);
    if (failure.code.empty()) break;
    // Before the first byte, nothing is lost by telling the person at once.
    if (last_byte == 0 || !MayRecover(failure) || GetTickCount64() - last_byte >= kDownloadSilenceMs)
      return failure;
    if (!PauseBeforeRetry(cancelled)) return Failed("update_cancelled", "download_read");
  }
  if (cancelled) return Failed("update_cancelled", "download_read");
  if (GetTickCount64() >= deadline)
    return Failed("update_download_timeout", "download_deadline", ERROR_TIMEOUT);
  if (total == 0) return Failed("update_download_empty", "download_empty");
  if (!FlushFileBuffers(file.value))
    return Failed("update_storage_failed", "download_flush", GetLastError());
  return {};
}
}  // namespace fuzevpn_update

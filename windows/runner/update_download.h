// SPDX-License-Identifier: MPL-2.0
#ifndef RUNNER_UPDATE_DOWNLOAD_H_
#define RUNNER_UPDATE_DOWNLOAD_H_
#include <atomic>
#include <filesystem>
#include <string>
#include "update_security.h"

namespace fuzevpn_update {
// Writes the HTTPS resource to a new file. Its content is not trusted: the
// caller verifies the hash and the publisher.
Failure Download(const std::string& source, const std::filesystem::path& path,
                 const std::atomic<bool>& cancelled);
}  // namespace fuzevpn_update
#endif  // RUNNER_UPDATE_DOWNLOAD_H_

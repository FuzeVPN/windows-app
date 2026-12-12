// SPDX-License-Identifier: MPL-2.0
// PEM armor validation of the OpenVPN credentials handed to the privileged
// OpenVPN runtime (openvpn_core_module.cpp: NormalizeLineEndings,
// ValidBase64Payload, ParseArmoredBlocks, NormalizeTlsCryptV2Key and the
// Erase/EraseAll wipers they use). Those helpers live in an anonymous
// namespace of a translation unit that also compiles OpenVPN 3 Core, so the
// fuzz CMake project copies their exact text, unmodified, from the production
// source at configure time (openvpn_pem_extracted.inc). Configuration fails if
// the markers are no longer found exactly once or if the extracted text starts
// to depend on OpenSSL. The OpenSSL re-encoding done afterwards
// (CanonicalizeCertificates/CanonicalizePrivateKey) is not part of this target.
//
// Input: the last byte selects the label, size limit and checks; the rest is
// the credential text.
#include <windows.h>
#include <wincrypt.h>

#include <algorithm>
#include <string>
#include <vector>

#include "fuzz_support.h"

namespace fuzevpn_fuzz_pem {
#include "openvpn_pem_extracted.inc"
}  // namespace fuzevpn_fuzz_pem

namespace {

struct Profile {
  const char* label;
  size_t max_size;
  bool allow_multiple;
};

// The labels, limits and multiplicity used by the production callers.
constexpr Profile kProfiles[] = {
    {"CERTIFICATE", 64 * 1024, false},                     // client certificate
    {"CERTIFICATE", 64 * 1024, true},                      // CA bundle
    {"PRIVATE KEY", 64 * 1024, false},                     // client private key
    {"OpenVPN tls-crypt-v2 client key", 8 * 1024, false},  // tls-crypt-v2
};

bool Base64Character(char c) {
  return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '+' || c == '/';
}

// Independent statement of the accepted payload grammar: whole quanta, the
// base64 alphabet, and at most two '=' only at the very end.
bool ReferenceBase64(const std::string& payload) {
  if (payload.empty() || payload.size() % 4 != 0) return false;
  const size_t first_padding = payload.find('=');
  const size_t data_end = first_padding == std::string::npos ? payload.size() : first_padding;
  if (payload.size() - data_end > 2) return false;
  for (size_t index = 0; index < payload.size(); ++index) {
    if (index < data_end ? !Base64Character(payload[index]) : payload[index] != '=') return false;
  }
  return true;
}

// Windows' own decoder must agree that an accepted payload is base64 and
// yield exactly the implied number of bytes.
void CheckDecodes(const std::string& payload) {
  DWORD length = 0;
  FUZEVPN_FUZZ_CHECK(CryptStringToBinaryA(payload.data(), static_cast<DWORD>(payload.size()), CRYPT_STRING_BASE64,
                                          nullptr, &length, nullptr, nullptr) != FALSE,
                     "accepted PEM payload is not decodable base64");
  const size_t padding = payload.size() - std::min(payload.size(), payload.find_last_not_of('=') + 1);
  FUZEVPN_FUZZ_CHECK(length == payload.size() / 4 * 3 - padding, "accepted PEM payload decodes to an odd length");
}

// Reference for NormalizeLineEndings: every CR must start a CRLF pair, which
// becomes LF; NUL bytes, empty and oversized inputs are refused.
bool ReferenceNormalize(const std::string& value, size_t max_size, std::string* normalized) {
  normalized->clear();
  if (value.empty() || value.size() > max_size || value.find('\0') != std::string::npos) return false;
  for (size_t index = 0; index < value.size(); ++index) {
    if (value[index] == '\r') {
      if (index + 1 == value.size() || value[index + 1] != '\n') return false;
      continue;  // the LF that follows is copied on the next iteration
    }
    normalized->push_back(value[index]);
  }
  return true;
}

std::vector<std::string> SplitLines(const std::string& text) {
  std::vector<std::string> lines;
  size_t start = 0;
  while (start <= text.size()) {
    const size_t newline = text.find('\n', start);
    if (newline == std::string::npos) {
      lines.push_back(text.substr(start));
      break;
    }
    lines.push_back(text.substr(start, newline - start));
    start = newline + 1;
  }
  return lines;
}

std::string Joined(const std::vector<std::string>& blocks) {
  std::string result;
  for (const auto& block : blocks) result += block;
  return result;
}

// A block that ParseArmoredBlocks returns must be exactly
// BEGIN\n<1..64 base64 characters\n>...END\n with a valid joined payload.
void CheckCanonicalBlock(const std::string& block, const Profile& profile) {
  const std::string begin = std::string("-----BEGIN ") + profile.label + "-----";
  const std::string end = std::string("-----END ") + profile.label + "-----";
  FUZEVPN_FUZZ_CHECK(!block.empty() && block.back() == '\n', "canonical block does not end with LF");
  FUZEVPN_FUZZ_CHECK(block.find('\r') == std::string::npos && block.find('\0') == std::string::npos,
                     "canonical block kept CR or NUL");
  auto lines = SplitLines(block);
  FUZEVPN_FUZZ_CHECK(lines.size() >= 4 && lines.back().empty(), "canonical block has too few lines");
  lines.pop_back();
  FUZEVPN_FUZZ_CHECK(lines.front() == begin && lines.back() == end, "canonical block has a foreign armor label");
  std::string payload;
  for (size_t index = 1; index + 1 < lines.size(); ++index) {
    const auto& line = lines[index];
    FUZEVPN_FUZZ_CHECK(!line.empty() && line.size() <= 64, "canonical payload line has an invalid length");
    for (const char c : line)
      FUZEVPN_FUZZ_CHECK(Base64Character(c) || c == '=', "canonical payload line has a non-base64 byte");
    payload += line;
  }
  FUZEVPN_FUZZ_CHECK(ReferenceBase64(payload), "canonical payload violates the base64 grammar");
  CheckDecodes(payload);
}

void CheckParse(const std::string& value, const Profile& profile, size_t max_size) {
  // Pre-filled output: a rejection must leave it empty, an acceptance must
  // contain only freshly parsed blocks.
  std::vector<std::string> blocks{"stale"};
  const bool accepted = fuzevpn_fuzz_pem::ParseArmoredBlocks(value, profile.label, max_size,
                                                             profile.allow_multiple, &blocks);
  std::string normalized;
  const bool normalizable = ReferenceNormalize(value, max_size, &normalized);
  if (!accepted) {
    FUZEVPN_FUZZ_CHECK(blocks.empty(), "rejected PEM input left blocks behind");
    return;
  }
  FUZEVPN_FUZZ_CHECK(normalizable, "PEM input accepted despite invalid size, NUL or bare CR");
  FUZEVPN_FUZZ_CHECK(!blocks.empty(), "accepted PEM input produced no block");
  FUZEVPN_FUZZ_CHECK(profile.allow_multiple || blocks.size() == 1, "single-block credential accepted several blocks");
  for (const auto& block : blocks) CheckCanonicalBlock(block, profile);

  // Nothing invented or dropped: the blocks are the input's non-empty lines
  // (after CRLF normalization), each terminated by LF, and the input may not
  // start with an empty line.
  FUZEVPN_FUZZ_CHECK(!normalized.empty() && normalized.front() != '\n', "PEM input with a leading empty line accepted");
  std::string non_empty_lines;
  for (const auto& line : SplitLines(normalized)) {
    if (!line.empty()) non_empty_lines += line + "\n";
  }
  const std::string canonical = Joined(blocks);
  FUZEVPN_FUZZ_CHECK(canonical == non_empty_lines, "canonical PEM differs from the accepted input lines");

  // Canonicalization is idempotent.
  std::vector<std::string> again;
  FUZEVPN_FUZZ_CHECK(fuzevpn_fuzz_pem::ParseArmoredBlocks(canonical, profile.label, profile.max_size,
                                                          profile.allow_multiple, &again) &&
                         again == blocks,
                     "canonical PEM is not a fixed point");
}

// Positive direction: correctly armored base64 of arbitrary bytes, wrapped at
// any width from 1 to 64 and with LF or CRLF line endings, must be accepted.
void CheckWellFormedAccepted(const std::string& raw, const Profile& profile, size_t width, bool crlf) {
  // Inputs whose armored form exceeds the profile's limit are skipped below.
  const std::string data = raw.substr(0, std::min(raw.size(), profile.max_size / 4 * 3));
  if (data.empty()) return;
  DWORD length = 0;
  const DWORD flags = CRYPT_STRING_BASE64 | CRYPT_STRING_NOCRLF;
  FUZEVPN_FUZZ_CHECK(CryptBinaryToStringA(reinterpret_cast<const BYTE*>(data.data()), static_cast<DWORD>(data.size()),
                                          flags, nullptr, &length) != FALSE,
                     "harness base64 encoding failed");
  std::string encoded(length, '\0');
  FUZEVPN_FUZZ_CHECK(CryptBinaryToStringA(reinterpret_cast<const BYTE*>(data.data()), static_cast<DWORD>(data.size()),
                                          flags, encoded.data(), &length) != FALSE,
                     "harness base64 encoding failed");
  encoded.resize(length);
  while (!encoded.empty() && (encoded.back() == '\0' || encoded.back() == '\r' || encoded.back() == '\n'))
    encoded.pop_back();
  const char* eol = crlf ? "\r\n" : "\n";
  std::string armored = std::string("-----BEGIN ") + profile.label + "-----" + eol;
  std::string expected = std::string("-----BEGIN ") + profile.label + "-----\n";
  for (size_t offset = 0; offset < encoded.size(); offset += width) {
    const std::string line = encoded.substr(offset, width);
    armored += line + eol;
    expected += line + "\n";
  }
  armored += std::string("-----END ") + profile.label + "-----" + eol;
  expected += std::string("-----END ") + profile.label + "-----\n";
  if (armored.size() > profile.max_size) return;
  std::vector<std::string> blocks;
  FUZEVPN_FUZZ_CHECK(fuzevpn_fuzz_pem::ParseArmoredBlocks(armored, profile.label, profile.max_size,
                                                          profile.allow_multiple, &blocks),
                     "well-formed PEM block rejected");
  FUZEVPN_FUZZ_CHECK(blocks.size() == 1 && blocks.front() == expected, "well-formed PEM block not canonicalized");
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  fuzevpn_fuzz::Input input(data, size);
  const uint8_t mode = input.Byte();
  const std::string value = input.Text(input.remaining());
  const Profile& profile = kProfiles[mode & 3];

  // NormalizeLineEndings against its reference (also with a tight limit).
  const size_t normalize_limit = (mode & 0x10) != 0 && !value.empty() ? value.size() - 1 : profile.max_size;
  std::string normalized = "stale";
  std::string expected;
  const bool normalized_ok = fuzevpn_fuzz_pem::NormalizeLineEndings(value, normalize_limit, &normalized);
  FUZEVPN_FUZZ_CHECK(normalized_ok == ReferenceNormalize(value, normalize_limit, &expected),
                     "NormalizeLineEndings accepts a different language than CRLF-or-LF text");
  FUZEVPN_FUZZ_CHECK(!normalized_ok || normalized == expected, "NormalizeLineEndings produced unexpected text");
  FUZEVPN_FUZZ_CHECK(!fuzevpn_fuzz_pem::NormalizeLineEndings(value, normalize_limit, nullptr),
                     "NormalizeLineEndings accepted a null output");

  FUZEVPN_FUZZ_CHECK(fuzevpn_fuzz_pem::ValidBase64Payload(value) == ReferenceBase64(value),
                     "ValidBase64Payload disagrees with the base64 grammar");

  // The armor parser with the production limits, and with a limit one byte
  // below the input size (which must always be refused).
  CheckParse(value, profile, profile.max_size);
  if ((mode & 0x10) != 0 && !value.empty()) {
    std::vector<std::string> blocks;
    FUZEVPN_FUZZ_CHECK(!fuzevpn_fuzz_pem::ParseArmoredBlocks(value, profile.label, value.size() - 1,
                                                             profile.allow_multiple, &blocks) &&
                           blocks.empty(),
                       "PEM input above the size limit accepted");
  }
  std::vector<std::string> unused;
  FUZEVPN_FUZZ_CHECK(!fuzevpn_fuzz_pem::ParseArmoredBlocks(value, profile.label, profile.max_size,
                                                           profile.allow_multiple, nullptr),
                     "ParseArmoredBlocks accepted a null output");

  // NormalizeTlsCryptV2Key is exactly the single-block tls-crypt-v2 parse.
  if ((mode & 3) == 3) {
    std::string key = "stale";
    const bool key_ok = fuzevpn_fuzz_pem::NormalizeTlsCryptV2Key(value, &key);
    FUZEVPN_FUZZ_CHECK(key_ok == fuzevpn_fuzz_pem::ParseArmoredBlocks(value, profile.label, profile.max_size, false,
                                                                      &unused),
                       "NormalizeTlsCryptV2Key disagrees with the tls-crypt-v2 armor parse");
    FUZEVPN_FUZZ_CHECK(!key_ok || (unused.size() == 1 && key == unused.front()),
                       "NormalizeTlsCryptV2Key returned a different key than the armor parse");
  }

  if ((mode & 0x20) != 0) {
    CheckWellFormedAccepted(value, profile, 1 + ((mode >> 6) * 21 + value.size()) % 64, (mode & 0x40) != 0);
  }
  return 0;
}

// SPDX-License-Identifier: MPL-2.0
// Shared helpers for the libFuzzer harnesses. Production sources are compiled
// unmodified; harnesses only feed them bytes and check documented invariants.
#ifndef FUZEVPN_FUZZ_SUPPORT_H_
#define FUZEVPN_FUZZ_SUPPORT_H_

#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <vector>

// A violated invariant is a finding: report it and abort so that libFuzzer
// records the input as a crash artifact (and CTest replay fails).
#define FUZEVPN_FUZZ_CHECK(condition, message)                                  \
  do {                                                                          \
    if (!(condition)) {                                                         \
      std::fprintf(stderr, "FuzeVPN fuzz invariant violated: %s (%s:%d)\n",     \
                   message, __FILE__, __LINE__);                                \
      std::fflush(stderr);                                                      \
      std::abort();                                                             \
    }                                                                           \
  } while (false)

namespace fuzevpn_fuzz {

// Minimal FuzzedDataProvider equivalent (MSVC does not ship the LLVM header).
// Integral values are taken from the end of the input, variable-length data
// from the front, so that a mutation of one rarely shifts the other.
class Input final {
 public:
  Input(const uint8_t* data, size_t size) : data_(data), size_(size) {}

  size_t remaining() const { return size_; }

  uint8_t Byte() {
    if (size_ == 0) return 0;
    --size_;
    return data_[size_];
  }
  bool Bool() { return (Byte() & 1) != 0; }
  uint16_t U16() { return static_cast<uint16_t>(Byte() | (Byte() << 8)); }
  uint32_t U32() {
    uint32_t value = 0;
    for (unsigned index = 0; index < 4; ++index) value |= static_cast<uint32_t>(Byte()) << (index * 8);
    return value;
  }
  uint64_t U64() { return static_cast<uint64_t>(U32()) | static_cast<uint64_t>(U32()) << 32; }
  // Uniform enough for selection: value in [0, count).
  size_t Pick(size_t count) { return count == 0 ? 0 : U32() % count; }

  std::vector<uint8_t> Bytes(size_t count) {
    if (count > size_) count = size_;
    std::vector<uint8_t> result(data_, data_ + count);
    data_ += count;
    size_ -= count;
    return result;
  }
  std::string Text(size_t count) {
    const auto bytes = Bytes(count);
    return std::string(bytes.begin(), bytes.end());
  }
  // Backslash-terminated string, the same convention as LLVM's provider:
  // "\\\\" is a literal backslash, any other "\\x" ends the string.
  std::string RandomLengthText(size_t maximum) {
    std::string result;
    while (size_ != 0 && result.size() < maximum) {
      char next = static_cast<char>(data_[0]);
      ++data_;
      --size_;
      if (next == '\\' && size_ != 0) {
        next = static_cast<char>(data_[0]);
        ++data_;
        --size_;
        if (next != '\\') break;
      }
      result.push_back(next);
    }
    return result;
  }
  std::vector<uint8_t> Rest() { return Bytes(size_); }

 private:
  const uint8_t* data_;
  size_t size_;
};

}  // namespace fuzevpn_fuzz

#endif  // FUZEVPN_FUZZ_SUPPORT_H_

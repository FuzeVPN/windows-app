// SPDX-License-Identifier: MPL-2.0
// Regression test for the vendored miniz inflater (third_party/miniz, 3.1.2).
// miniz 3.1.0 kept emitting bytes forever on a Deflate block whose incomplete
// single-code Huffman table leaves some lookup slots empty (code length 0):
// no input bit was consumed, so only the caller's output limit stopped it.
// The portable updater decompresses only SHA-256-verified archives, but the
// inflater itself must still reject such a stream immediately.
#include "../../third_party/miniz/miniz_tinfl.h"

#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <string>
#include <vector>

namespace {
int failures = 0;

void Check(bool condition, const char* message) {
  if (!condition) {
    std::fprintf(stderr, "FAILED: %s\n", message);
    ++failures;
  }
}

class BitWriter {
 public:
  // Deflate packs header fields and extra bits least-significant bit first.
  void Bits(std::uint32_t value, unsigned count) {
    for (unsigned i = 0; i < count; ++i) Bit((value >> i) & 1u);
  }
  void Bit(std::uint32_t bit) {
    if (used_ == 0) bytes_.push_back(0);
    if (bit) bytes_.back() = static_cast<std::uint8_t>(bytes_.back() | (1u << used_));
    used_ = (used_ + 1) & 7u;
  }
  std::vector<std::uint8_t> Finish(std::uint8_t padding, std::size_t padding_bytes) {
    // Fill the rest of the last byte and the trailer with the same bit so the
    // decoder stays on the fast path with at least four input bytes available.
    while (used_ != 0) Bit(padding ? 1u : 0u);
    bytes_.insert(bytes_.end(), padding_bytes, padding);
    return bytes_;
  }

 private:
  std::vector<std::uint8_t> bytes_;
  unsigned used_ = 0;
};

// Code-length alphabet: only symbols 1 and 18 are used, both with length 1,
// so symbol 1 has code "0" and symbol 18 has code "1".
void ZeroRun(BitWriter& out, unsigned count) {
  while (count) {
    const unsigned run = count > 138 ? 138 : count;
    out.Bit(1);              // symbol 18: repeat a zero length 11..138 times
    out.Bits(run - 11, 7);
    count -= run;
  }
}

// Builds a final dynamic block whose literal/length table has exactly one
// symbol of length 1 (code "0"), which miniz accepts as an incomplete code.
// Every lookup slot reached by a "1" bit is therefore empty.
std::vector<std::uint8_t> SingleCodeBlock(unsigned symbol, bool literal_first) {
  BitWriter out;
  out.Bit(1);        // BFINAL
  out.Bits(2, 2);    // BTYPE = dynamic Huffman
  out.Bits(0, 5);    // HLIT: 257 literal/length codes
  out.Bits(0, 5);    // HDIST: 1 distance code
  out.Bits(14, 4);   // HCLEN: 18 code-length codes, through symbol 1
  // Permuted code-length order: 16 17 18 0 8 7 9 6 10 5 11 4 12 3 13 2 14 1.
  for (unsigned index = 0; index < 18; ++index) out.Bits(index == 2 || index == 17 ? 1 : 0, 3);
  ZeroRun(out, symbol);
  out.Bit(0);                 // symbol 1: this literal/length symbol has length 1
  ZeroRun(out, 256 - symbol);
  out.Bit(0);                 // the single distance code has length 1
  if (literal_first) out.Bit(0);  // one valid literal, then empty lookup slots
  return out.Finish(0xff, 16);
}

struct Sink {
  std::string data;
  std::size_t calls = 0;
};

constexpr std::size_t kRunawayLimit = 1u << 20;

int Collect(const void* buffer, int length, void* user) {
  auto* sink = static_cast<Sink*>(user);
  ++sink->calls;
  sink->data.append(static_cast<const char*>(buffer), static_cast<std::size_t>(length));
  // A vulnerable inflater would only be stopped here.
  return sink->data.size() < kRunawayLimit ? 1 : 0;
}

bool Inflate(const std::vector<std::uint8_t>& input, Sink* sink, std::size_t* consumed) {
  *consumed = input.size();
  return tinfl_decompress_mem_to_callback(input.data(), consumed, Collect, sink, 0) != 0;
}
}  // namespace

int main() {
  {
    // Positive control: a real raw Deflate stream still inflates exactly.
    const std::vector<std::uint8_t> valid = {
        0x73, 0x2b, 0xad, 0x4a, 0x0d, 0x0b, 0xf0, 0x53, 0xc8, 0xcc, 0x4b, 0xcb, 0x49, 0x2c,
        0x49, 0x55, 0x48, 0xce, 0x48, 0x4d, 0xce, 0x56, 0x70, 0x1b, 0xb4, 0xa2, 0x00};
    std::string expected;
    for (int i = 0; i < 8; ++i) expected += "FuzeVPN inflate check ";
    Sink sink;
    std::size_t consumed = 0;
    Check(Inflate(valid, &sink, &consumed) && sink.data == expected && consumed == valid.size(),
          "valid raw Deflate stream inflates exactly");
  }
  {
    // A lone end-of-block code is a valid (empty) block.
    BitWriter out;
    out.Bit(1); out.Bits(2, 2); out.Bits(0, 5); out.Bits(0, 5); out.Bits(14, 4);
    for (unsigned index = 0; index < 18; ++index) out.Bits(index == 2 || index == 17 ? 1 : 0, 3);
    ZeroRun(out, 256); out.Bit(0); out.Bit(0);
    out.Bit(0);  // end of block
    const auto empty = out.Finish(0, 0);
    Sink sink;
    std::size_t consumed = 0;
    Check(Inflate(empty, &sink, &consumed) && sink.data.empty(),
          "single-code table with an end-of-block code is accepted");
  }
  {
    // First fast-path decode lands on an empty lookup slot.
    Sink sink;
    std::size_t consumed = 0;
    const bool ok = Inflate(SingleCodeBlock(256, false), &sink, &consumed);
    Check(!ok, "empty first lookup slot is rejected");
    Check(sink.data.empty() && sink.data.size() < kRunawayLimit,
          "empty first lookup slot produces no output instead of looping");
  }
  {
    // Second (unrolled) fast-path decode lands on an empty lookup slot.
    Sink sink;
    std::size_t consumed = 0;
    const bool ok = Inflate(SingleCodeBlock('A', true), &sink, &consumed);
    Check(!ok, "empty second lookup slot is rejected");
    Check(sink.data.size() <= 1 && sink.data.size() < kRunawayLimit,
          "empty second lookup slot stops after the valid literal");
  }
  if (failures) return EXIT_FAILURE;
  std::puts("miniz inflate regression checks passed");
  return EXIT_SUCCESS;
}

// SPDX-License-Identifier: MPL-2.0
// Differential check of the pipe protocol pre-validator against the general
// Flutter StandardMethodCodec that the broker and the UI run afterwards
// (privileged_broker.cpp: DecodeMethodCall / DecodeAndProcessResponseEnvelope).
// Whatever the validator accepts must decode completely, in bounds, without an
// unknown type, and with exactly the shapes the request handlers expect.
#include <flutter/standard_method_codec.h>

#include <iostream>
#include <sstream>
#include <streambuf>
#include <variant>

#include "broker_protocol.h"
#include "fuzz_support.h"

namespace {

// The codec reports out-of-bounds reads and unknown types only on std::cerr
// and then continues with default values. Count those diagnostics.
class CountingBuffer final : public std::streambuf {
 public:
  size_t count = 0;
 protected:
  int_type overflow(int_type character) override {
    if (character != traits_type::eof()) ++count;
    return character;
  }
  std::streamsize xsputn(const char*, std::streamsize length) override {
    count += static_cast<size_t>(length);
    return length;
  }
};

class CerrCapture final {
 public:
  CerrCapture() : previous_(std::cerr.rdbuf(&buffer_)) {}
  ~CerrCapture() { std::cerr.rdbuf(previous_); }
  size_t count() const { return buffer_.count; }
 private:
  CountingBuffer buffer_;
  std::streambuf* previous_;
};

class RecordingResult final : public flutter::MethodResult<flutter::EncodableValue> {
 public:
  bool success = false, error = false, not_implemented = false;
 protected:
  void SuccessInternal(const flutter::EncodableValue*) override { success = true; }
  void ErrorInternal(const std::string& code, const std::string& message,
                     const flutter::EncodableValue*) override {
    error = true;
    FUZEVPN_FUZZ_CHECK(code.size() <= 80 && message.size() <= 2048,
                       "validated error envelope decoded outside its budget");
  }
  void NotImplementedInternal() override { not_implemented = true; }
};

bool StringList(const flutter::EncodableValue& value) {
  const auto* list = std::get_if<flutter::EncodableList>(&value);
  if (list == nullptr) return false;
  for (const auto& item : *list)
    if (!std::holds_alternative<std::string>(item)) return false;
  return true;
}

void CheckRequest(const std::vector<uint8_t>& frame) {
  if (!fuzevpn_ipc::ValidateMethodRequest(frame.data(), frame.size())) return;
  std::unique_ptr<flutter::MethodCall<flutter::EncodableValue>> call;
  size_t diagnostics = 0;
  {
    CerrCapture capture;
    call = flutter::StandardMethodCodec::GetInstance().DecodeMethodCall(frame.data(), frame.size());
    diagnostics = capture.count();
  }
  FUZEVPN_FUZZ_CHECK(diagnostics == 0, "codec read out of bounds or met an unknown type in a validated request");
  FUZEVPN_FUZZ_CHECK(call != nullptr, "validated request rejected by the codec");
  FUZEVPN_FUZZ_CHECK(!call->method_name().empty() && call->method_name().size() <= 80,
                     "validated method name decoded outside its budget");
  const auto* arguments = call->arguments();
  FUZEVPN_FUZZ_CHECK(arguments != nullptr, "codec returned no argument value");
  if (arguments->IsNull()) return;
  // Handlers read options with std::get on these exact alternatives.
  const auto* map = std::get_if<flutter::EncodableMap>(arguments);
  FUZEVPN_FUZZ_CHECK(map != nullptr, "validated arguments are not null or a map");
  for (const auto& [key, value] : *map) {
    const auto* name = std::get_if<std::string>(&key);
    FUZEVPN_FUZZ_CHECK(name != nullptr && !name->empty() && name->size() <= 40,
                       "validated argument key is not a short string");
    FUZEVPN_FUZZ_CHECK(std::holds_alternative<bool>(value) || std::holds_alternative<std::string>(value) ||
                           StringList(value),
                       "validated argument has a type no handler expects");
  }
}

void CheckResponse(const std::vector<uint8_t>& frame) {
  if (!fuzevpn_ipc::ValidateResponseEnvelope(frame.data(), frame.size())) return;
  RecordingResult result;
  bool decoded = false;
  size_t diagnostics = 0;
  {
    CerrCapture capture;
    decoded = flutter::StandardMethodCodec::GetInstance().DecodeAndProcessResponseEnvelope(
        frame.data(), frame.size(), &result);
    diagnostics = capture.count();
  }
  FUZEVPN_FUZZ_CHECK(diagnostics == 0, "codec read out of bounds or met an unknown type in a validated response");
  FUZEVPN_FUZZ_CHECK(decoded && (result.success != result.error) && !result.not_implemented,
                     "validated response did not produce exactly one result");
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  if (size == 0) return 0;
  const std::vector<uint8_t> frame(data, data + size);
  CheckRequest(frame);
  CheckResponse(frame);
  return 0;
}

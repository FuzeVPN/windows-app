// SPDX-License-Identifier: MPL-2.0
// Pipe protocol pre-validator (windows/runner/broker_protocol.h). It runs in
// the privileged runtime on every request frame from the user's UI process and
// in the UI on every response, before Flutter's general codec is reached.
#include "broker_protocol.h"

#include "fuzz_support.h"

namespace {

void CheckRequest(const uint8_t* data, size_t size) {
  const bool valid = fuzevpn_ipc::ValidateMethodRequest(data, size);
  const bool traffic = fuzevpn_ipc::IsTrafficStatisticsRequest(data, size);
  // Quiet (stage-less) handling is only allowed for an otherwise valid frame.
  FUZEVPN_FUZZ_CHECK(!traffic || valid, "traffic shortcut accepted an invalid request");
  if (!valid) return;
  FUZEVPN_FUZZ_CHECK(size <= 1024 * 1024, "request above the frame budget accepted");
  // A valid request is exactly framed: no strict prefix or extension of it
  // can be valid too. Trailing bytes must never be ignored.
  FUZEVPN_FUZZ_CHECK(!fuzevpn_ipc::ValidateMethodRequest(data, size - 1),
                     "a strict prefix of a valid request was also accepted");
  std::vector<uint8_t> extended(data, data + size);
  extended.push_back(0);
  FUZEVPN_FUZZ_CHECK(!fuzevpn_ipc::ValidateMethodRequest(extended.data(), extended.size()),
                     "a valid request with a trailing byte was accepted");
  // The method name is always a short, typed string.
  fuzevpn_ipc::ProtocolReader reader(data, size);
  std::string_view method;
  FUZEVPN_FUZZ_CHECK(reader.String(80, &method) && !method.empty() && method.size() <= 80,
                     "accepted request without a bounded method name");
}

void CheckResponse(const uint8_t* data, size_t size) {
  if (!fuzevpn_ipc::ValidateResponseEnvelope(data, size)) return;
  FUZEVPN_FUZZ_CHECK(size <= 1024 * 1024 && (data[0] == 0 || data[0] == 1),
                     "response with an unknown envelope flag accepted");
  FUZEVPN_FUZZ_CHECK(!fuzevpn_ipc::ValidateResponseEnvelope(data, size - 1),
                     "a strict prefix of a valid response was also accepted");
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  // The validators take raw pointers; also exercise the null/empty guards.
  FUZEVPN_FUZZ_CHECK(!fuzevpn_ipc::ValidateMethodRequest(nullptr, size),
                     "null request pointer accepted");
  FUZEVPN_FUZZ_CHECK(!fuzevpn_ipc::ValidateResponseEnvelope(nullptr, size),
                     "null response pointer accepted");
  if (size == 0) return 0;
  // Copy into an exactly sized heap block so that ASan reports any read past
  // the frame, which libFuzzer's own buffer would not reveal as reliably.
  std::vector<uint8_t> frame(data, data + size);
  CheckRequest(frame.data(), frame.size());
  CheckResponse(frame.data(), frame.size());
  return 0;
}

// SPDX-License-Identifier: MPL-2.0
// Writes the initial fuzzing corpora. Seeds are produced with the production
// encoders where they exist (identity record, WFP intent, diagnostics queue,
// DNS query builder), from the native unit-test fixtures (TLS PEM fixtures,
// the portable_update_test ZIP layout and inventory format, broker requests
// mirrored from native_security_test, TLS fixtures as OpenVPN credentials) and
// from the documented text formats.
//
// Usage: fuzevpn_fuzz_seed_corpus <output-directory> <tls-fixture-directory>
// Every corpus directory is recreated from scratch below <output-directory>.
#include <windows.h>
#include <wincrypt.h>

#include <algorithm>
#include <cstdio>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <functional>
#include <iterator>
#include <string>
#include <system_error>
#include <vector>

#include "api_bootstrap_dns.h"
#include "diagnostics_store.h"
#include "network_protection_persistence.h"
#include "openvpn_identity_record.h"
#include "portable_update.h"
#include "runtime_architecture.h"

namespace {
namespace fs = std::filesystem;
using Bytes = std::vector<uint8_t>;

bool g_failed = false;
fs::path g_output;

void Fail(const std::string& message) {
  std::fprintf(stderr, "seed corpus: %s\n", message.c_str());
  g_failed = true;
}

void Seed(const char* corpus, const std::string& name, const Bytes& bytes) {
  const auto directory = g_output / corpus;
  std::error_code error;
  fs::create_directories(directory, error);
  std::ofstream stream(directory / name, std::ios::binary | std::ios::trunc);
  stream.write(reinterpret_cast<const char*>(bytes.data()), static_cast<std::streamsize>(bytes.size()));
  if (!stream) Fail("cannot write " + std::string(corpus) + "/" + name);
}

Bytes Text(const std::string& text) { return Bytes(text.begin(), text.end()); }

Bytes Prefixed(uint8_t selector, const Bytes& bytes) {
  Bytes result{selector};
  result.insert(result.end(), bytes.begin(), bytes.end());
  return result;
}

// fuzz_support.h's Input reads integral controls from the END of the input,
// in order. Append them reversed so the first control is the last byte.
Bytes WithControls(Bytes front, const Bytes& controls_in_read_order) {
  front.insert(front.end(), controls_in_read_order.rbegin(), controls_in_read_order.rend());
  return front;
}

// --- Flutter StandardMessageCodec subset used on the broker pipe -----------
void Size(Bytes* out, size_t size) {
  if (size < 254) {
    out->push_back(static_cast<uint8_t>(size));
  } else if (size <= 0xffff) {
    out->push_back(254);
    out->push_back(static_cast<uint8_t>(size));
    out->push_back(static_cast<uint8_t>(size >> 8));
  } else {
    out->push_back(255);
    for (unsigned index = 0; index < 4; ++index) out->push_back(static_cast<uint8_t>(size >> (index * 8)));
  }
}
void String(Bytes* out, const std::string& value) {
  out->push_back(7);
  Size(out, value.size());
  out->insert(out->end(), value.begin(), value.end());
}
void Bool(Bytes* out, bool value) { out->push_back(value ? 1 : 2); }
void Null(Bytes* out) { out->push_back(0); }
void StringList(Bytes* out, const std::vector<std::string>& values) {
  out->push_back(12);
  Size(out, values.size());
  for (const auto& value : values) String(out, value);
}
struct Field {
  std::string name;
  enum { text, flag, list } kind;
  std::string value;
  bool flag_value = false;
  std::vector<std::string> items;
};
void Map(Bytes* out, const std::vector<Field>& fields) {
  out->push_back(13);
  Size(out, fields.size());
  for (const auto& field : fields) {
    String(out, field.name);
    if (field.kind == Field::text) String(out, field.value);
    else if (field.kind == Field::flag) Bool(out, field.flag_value);
    else StringList(out, field.items);
  }
}
Bytes Call(const std::string& method, const std::vector<Field>* arguments = nullptr) {
  Bytes out;
  String(&out, method);
  if (arguments) Map(&out, *arguments);
  else Null(&out);
  return out;
}
Field T(const char* name, std::string value) { return {name, Field::text, std::move(value)}; }
Field B(const char* name, bool value) { return {name, Field::flag, {}, value}; }
Field L(const char* name, std::vector<std::string> items) { return {name, Field::list, {}, false, std::move(items)}; }

std::string ReadFileText(const fs::path& path) {
  std::ifstream stream(path, std::ios::binary);
  return {std::istreambuf_iterator<char>(stream), std::istreambuf_iterator<char>()};
}

void BrokerSeeds(const fs::path& fixtures) {
  std::vector<std::pair<std::string, Bytes>> seeds;
  for (const char* method : {"broker.shutdown", "diagnostics.collectSnapshot", "wireguard.isConnected",
                             "openvpn.networkProtectionStatus", "wireguard.trafficStatistics",
                             "openvpn.trafficStatistics", "wireguard.resolveApiAddresses", "openvpn.disconnect",
                             "wireguard.suspendForMigration", "openvpn.deleteProfile"}) {
    seeds.emplace_back(std::string("call-") + method, Call(method));
  }
  const std::vector<Field> protection{B("killSwitch", true), B("dnsProtection", false), B("webRtcProtection", true),
                                      T("splitTunnelMode", "exclude"),
                                      L("splitTunnelRoutes", {"203.0.113.0/24", "2001:db8::/32"}),
                                      B("splitTunnelLan", true)};
  seeds.emplace_back("call-prepare", Call("wireguard.prepareConnection", &protection));
  const std::vector<Field> account{T("accountId", "00000000-0000-4000-8000-000000000001")};
  seeds.emplace_back("call-identity", Call("wireguard.prepareIdentityForAccount", &account));
  const std::vector<Field> identity{T("accountId", "account-1"), T("deviceId", "device-1")};
  seeds.emplace_back("call-csr", Call("openvpn.getOrCreateCsr", &identity));
  const std::vector<Field> wireguard{
      T("deviceId", "device-1"), T("address", "10.64.0.2/32"), L("addresses", {"10.64.0.2/32", "fd00::2/128"}),
      T("serverPublicKey", std::string(43, 'A') + "="), T("endpoint", "vpn.example.net:51820"),
      L("dns", {"10.64.0.1"}), L("allowedIps", {"0.0.0.0/0", "::/0"}), B("killSwitch", true)};
  seeds.emplace_back("call-wireguard-connect", Call("wireguard.connect", &wireguard));
  const auto certificate = ReadFileText(fixtures / "valid.pem");
  const auto ca = ReadFileText(fixtures / "root.pem") + ReadFileText(fixtures / "intermediate.pem");
  if (certificate.empty() || ca.empty()) Fail("TLS fixtures missing for broker seeds");
  const std::vector<Field> openvpn{
      T("certificatePem", certificate), T("caCertificatePem", ca),
      T("tlsCryptV2ClientKey", "-----BEGIN OpenVPN tls-crypt-v2 client key-----\nAAAA\n"
                               "-----END OpenVPN tls-crypt-v2 client key-----\n"),
      T("endpoint", "vpn.example.net:1194"), T("address", "10.65.0.2/32"), L("dns", {"10.65.0.1"}),
      T("serverName", "vpn.example.net"), B("remoteCertTlsServer", true), L("ciphers", {"AES-256-GCM"}),
      B("ipv6Enabled", false)};
  seeds.emplace_back("call-openvpn-import", Call("openvpn.importAndConnect", &openvpn));
  // Responses: success with a status map, error with/without message,
  // aligned float64 and int64 values.
  Bytes success{0};
  Map(&success, {B("active", true), B("killSwitch", false), T("phase", "tunnel")});
  seeds.emplace_back("reply-success-map", success);
  Bytes error{1};
  String(&error, "storage_error");
  String(&error, "Unavailable");
  Null(&error);
  seeds.emplace_back("reply-error", error);
  Bytes error_null{1};
  String(&error_null, "invalid_request");
  Null(&error_null);
  Null(&error_null);
  seeds.emplace_back("reply-error-null", error_null);
  Bytes numbers{0, 12, 3, 4, 1, 2, 3, 4, 5, 6, 7, 8, 6, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xf0, 0x3f, 3, 1, 0, 0, 0};
  seeds.emplace_back("reply-numbers", numbers);
  Bytes nested{0};
  for (int depth = 0; depth < 8; ++depth) {
    nested.push_back(12);
    nested.push_back(1);
  }
  nested.push_back(0);
  seeds.emplace_back("reply-nested", nested);
  for (const auto& [name, bytes] : seeds) {
    Seed("broker_protocol", name, bytes);
    Seed("broker_codec", name, bytes);
  }
}

// --- DNS ----------------------------------------------------------------------
void Put16(Bytes* out, uint16_t value) {
  out->push_back(static_cast<uint8_t>(value >> 8));
  out->push_back(static_cast<uint8_t>(value));
}
Bytes Response(const std::string& host, bool ipv6, uint16_t id, uint16_t flags,
               const std::vector<Bytes>& answers) {
  auto packet = fuzevpn::bootstrap::QueryForHost(id, ipv6, host);
  if (packet.empty()) {
    Fail("cannot build DNS seed for " + host);
    return {};
  }
  packet[2] = static_cast<uint8_t>(flags >> 8);
  packet[3] = static_cast<uint8_t>(flags);
  packet[6] = 0;
  packet[7] = static_cast<uint8_t>(answers.size());
  for (const auto& answer : answers) packet.insert(packet.end(), answer.begin(), answer.end());
  return packet;
}
// Answer owned by the question name (compression pointer to offset 12).
Bytes Answer(uint16_t type, const Bytes& rdata, uint16_t owner_pointer = 0xc00c) {
  Bytes out;
  Put16(&out, owner_pointer);
  Put16(&out, type);
  Put16(&out, 1);
  out.insert(out.end(), {0, 0, 0x0e, 0x10});
  Put16(&out, static_cast<uint16_t>(rdata.size()));
  out.insert(out.end(), rdata.begin(), rdata.end());
  return out;
}
Bytes Name(const std::string& host) {
  Bytes out;
  for (size_t start = 0; start <= host.size();) {
    const auto dot = host.find('.', start);
    const auto end = dot == std::string::npos ? host.size() : dot;
    out.push_back(static_cast<uint8_t>(end - start));
    out.insert(out.end(), host.begin() + start, host.begin() + end);
    if (dot == std::string::npos) break;
    start = dot + 1;
  }
  out.push_back(0);
  return out;
}

void DnsSeeds() {
  // Controls for ParseOne, in read order: mode(even), ipv6, public_only,
  // with_alias, host pick (4 bytes), "use random id" flag, random id (2), pad.
  const auto parse_one = [](const Bytes& packet, bool ipv6, bool public_only, bool alias, uint8_t host) {
    Bytes controls{0, static_cast<uint8_t>(ipv6), static_cast<uint8_t>(public_only), static_cast<uint8_t>(alias),
                   host, 0, 0, 0, 0, 0, 0};
    controls.resize(17, 0);
    return WithControls(packet, controls);
  };
  const Bytes v4_public{93, 184, 216, 34}, v4_private{10, 0, 0, 1};
  const Bytes v6{0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1};
  Seed("dns_response", "a-public", parse_one(Response("api.fuzevpn.com", false, 0x1234, 0x8180,
                                                      {Answer(1, v4_public), Answer(1, v4_private)}),
                                             false, true, false, 0));
  Seed("dns_response", "aaaa", parse_one(Response("api.fuzevpn.com", true, 0x4321, 0x8180, {Answer(28, v6)}),
                                         true, true, false, 0));
  // CNAME chain: question -> edge.example.net -> address.
  auto alias = Name("edge.example.net");
  Bytes cname_answer = Answer(5, alias);
  const uint16_t alias_offset = static_cast<uint16_t>(12 + Name("vpn.example.net").size() + 4 + 12);
  Seed("dns_response", "cname-chain",
       parse_one(Response("vpn.example.net", false, 7, 0x8180,
                          {cname_answer, Answer(1, v4_private, static_cast<uint16_t>(0xc000 | alias_offset))}),
                 false, false, true, 1));
  Seed("dns_response", "cname-only",
       parse_one(Response("vpn.example.net", false, 9, 0x8180, {cname_answer}), false, false, true, 1));
  Seed("dns_response", "truncated", parse_one(Response("a.b", false, 1, 0x8380, {}), false, false, false, 2));
  // Lookup mode: odd mode byte, then 16-bit packet lengths before each packet.
  Bytes lookup;
  const auto first = Response("vpn.example.net", false, 0x1234, 0x8180, {cname_answer});
  const auto second = Response("edge.example.net", false, 0x1235, 0x8180, {Answer(1, v4_private)});
  lookup.insert(lookup.end(), first.begin(), first.end());
  lookup.insert(lookup.end(), second.begin(), second.end());
  Bytes controls{1};
  for (const auto& packet : {first, second}) {
    controls.push_back(static_cast<uint8_t>(packet.size()));
    controls.push_back(static_cast<uint8_t>(packet.size() >> 8));
  }
  // Exactly 8 trailing control bytes end the packet loop: public_only=false,
  // then host pick 1 ("vpn.example.net").
  controls.insert(controls.end(), {0, 1, 0, 0, 0, 0, 0, 0});
  Seed("dns_response", "lookup-cname", WithControls(lookup, controls));

  // Split-tunnel resolver. Controls for a query: mode 0, reply code.
  const auto query = Response("vpn.example.net", false, 0x1234, 0x0100, {});
  auto edns = query;
  edns[11] = 1;  // One additional record: OPT, 1232-byte UDP payload.
  edns.insert(edns.end(), {0, 0, 41, 0x04, 0xd0, 0, 0, 0, 0, 0, 0});
  Seed("split_dns", "query", WithControls(query, {0, 2}));
  Seed("split_dns", "query-edns", WithControls(edns, {0, 5}));
  // Controls for a reply: mode 1, forged(7), inclusion, IPv6 allowed.
  const auto addresses = Response("vpn.example.net", false, 7, 0x8180,
      {cname_answer, Answer(1, v4_public, static_cast<uint16_t>(0xc000 | alias_offset)), Answer(28, v6)});
  Seed("split_dns", "reply-exclude", WithControls(addresses, {1, 0, 0, 1}));
  Seed("split_dns", "reply-include", WithControls(addresses, {1, 0, 1, 0}));
  Seed("split_dns", "reply-forged", WithControls(addresses, {1, 7, 0, 1}));
  // HTTPS record: priority 1, target ".", ipv4hint and ipv6hint.
  Bytes hints{0, 1, 0, 0, 4, 0, 4, 93, 184, 216, 34, 0, 6, 0, 16};
  hints.insert(hints.end(), v6.begin(), v6.end());
  Seed("split_dns", "reply-https-hints",
       WithControls(Response("vpn.example.net", false, 7, 0x8180, {Answer(65, hints)}), {1, 0, 0, 1}));
  // Forwarding: mode 2, server count (4 bytes), then the size of each packet.
  const auto failure = Response("example.com", false, 0, 0x8182, {});
  const auto truncated = Response("example.com", false, 0, 0x8380, {});
  const auto resolved = Response("example.com", false, 0, 0x8180, {Answer(1, v4_public)});
  Bytes exchanges, forward{2, 2, 0, 0, 0};
  for (const auto& packet : {failure, truncated, resolved}) {
    exchanges.insert(exchanges.end(), packet.begin(), packet.end());
    forward.push_back(static_cast<uint8_t>(packet.size()));
    forward.push_back(static_cast<uint8_t>(packet.size() >> 8));
  }
  Seed("split_dns", "forward-failure-then-tcp", WithControls(exchanges, forward));
}

// --- Connection request (texts the broker reads before a connection) --------
void ConnectionRequestSeeds() {
  const auto seed = [](const char* name, const std::string& text, const Bytes& controls) {
    Seed("connection_request", name, WithControls(Text(text), controls));
  };
  // Controls in read order: part, its options, then one byte per field. 3
  // replaces the valid value by a "\\n"-terminated text from the front.
  seed("server-wireguard", "", {0, 0, 0});
  seed("server-openvpn", "", {0, 0, 1});
  seed("server-attested", "", {0, 1, 0});
  seed("server-local-endpoint", "127.0.0.1:51820\\n", {0, 0, 0, 3});
  seed("relay-raw", "", {1, 0});
  seed("relay-xhttp", "", {1, 1});
  seed("relay-ipv6", "2001:db8::7\\n", {1, 0, 0, 0, 3});
  seed("relay-quote", "www.example.net\",\"x\":\"\\n", {1, 0, 0, 0, 0, 0, 3});
  // The number of applications takes 4 bytes.
  seed("apps", "Browser\\nBROWSER\\nmail\\n", {2, 3, 0, 0, 0});
  seed("apps-protected", "C:\\\\Windows\\\\explorer.exe\\n", {2, 1, 0, 0, 0, 3});
  seed("helper-amneziawg", "READY 42\nPROBE\nSTATS 1767225600 10 20\n", {3, 0});
  seed("helper-amneziawg-error", "READY 42\nERROR engine_stopped\n", {3, 0});
  seed("helper-stealth", "READY 51820\nERROR network\n", {3, 1});
}

// --- ZIP (same layout as windows/tests/portable_update_test.cpp) ------------
void U16(Bytes* bytes, unsigned value) {
  bytes->push_back(static_cast<uint8_t>(value));
  bytes->push_back(static_cast<uint8_t>(value >> 8));
}
void U32(Bytes* bytes, uint32_t value) {
  U16(bytes, value & 0xffff);
  U16(bytes, value >> 16);
}
uint32_t Crc(const std::string& text) {
  uint32_t crc = 0xffffffffu;
  for (unsigned char byte : text) {
    crc ^= byte;
    for (unsigned bit = 0; bit < 8; ++bit) crc = (crc >> 1) ^ (0xedb88320u & (0u - (crc & 1)));
  }
  return crc ^ 0xffffffffu;
}
struct ZipEntry {
  std::string name, content = "hello";
  uint16_t method = 0, flags = 0;
  Bytes compressed;
};
Bytes Zip(const std::vector<ZipEntry>& entries) {
  Bytes bytes, central;
  for (const auto& entry : entries) {
    const auto offset = static_cast<uint32_t>(bytes.size());
    const bool directory = !entry.name.empty() && entry.name.back() == '/';
    const std::string content = directory ? std::string() : entry.content;
    const auto compressed = entry.method == 0 ? Bytes(content.begin(), content.end()) : entry.compressed;
    const auto crc = directory ? 0u : Crc(content);
    const auto expanded = static_cast<uint32_t>(content.size());
    U32(&bytes, 0x04034b50); U16(&bytes, 20); U16(&bytes, entry.flags); U16(&bytes, entry.method);
    U32(&bytes, 0); U32(&bytes, (entry.flags & 8) ? 0 : crc);
    U32(&bytes, (entry.flags & 8) ? 0 : static_cast<uint32_t>(compressed.size()));
    U32(&bytes, (entry.flags & 8) ? 0 : expanded);
    U16(&bytes, static_cast<unsigned>(entry.name.size())); U16(&bytes, 0);
    bytes.insert(bytes.end(), entry.name.begin(), entry.name.end());
    bytes.insert(bytes.end(), compressed.begin(), compressed.end());
    if (entry.flags & 8) {
      U32(&bytes, 0x08074b50); U32(&bytes, crc);
      U32(&bytes, static_cast<uint32_t>(compressed.size())); U32(&bytes, expanded);
    }
    U32(&central, 0x02014b50); U16(&central, 20); U16(&central, 20);
    U16(&central, entry.flags); U16(&central, entry.method); U32(&central, 0);
    U32(&central, crc); U32(&central, static_cast<uint32_t>(compressed.size())); U32(&central, expanded);
    U16(&central, static_cast<unsigned>(entry.name.size())); U16(&central, 0);
    U16(&central, 0); U16(&central, 0); U16(&central, 0);
    U32(&central, directory ? 0x10u : 0u); U32(&central, offset);
    central.insert(central.end(), entry.name.begin(), entry.name.end());
  }
  const auto central_offset = static_cast<uint32_t>(bytes.size());
  bytes.insert(bytes.end(), central.begin(), central.end());
  U32(&bytes, 0x06054b50); U16(&bytes, 0); U16(&bytes, 0);
  U16(&bytes, static_cast<unsigned>(entries.size())); U16(&bytes, static_cast<unsigned>(entries.size()));
  U32(&bytes, static_cast<uint32_t>(central.size())); U32(&bytes, central_offset); U16(&bytes, 0);
  return bytes;
}

void ZipSeeds() {
  Seed("zip_archive", "stored", Zip({{"FuzeVPN/data/example.txt"}}));
  ZipEntry deflate{"FuzeVPN/deflated.txt"};
  deflate.method = 8;
  deflate.compressed = {0xcb, 0x48, 0xcd, 0xc9, 0xc9, 0x07, 0x00};  // raw DEFLATE of "hello"
  Seed("zip_archive", "deflate", Zip({deflate}));
  deflate.flags = 8;
  Seed("zip_archive", "data-descriptor", Zip({deflate}));
  Seed("zip_archive", "tree", Zip({{"FuzeVPN/"}, {"FuzeVPN/data/"}, {"FuzeVPN/data/a.txt"}, {"FuzeVPN/b.txt"}}));
  ZipEntry utf8{"FuzeVPN/name.txt"};
  utf8.flags = 0x0800;
  Seed("zip_archive", "utf8-flag", Zip({utf8}));
}

// --- Portable manifest / inventory / version --------------------------------
void ManifestSeeds() {
  const std::string hash(64, 'a');
  std::string manifest = "FUZEVPN_RUNTIME_V1\nversion=1.3.1\nipc=1\n";
  for (const std::string name :
       {"fuzevpn-service.exe", "lz4.dll", fuzevpn_architecture::kOpenSslDll, fuzevpn_architecture::kOpenCryptoDll,
        "fuzevpn-tunnel.exe", "tunnel.dll", "wireguard.dll", "concrt140.dll", "msvcp140.dll", "msvcp140_1.dll", "msvcp140_2.dll",
        "msvcp140_atomic_wait.dll", "msvcp140_codecvt_ids.dll", "vcruntime140.dll", "vcruntime140_1.dll",
        "openvpn-dco/NOTICE.md", "openvpn-dco/win10/ovpn-dco.inf", "openvpn-dco/win10/ovpn-dco.cat",
        "openvpn-dco/win10/ovpn-dco.sys", "openvpn-dco/win11/ovpn-dco.inf", "openvpn-dco/win11/ovpn-dco.cat",
        "openvpn-dco/win11/ovpn-dco.sys", "THIRD_PARTY_NOTICES.md", "WIREGUARD_NOTICE.md",
        "licenses/openvpn3-corresponding-source.zip"})
    manifest += "file=1024\t" + hash + "\t" + name + "\n";
  Seed("portable_manifest", "manifest", Prefixed(0, Text(manifest)));
  const std::string header = "FUZEVPN_PORTABLE_V1\nversion=1.2.3\n" +
                             std::string(fuzevpn_portable_update::kInventoryExclusions) + "\n";
  std::string inventory = header;
  for (const char* name : {"data/app.so", "data/flutter_assets/AssetManifest.bin", "plugins/frontend.dll",
                           "frontend.txt"})
    inventory += "file=18\t" + hash + "\t" + name + "\n";
  Seed("portable_manifest", "inventory", Prefixed(1, Text(inventory)));
  Seed("portable_manifest", "inventory-reserved", Prefixed(1, Text(header + "file=1\t" + hash + "\tdata/CON.txt\n")));
  for (const char* version : {"1.3.1", "255.255.65535", "0.0.0", "01.2.3", "1.2.3.4"})
    Seed("portable_manifest", std::string("version-") + version, Prefixed(2, Text(version)));
  // Minimal PE32+ headers (selector 3) for both supported machines.
  for (const WORD machine : {WORD{IMAGE_FILE_MACHINE_AMD64}, WORD{IMAGE_FILE_MACHINE_ARM64}}) {
    IMAGE_DOS_HEADER dos{};
    dos.e_magic = IMAGE_DOS_SIGNATURE;
    dos.e_lfanew = sizeof(dos);
    IMAGE_NT_HEADERS64 nt{};
    nt.Signature = IMAGE_NT_SIGNATURE;
    nt.FileHeader.Machine = machine;
    nt.FileHeader.NumberOfSections = 1;
    nt.FileHeader.SizeOfOptionalHeader = sizeof(IMAGE_OPTIONAL_HEADER64);
    nt.FileHeader.Characteristics = IMAGE_FILE_EXECUTABLE_IMAGE | IMAGE_FILE_LARGE_ADDRESS_AWARE;
    nt.OptionalHeader.Magic = IMAGE_NT_OPTIONAL_HDR64_MAGIC;
    IMAGE_SECTION_HEADER section{};
    std::memcpy(section.Name, ".text", 5);
    Bytes image{3};
    const auto append = [&image](const void* data, size_t size) {
      const auto* bytes = static_cast<const uint8_t*>(data);
      image.insert(image.end(), bytes, bytes + size);
    };
    append(&dos, sizeof(dos));
    append(&nt, sizeof(nt));
    append(&section, sizeof(section));
    Seed("portable_manifest", "pe-" + std::to_string(machine), image);
  }
}

// --- Persisted records -------------------------------------------------------
void RecordSeeds() {
  fuzevpn::OpenVpnIdentityRecord identity;
  identity.key = "-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n";
  identity.csr = "-----BEGIN CERTIFICATE REQUEST-----\nAAAA\n-----END CERTIFICATE REQUEST-----\n";
  identity.account = "account-1";
  identity.device = "device-1";
  Seed("persisted_records", "identity", Prefixed(0, Text(identity.Encode())));
  fuzevpn_network_persistence::Intent intent;
  intent.user = "S-1-5-21-1004336348-1177238915-682003330-1001";
  Seed("persisted_records", "intent", Prefixed(1, fuzevpn_network_persistence::Encode(intent)));
  intent.session_user = "S-1-5-21-1004336348-1177238915-682003330-1002";
  Seed("persisted_records", "intent-session", Prefixed(1, fuzevpn_network_persistence::Encode(intent)));
  intent.session_user.clear();
  intent.wireguard = false;
  intent.dns = false;
  Seed("persisted_records", "intent-openvpn", Prefixed(1, fuzevpn_network_persistence::Encode(intent)));
  // A connection attempt whose tunnel never came up: no persisted owner.
  intent.established = false;
  Seed("persisted_records", "intent-pending", Prefixed(1, fuzevpn_network_persistence::Encode(intent)));
  fuzevpn_diagnostics::State state;
  state.account = "account-1";
  state.automatic_consent = true;
  state.last_seen = 1767225600000ll;
  fuzevpn_diagnostics::Report report;
  report.id = "0123abcd-0000-4000-8000-00000000abcd";
  report.body = Text("{\"schema\":1}");
  report.created_at = 1767225600000ll;
  report.expires_at = report.created_at + fuzevpn_diagnostics::kHourMs;
  report.manual = false;
  report.attempts = 1;
  report.terminal_code = "rate_limited";
  state.reports.push_back(report);
  state.rate_attempts.push_back({1767225600000ll, true});
  Bytes queue;
  if (!fuzevpn_diagnostics::Encode(state, &queue)) Fail("diagnostics queue seed rejected by Encode");
  Seed("persisted_records", "diagnostics-queue", Prefixed(2, queue));
  fuzevpn_diagnostics::State empty;
  Bytes empty_queue;
  if (!fuzevpn_diagnostics::Encode(empty, &empty_queue)) Fail("empty diagnostics queue rejected by Encode");
  Seed("persisted_records", "diagnostics-empty", Prefixed(2, empty_queue));
  for (const wchar_t* version : {L"2.8.14.0", L"2.8.13.65535", L"65535.65535.65535.65535"}) {
    Bytes utf16{3};
    for (const wchar_t* c = version; *c; ++c) {
      utf16.push_back(static_cast<uint8_t>(*c));
      utf16.push_back(static_cast<uint8_t>(*c >> 8));
    }
    Seed("persisted_records", "driver-" + std::to_string(utf16.size()), utf16);
  }
}

// --- Network text -----------------------------------------------------------
void NetworkTextSeeds() {
  // The text is read from the front until the end of the input once the
  // controls (mode byte, then mode-specific values) have been taken from the
  // end, so no padding may follow it.
  const auto text_mode = [](uint8_t mode, const std::string& text, Bytes controls = {}) {
    controls.insert(controls.begin(), mode);
    return WithControls(Text(text), controls);
  };
  for (const char* prefix : {"203.0.113.0/24", "10.0.0.1", "2001:db8::/32", "fe80::1", "::", "1:2:3:4:5:6:7:8/128"})
    Seed("network_text", std::string("prefix-") + std::to_string(std::hash<std::string>{}(prefix) % 100000),
         text_mode(0, prefix));
  for (const char* endpoint : {"vpn.example.net:51820", "[2001:db8::1]:443", "203.0.113.7:1194", "1.2.3:80"})
    Seed("network_text", std::string("endpoint-") + std::to_string(std::hash<std::string>{}(endpoint) % 100000),
         text_mode(2, endpoint));
  for (const char* host : {"api.fuzevpn.com", "API.FuzeVPN.com.", "a-b.c-d.example"})
    Seed("network_text", std::string("host-") + std::to_string(std::hash<std::string>{}(host) % 100000),
         text_mode(3, host, {0x34, 0x12, 0}));  // query id, then ipv6=false
  for (const char* value : {"10.64.0.1", "fd00::2/128", "fc00::1/128"})
    Seed("network_text", std::string("validator-") + std::to_string(std::hash<std::string>{}(value) % 100000),
         text_mode(4, value));
  // Policy: controls = mode(1), split mode pick (4 bytes, 2=exclude /
  // 3=include), allow_lan, ipv6_enabled, range count (4 bytes); the ranges
  // and the endpoint are "\\n"-terminated front strings.
  for (const uint8_t split : {uint8_t{2}, uint8_t{3}}) {
    const Bytes controls{1, split, 0, 0, 0, 1, 1, 3, 0, 0, 0};
    Seed("network_text", "policy-" + std::to_string(split),
         WithControls(Text("203.0.113.0/24\\n2001:db8::/32\\n10.64.0.0/16\\n198.51.100.7\\n"), controls));
  }
}

// --- TLS --------------------------------------------------------------------
void TlsSeeds(const fs::path& fixtures) {
  std::error_code error;
  size_t count = 0;
  for (const auto& entry : fs::directory_iterator(fixtures, error)) {
    if (entry.path().extension() != ".pem") continue;
    const auto pem = ReadFileText(entry.path());
    DWORD length = 0;
    if (!CryptStringToBinaryA(pem.data(), static_cast<DWORD>(pem.size()), CRYPT_STRING_BASE64HEADER, nullptr,
                              &length, nullptr, nullptr)) {
      Fail("cannot decode TLS fixture " + entry.path().filename().string());
      continue;
    }
    Bytes der(length);
    CryptStringToBinaryA(pem.data(), static_cast<DWORD>(pem.size()), CRYPT_STRING_BASE64HEADER, der.data(), &length,
                         nullptr, nullptr);
    der.resize(length);
    der.push_back(0);  // selector: exact API host name
    Seed("tls_certificate", entry.path().stem().string(), der);
    ++count;
  }
  if (error || count == 0) Fail("no TLS fixtures found in " + fixtures.string());
}

// --- PEM armor (OpenVPN credentials) ----------------------------------------
// The last byte is the mode: bits 0-1 select the profile (0 certificate,
// 1 CA bundle, 2 private key, 3 tls-crypt-v2 key), 0x10 adds a too-small
// size limit, 0x20 the well-formed round trip, 0x40 CRLF for that round trip.
std::string Armored(const std::string& label, size_t bytes, uint8_t salt, const char* eol = "\n") {
  Bytes raw(bytes);
  for (size_t index = 0; index < raw.size(); ++index) raw[index] = static_cast<uint8_t>(index * 131 + salt);
  DWORD length = 0;
  const DWORD flags = CRYPT_STRING_BASE64 | CRYPT_STRING_NOCRLF;
  std::string encoded;
  if (CryptBinaryToStringA(raw.data(), static_cast<DWORD>(raw.size()), flags, nullptr, &length)) {
    encoded.resize(length);
    if (!CryptBinaryToStringA(raw.data(), static_cast<DWORD>(raw.size()), flags, encoded.data(), &length))
      encoded.clear();
    encoded.resize(std::min<size_t>(length, encoded.size()));
  }
  while (!encoded.empty() && encoded.back() == '\0') encoded.pop_back();
  if (encoded.empty()) Fail("cannot encode a PEM seed");
  std::string text = "-----BEGIN " + label + "-----" + eol;
  for (size_t offset = 0; offset < encoded.size(); offset += 64) text += encoded.substr(offset, 64) + eol;
  return text + "-----END " + label + "-----" + eol;
}

std::string Crlf(const std::string& text) {
  std::string result;
  for (const char c : text) {
    if (c == '\n') result.push_back('\r');
    result.push_back(c);
  }
  return result;
}

void PemSeeds(const fs::path& fixtures) {
  const auto with_mode = [](const std::string& text, uint8_t mode) { return WithControls(Text(text), {mode}); };
  const auto leaf = ReadFileText(fixtures / "valid.pem");
  const auto root = ReadFileText(fixtures / "root.pem");
  const auto intermediate = ReadFileText(fixtures / "intermediate.pem");
  if (leaf.empty() || root.empty() || intermediate.empty()) Fail("TLS fixtures missing for PEM seeds");
  Seed("pem_armor", "certificate", with_mode(leaf, 0));
  Seed("pem_armor", "certificate-crlf", with_mode(Crlf(leaf), 0));
  Seed("pem_armor", "certificate-tight-limit", with_mode(leaf, 0x10));
  Seed("pem_armor", "ca-bundle", with_mode(root + intermediate, 1));
  Seed("pem_armor", "ca-bundle-blank-lines", with_mode(root + "\n\n" + intermediate + "\n", 1));
  Seed("pem_armor", "two-blocks-single-profile", with_mode(root + intermediate, 0));
  const auto key = Armored("PRIVATE KEY", 138, 7);  // PKCS#8 P-256 key size
  Seed("pem_armor", "private-key", with_mode(key, 2));
  Seed("pem_armor", "private-key-crlf", with_mode(Crlf(key), 2));
  const auto tls_crypt = Armored("OpenVPN tls-crypt-v2 client key", 593, 11);
  Seed("pem_armor", "tls-crypt-v2", with_mode(tls_crypt, 3));
  Seed("pem_armor", "tls-crypt-v2-padding", with_mode(Armored("OpenVPN tls-crypt-v2 client key", 592, 3), 3));
  // Near misses that must be refused.
  Seed("pem_armor", "bare-cr", with_mode("-----BEGIN CERTIFICATE-----\rMIIB\n-----END CERTIFICATE-----\n", 0));
  Seed("pem_armor", "inner-padding", with_mode("-----BEGIN CERTIFICATE-----\nMI==MIIB\n-----END CERTIFICATE-----\n", 0));
  Seed("pem_armor", "trailing-text", with_mode(leaf + "junk\n", 0));
  Seed("pem_armor", "wrong-label", with_mode(key, 3));
  Seed("pem_armor", "long-line", with_mode("-----BEGIN PRIVATE KEY-----\n" + std::string(68, 'A') +
                                               "\n-----END PRIVATE KEY-----\n", 2));
  // Raw bytes for the well-formed round trip (LF and CRLF).
  Seed("pem_armor", "round-trip", with_mode(std::string("\x30\x82\x01\x0a\x02\x82\x01\x01\x00", 9), 0x22));
  Seed("pem_armor", "round-trip-crlf", with_mode(std::string(200, '\x5a'), 0x63));
}

void SnapshotSeeds() {
  Seed("diagnostics_snapshot", "zeros", Bytes(256, 0));
  Seed("diagnostics_snapshot", "ones", Bytes(256, 0xff));
  Bytes alternating(256);
  for (size_t index = 0; index < alternating.size(); ++index) alternating[index] = static_cast<uint8_t>(index * 37);
  Seed("diagnostics_snapshot", "pattern", alternating);
}

}  // namespace

int wmain(int argc, wchar_t** argv) {
  if (argc != 3) {
    std::fprintf(stderr, "usage: fuzevpn_fuzz_seed_corpus <output-directory> <tls-fixture-directory>\n");
    return 2;
  }
  g_output = fs::path(argv[1]);
  const fs::path fixtures(argv[2]);
  std::error_code error;
  for (const char* corpus : {"broker_protocol", "broker_codec", "dns_response", "zip_archive", "portable_manifest",
                             "persisted_records", "network_text", "tls_certificate", "diagnostics_snapshot",
                             "pem_armor", "split_dns", "connection_request"}) {
    fs::remove_all(g_output / corpus, error);
    fs::create_directories(g_output / corpus, error);
    if (error) Fail(std::string("cannot create corpus directory ") + corpus);
  }
  BrokerSeeds(fixtures);
  DnsSeeds();
  ConnectionRequestSeeds();
  ZipSeeds();
  ManifestSeeds();
  RecordSeeds();
  NetworkTextSeeds();
  TlsSeeds(fixtures);
  PemSeeds(fixtures);
  SnapshotSeeds();
  return g_failed ? 1 : 0;
}

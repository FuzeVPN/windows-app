# Diagnostics and bug reports

FuzeVPN provides local operation traces and an optional diagnostic report flow.
These are separate from account authentication and VPN connection actions.

The local trace records timestamps and bounded identifiers for areas, events
and result codes. Startup, local storage, session recovery, native observations
and update operations record their individual stages. HTTPS requests record
native resolution, each TCP/TLS attempt, request transmission, response receipt,
body reading and JSON decoding, with correlated request identifiers and durations.
Persistent socket errors carry a connection identifier rather than attributing
the error to the request that originally opened the connection.
Observed HTTP statuses and numeric Windows errors are retained; a locally
synthesized error is never presented as an HTTP response from the server.
TLS failures classify the detail from both Dart exception fields into fixed
references (issuer missing, expired certificate, hostname mismatch and others).
Their BoringSSL status is labelled `tls_error`, not a Windows error code.
For a missing issuer on the fixed API host, Windows builds and verifies the
certificate chain in a background worker. Dart's bad-certificate callback can
provide the failing issuer rather than the server leaf. An explicitly marked
CA requires strict BASE chain policy and server-authentication usage; a server
leaf requires SSL policy with the exact API hostname. Only successful policy
verification can return a distinct, trusted, self-signed root. The client then
creates a fresh trust context and performs at most one new TLS handshake,
which verifies the actual server leaf, chain and hostname before any HTTP data.
A failed Windows check, unavailable bridge, cancellation or rejected retry
never permits HTTP traffic. The local trace includes verification/retry stages,
numeric trust status and fixed certificate roles (`ca_chain` or
`server_certificate`); certificate contents are never included in the trace
or diagnostic report.
Each address attempt is retained even if a later attempt fails differently.
Its API rejects arbitrary messages and does not accept
tokens, keys, tunnel configurations or raw API bodies. On Windows it lives in
`%LOCALAPPDATA%\FuzeVPN\diagnostic.log` and rotates at a bounded size.

From version **1.0.7**, **Diagnostics** has one **Diagnostic** action. It runs
available checks, reads the bounded current and rotated application trace,
collects the sanitized native trace, and queries the Windows Service Control
Manager directly. It prepares one complete report, with the checks, the
service state, traffic counters and technical logs. The complete report always
stays on the device until the user presses **Send**, once per collected report,
which is why it is tagged `manual`. The automatic switch in the **Diagnostics**
tab covers only short error reports, which carry no traffic counters or logs;
up to 1.3.1, the switch also sent the complete report as soon as it was
collected.
**Copy** places the complete document on the clipboard, with or without an
account. The service observation remains available when the broker is broken;
it does not start a service, elevate, disconnect or repair the VPN. During a VPN
operation, checks that cannot safely run are explicitly marked as unavailable,
while the passive evidence is still collected. No PowerShell command or manual
log-file retrieval is required.
When the service answers but its passive reads take more than seven seconds,
the report keeps that answer and marks the missing measures `unknown` with
`request_timeout`. Only a service that does not answer at all within nine
seconds leaves the engine state itself unknown.

The same complete document appears inline and can be selected or copied with
the normal text context menu. Without an account it can still be collected and
copied; the application then asks to sign in and run the diagnostic again,
because signing in clears the displayed report.
Offline delivery retains the exact frozen report in the existing bounded queue.
A queued report that a newer version no longer accepts is removed on its own:
the consent and the other reports stay available.
The queue also works when the Windows profile was moved to another local disk
and is reached through a junction. The folders of the application itself are
never followed through a link. A profile on a network or removable drive, or on
a volume mounted in a folder without a drive letter, has no queue: the report
can then only be copied.
When the Windows clock goes back more than five minutes before the last time
recorded in the queue, the queued reports are deleted and the automatic consent
is withdrawn, once. New reports and a new consent are accepted at the corrected
time, and the switch shows the consent that was stored.
Without any other change, the queue file is written at most once an hour to
record the time, and only while a report, a consent or a delay is stored.
Failed automatic attempts are spaced by a growing delay. **Retry** skips that
delay; a `Retry-After` from the server and the hourly attempt budget still
apply, and the report then shows how long it waits. After five automatic
attempts, or while the account must sign in again, the report no longer leaves
on its own: both its card and the main message say what to do.
A page that a filter sends in place of the API neither refuses a report nor
asks to sign in again: the report leaves once the API answers.
It is marked received only after a valid server receipt. A missing, unreadable,
rejected or timed-out source is identified in the report and does not erase the
other sources. Current and persisted application events are deduplicated and
merged with native events in a timestamped timeline with an explicit source.

Starting a new collection clears the preceding checks and repair actions. A
busy report has no check results: the main message says that the checks could
not run and asks to run the diagnostic again after the operation. A report
whose checks failed to run is announced as incomplete, also after finishing a
disconnection. Otherwise, finishing a disconnection creates a fresh manual
report with the repair outcome, available for explicit delivery by the same
account. Signing in, signing out or changing
accounts clears the displayed report. The results show when the diagnostic ran,
and say so once the VPN is no longer in the state they describe: after any
connection command, or when the observed state, protection or kill switch
setting differs.

### Log of the WireGuard component

The WireGuard tunnel service, also used by Stealth, writes a log of its own:
`%ProgramData%\FuzeVPN\Runtime\WireGuard\log.bin`. It holds up to 2,048 dated
lines, with the time of each handshake and the address of the server (the
local relay with Stealth). Only administrators and the system can read it. It
never enters a report or the local trace. FuzeVPN deletes it as soon as the
tunnel stops. After a power cut or an abrupt end, the next start of the service,
or of the VPN engine of a portable copy, deletes it.

### Local trace and export scope

The version-1 support vocabulary limits the report shown, copied and sent.
The application keeps additional detail in the local trace.

- AmneziaWG shares the WireGuard channel. Its protocol is reported as
  `unknown` until the contract supports it. Its `amneziawg` trace entries
  stay local. The runtime snapshot can include counters for the active engine.
- Stealth uses the `wireguard` area and protocol in local traces and
  reports. The counters belong to the WireGuard peer. Entry credentials,
  REALITY keys and XHTTP paths are excluded from both. A connection that
  fails on every entry leaves one `native_connect_failed` line with the last
  cause; an entry or a protocol that another one replaced leaves none.
- The native log names the connection, preparation, key and reset requests of
  AmneziaWG, the Stealth connection and the reconnection of each engine. These
  names stay local; a report carries the cause of a failure as `native_error`.
- WireGuard candidate counts, handshake details, per-attempt byte counters
  and timings specific to a candidate stay local. A failed final candidate
  can provide a `connect_failed` event with the stage and overall timing.
  Successful attempts and intermediate candidate failures are omitted.
- OpenVPN traffic uses the same transport counters as the connection view.
  Unavailable counters are omitted.
- Fine-grained protected-storage stages stay local. The report can contain
  the storage category and a numeric Windows error.
- The native resolver's `split_tunnel_domains` events, including attachment,
  listener and cleanup outcomes, stay in the local native trace. Neither
  domain names nor resolver event details are included in support reports.
- Excluded application paths stay in the local preferences and the service
  request. A connection or reconnect reports the aggregate state in
  `splitTunnelAppsState` and retains the legacy `splitTunnelAppsUnavailable`
  warning flag. Traces and support reports contain no application path.

When another Windows session owns the VPN, or when no runtime runs under a
retained protection, the window reads the native state again every four
seconds. Such a read is traced only when its outcome differs from the read
before, so that it cannot push the other lines out of the bounded trace.

Local observations are scoped to one collection. A late observation cannot
be reused by the next collection.

Complete manual Windows reports add the closed **`windows.support`** extension
to **`POST /v1/diagnostics`**, with source availability, service state and exit
codes, component versions and the merged timeline. Existing version-1 fields,
automatic simple reports, account authentication, idempotence and retention stay
as defined by the diagnostic contract. **Deploy server support for this optional
extension before releasing 1.0.7**: an unextended server rejects it with HTTP 400
`invalid_diagnostic`. No reduced report is silently substituted.

Collection is capped at 256 KiB/1,024 application events and 64 KiB/128 native
events, with an explicit truncation/discard count. When the current native log
is shorter than that, the end of the rotated file completes it: a failure logged
just before a rotation stays in the report. A rotated file that is cut short or
cannot be read marks the native log as truncated. Only closed technical
identifiers, numeric measurements and validated timestamps are accepted.
Arbitrary text, credentials, addresses, paths and account data are rejected.
Error cards show the local error reference and any available Windows or
observed HTTP status.
Failures of local runtime, storage or resolution are labelled by that component;
an unsuccessful connection attempt does not by itself establish a server outage.
A delivery failure is announced only for a report of the current account. An
unreadable queue, an unusable environment and a choice that could not be saved
each have their own message.

Diagnostic collection observes native runtime and protection state. Collection
and sharing are controlled through the diagnostic interface and its consent
flow. An unavailable observation is reported as unavailable rather than as
proof of disconnection. A local trace is not a packet capture or proof of a
working VPN tunnel.

Diagnostics never require an account or a VPN connection; only sending a
report requires an account. When readable filters show no FuzeVPN protection,
the tunnel, VPN driver and kill switch checks are marked as not run with their
reason (no active tunnel, active VPN connection required, or kill switch
disabled) rather than as unknown. **Internet access** reuses the
unauthenticated API request. Any HTTP reply passes, even if its body is
unreadable and the API check fails. A network-level failure
fails, and a local resolver, broker or storage failure leaves it not run.
It is also not run while a FuzeVPN protection is held, or may be held, without
a tunnel: its reason then says whether that protection was read as blocking
traffic, as partial, or could not be confirmed. When it was not read as blocking
and another Windows session owns the VPN, the reason names that session instead.

FuzeVPN sends no crash dump. If one of its processes crashes, Windows itself
can write part of that process's memory to its own error report and, depending
on the privacy settings of the PC, send it to Microsoft. The interface, the
service and the WireGuard tunnel ask Windows to leave their heap, where the
session token and the VPN keys live, out of these reports. The stacks remain:
treat a Windows crash dump of FuzeVPN as private.

For a public bug report, include:

- App version, Windows version and x64 or ARM64 architecture.
- Installed, portable or local development mode.
- Steps to reproduce using a test account or synthetic data.
- Expected and observed behaviour, including the displayed error code if present.
- Checks performed and whether the problem occurs in the latest signed release.

Do not attach application-storage exports, account identifiers, tokens, VPN
keys, real tunnel configurations, private API responses or unredacted user
logs. Review screenshots and report content before sharing. Use the private
process in [SECURITY.md](../SECURITY.md) for a potential vulnerability.

Every identifier the application writes is read back through one closed
vocabulary (`lib/core/local_diagnostic_trace.dart`); an unknown one drops its
line and marks the application log as `rejected`. The test
`test/local_trace_vocabulary_test.dart` compares both sides. Identifiers the
backend does not accept stay local, and a report carries the closest version-1
value instead:

| Local trace | Support report |
| --- | --- |
| area `amneziawg` | omitted |
| area `app`, event `uncaught_error`, stages `flutter_framework`, `platform_dispatcher` | area `runtime_state`, event `error`, stage `unknown` |
| event `finished` | `completed`; with the code `superseded`, `skipped`; with `verification_pending`, `deferred`; with `current_session`, omitted |
| event `discarded` | `skipped` |
| event `native_connect_cancelled` | `cancelled` |
| events `device_binding_failed`, `openvpn_profile_release_failed`, `profile_pending_exhausted`, `profile_read_failed`, `profile_revocation_failed` | `failed` |
| event `openvpn_profile_release_started` | `started` |
| event `openvpn_profile_release_completed` | `completed` |
| events `openvpn_profile_release_required`, `profile_pending_wait` | omitted |
| `wfp_*` network protection stages | `network_protection_prepare` |
| `wg_storage_*`, `secure_store_*` storage stages | `storage` |
| stages `server_authorization`, `openvpn_native_exception` | `tunnel_start` |
| stages `preferences_ipv4_only`, `preferences_split_tunnel` | `preferences_security` |
| stage `amneziawg_profile_refresh` | `device_catalogue_refresh` |
| stage `device_binding_storage` | `stored_device_binding` |
| stage `administrator_release` | `disconnect` |
| `tunnel_active` | `login_requires_disconnect` |
| `connection_cancelled`, `diagnostic_cancelled` | `cancelled` |
| `network_unreachable` | `network_error` |
| `stealth_transport_failed` | `tunnel_failure` |
| `api_resolver_invalid_response`, `wireguard_ipv4_unavailable` | `native_operation_failed` |
| `openvpn_client_certificate_rejected` | `certificate_invalid` |
| `split_tunnel_domains_failed`, `split_tunnel_dns_port_in_use`, `split_tunnel_dns_client_stopped` | `network_protection_failed` |
| `portable_file_unavailable`, `portable_folder_unsupported`, `installed_copy_active` | `broker_unavailable` |
| `device_location_locked`, and the update controller's own `check`, `prepare`, `install`, `discard`, `installed`, `portable`, `idle`, `checking`, `downloading`, `installing`, `launched`, `error`, `disabled_for_testing`, `noupdate`, `disabledfortesting` | omitted |
| any other code outside version 1, as the code of an error | `unknown_error` |
| authorization `reason`, `server_request_id` | omitted |

The native log has its own closed vocabulary
(`windows/runner/diagnostics_local.cpp`), and its codes are converted the same
way. When an administrator releases the VPN of another Windows account, the
service writes `releaseRuntime_*` lines of the area `broker` in the profile of
that administrator. A report carries the start as `disconnect_started` and a
failure, with its cause, as `disconnect_failed`. The window that asked for the
release also traces its outcome, with the code `runtime_owned_by_another_user`.

Uncaught Dart errors (framework and platform dispatcher) are recorded by
category only, without message or stack, and the interface keeps running.
`tunnel_active` is an identity change refused while a tunnel or protection is
active, or a connection refused because an OpenVPN engine left running did not
stop, `connection_cancelled` a connection cancelled by the user, and stage
`server_authorization` carries a fixed `reason` when the service refuses a
configuration ([server authorization](server-authorization.md)).
`split_tunnel_domains_failed` is a tunnel that was up, but whose resolver of the
split-tunnel domains did not start. `split_tunnel_dns_port_in_use` and
`split_tunnel_dns_client_stopped` name its two causes the user can act on:
another program holds the local DNS port, or the Windows DNS client is stopped.
Every protocol uses the same three codes. The refusals of the portable helper,
`portable_file_unavailable`, `portable_folder_unsupported` and
`installed_copy_active`, keep their name in the local trace; support reports
carry them as `broker_unavailable` with the Windows error. The last one is
expected and is no incident. The native event `config_removal_failed` (area
`wireguard`) stays in the local native trace; support reports do not carry it
until the backend's closed vocabulary accepts it.

When the OpenVPN driver or its adapter cannot be prepared, the
`connection_attempt_snapshot` event has `failure_before_stop` set to
`openvpn_adapter_failed` and the first Windows error in `first_failed_code`.
`driver_step` names the step that failed (the list is in
`windows/runner/openvpn_dco_driver.h`); for `adapter_not_ready`, the code is
the Device Manager problem code. `driver_step` stays in
`%LOCALAPPDATA%\FuzeVPN\native_diagnostic.log`: reports do not carry it.

Automated tests inject storage and native-bridge doubles. Use an isolated test
profile from [development](development.md) when running them locally.

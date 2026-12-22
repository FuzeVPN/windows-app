# Architecture

The Windows client combines a Flutter interface with native C++ code and
separate processes for privileged operations. The repository publishes the
client; the hosted FuzeVPN API and VPN servers are separate services.

| Area | Source | Responsibility |
| --- | --- | --- |
| Interface and application state | `lib/` | Account, device and location flows, preferences, connection lifecycle and translations |
| Native Flutter channels | `windows/runner/` | Bridge between Dart and Windows facilities |
| Privileged broker | `fuzevpn_service` target | Restricted native commands for installed mode |
| Portable helper | `fuzevpn_runtime` target | Privileged runtime for portable mode |
| Update helper | `fuzevpn_update` target | Validated package handoff and portable replacement |
| WireGuard tunnel host | `fuzevpn_tunnel` target | Hosts the embedded WireGuard tunnel service |
| Go helper | `windows/amneziawg/` and `fuzevpn_amneziawg` target | Runs AmneziaWG with Wintun or Xray-core for Stealth |
| Installer and maintenance | `installer/` | WiX packages, installation checks and cleanup |

The interface ordinarily runs without administrator privileges. Installed mode
uses a Windows service for privileged work; portable mode starts the helper
through elevation. Native boundaries validate the installation or distribution
mode, callers and operation inputs. Runtime package signatures and architecture
checks are part of production distribution policy.

The broker starts `fuzevpn-amneziawg.exe` in one mode per process. Only
AmneziaWG uses `wintun.dll`. The client tracks WireGuard, AmneziaWG and
Stealth separately on their shared native channel. See
[diagnostics](diagnostics.md) for the protocol values sent to the v1 API.

OpenVPN 3 Core is compiled into the GUI and broker. WireGuard's embeddable
service and official WireGuardNT runtime are loaded as separate libraries;
`tunnel.dll` runs only in `fuzevpn-tunnel.exe`, the image of the
`WireGuardTunnel$FuzeVPN` service that the broker registers from its own
directory, which keeps it loaded. Its Go runtime is not CET shadow-stack
compatible, so that host is the one FuzeVPN executable linked without
`/CETCOMPAT` besides the UI (the pinned Flutter engine is not CET-compatible
either); the broker, `fuzevpn-service.exe`, is CET-compatible and never maps
`tunnel.dll`.
OpenVPN DCO and Mullvad split tunnel driver files retain their vendor
signatures. These boundaries are
technical design choices; each component's licence still applies, as described
in [LICENSING.md](../LICENSING.md).

Account secrets and VPN identity material use the native protected-storage
bridge (DPAPI for the current Windows account: other code running as the same
account can read them). Preferences use application storage; they are not a
substitute for protected secret storage. Diagnostic reports and local traces
have separate bounded storage and consent rules.

## Protocol selection and preparation

**Automatic** is the default. The other choices, in display order, are
**WireGuard**, **OpenVPN**, **AmneziaWG** and **Stealth**. Stealth is always
listed; AmneziaWG is listed where a node and this build support it. OpenVPN
requires an explicit selection. The automatic sequence stays on the selected node
and stops at the first working connection.

1. Direct WireGuard.
2. AmneziaWG when supported by the node and local settings.
3. Stealth using the active WireGuard profile and eligible entries.

When the API is reachable, the client can prepare profiles before the first
connection. It enrolls a new device on the selected node if quota permits.
For an existing device it uses the device's current node. It can attach a
missing profile through
`POST /v1/devices/{id}/profiles/wireguard` or
`POST /v1/devices/{id}/profiles/amneziawg`. The two profiles use distinct
key pairs and share one device ID. Attaching a profile consumes no extra
quota slot. Once the WireGuard profile is active, the client can fetch
Stealth entries independently of AmneziaWG attachment. A single DPAPI
record ties the available profiles and entries to the account, device,
local public keys and node. Private keys remain in native storage.

An attached AmneziaWG profile locks the device to its node
(`device_location_locked`). The user never removes it: when a connection
or a migration targets another node, the client first calls
`DELETE /v1/devices/{id}/profiles/amneziawg`, resets the local AmneziaWG
identity, then moves the device. Preparation attaches a new profile on the
destination. If the server keeps the profile, the server change fails with
a generic message and the device stays where it was.

A device enrolled under a manual choice has no alternative profile.
Selecting Automatic schedules their preparation. If direct WireGuard then
fails before an AmneziaWG profile exists, the attempt attaches one and goes
on with it instead of ending on the WireGuard failure. When the account
refuses the local AmneziaWG key as revoked and no tunnel uses it, the
preparation renews the pair and asks again, once per device until a profile
is attached.

The preparation enrolls a PC that has no device yet, so that its profiles
exist before the first connection. It does not do so after the account
removed this PC, from the Devices page or from another client: the removal
is kept in the protected store (`device_removed`) and holds across restarts
until the user asks for a connection.

The AmneziaWG engine creates its adapter itself. When Windows has not
delivered the adapter by the start deadline and the engine reports no
error, the failure carries the stage `adapter_pending` and the client asks
the user to wait instead of blaming the network.

An explicit disconnection stops the engine, then kills it after three
seconds. A killed engine forwards nothing, so the disconnection goes on and
releases the network protection even if Windows still holds the process;
the engine is collected by a later call. A connection still requires the
previous engine to be gone.

Automatic remembers the successful step for the current network and node.
It stores the SHA-256 digest of the Windows network profile ID, the node,
the step and its initial timestamp. A different or ambiguous network, a
different node or a 24-hour-old result starts the sequence at WireGuard.
Repeated successes do not extend that window. The client never remembers
a preferred Stealth entry or transport.

### Connection checks

After adapter setup each candidate has about 8 seconds to complete an
authenticated handshake, then up to 15 seconds to demonstrate return
traffic. Both checks can finish early and share the broker's deadline.
These initial timings are subject to
[Windows qualification](development.md#stealth-windows-qualification).

- For direct WireGuard and Stealth, the broker sends DNS questions through
  the tunnel to generate traffic. It records the driver's receive counter at
  the handshake and requires an increase for the same handshake.
- For AmneziaWG, the broker requires a fresh handshake and an increase in
  both transmit and receive counters. The helper also checks
  `https://api.fuzevpn.com/healthz`.
  If HTTPS fails, a matching DNS reply from the VPN resolver can confirm
  traffic, including a valid NXDOMAIN response. Both probes use the tunnel
  interface and its assigned address.

A handshake or traffic timeout lets Automatic try the next available step.
Cancellation, key failures and network protection failures stop the sequence.

## Stealth mode

The client uses `GET /v1/me/stealth` to check availability and the minimum
Xray-core version. HTTP 404 hides the option. With `available: false`, only
a device with valid cached entries can use Stealth. With `available: true`,
`location_ids` identifies eligible new locations. A device already enrolled on
a node can request entries for that node even when the list is empty.
Enrollment still uses WireGuard.
`POST /v1/devices/{id}/stealth` supplies the entries and keepalive interval
for that activation. The client stores them with the activation under DPAPI.

Selecting Stealth directly runs only step 3. In both modes Flutter starts
from the first entry on every connection and reconnection, even after a
successful relay attempt. It follows API order (node, then relay). For each
entry it tries the usable addresses with VLESS/REALITY over RAW, then over
XHTTP when offered. The broker receives one attempt per `wireguard.connectStealth`
call. It passes the parameters to the Go helper over a pipe, with only
`--fuzevpn-stealth-tunnel` on the command line. The helper selects the
physical interface before tunnel setup, binds outbound TCP sockets to it
and limits their number according to the response policy.

The helper returns a UDP port on `127.0.0.1`. The broker starts WireGuardNT
with that local endpoint. Xray forwards the packets to the original
WireGuard endpoint through the chosen entry. The broker runs the same
handshake and traffic checks as for direct WireGuard. Each retry
keeps the original tunnel addresses, peer key, DNS and routing policy.

## Service boundary

The installed service publishes a random pipe name in a protected HKLM key and
authenticates both ends: the UI checks that the server is the service started
by the Service Control Manager, and the service admits only the signed UI
image installed beside it. The listener is armed before the name is published
and before the service reports `SERVICE_RUNNING`; any `ConnectNamedPipe`
failure disconnects the instance and backs off, so a client that closes early
cannot make the service spin (`broker_pipe_listener.h`). After caller
authentication a client has 5 s to send its request and 10 s to read the
answer. A separate cancellation pipe, with the same access control and caller
checks, lets the owner of an in-flight connection (or an elevated
administrator) cancel it. A cancelled connection returns
`connection_cancelled` while the prepared protection stays in place.

The UI image check alone cannot prove that the UI is not controlled by another
program running as the same user. The service therefore checks every
`wireguard.connect`, `wireguard.connectStealth`, `wireguard.connectAmneziaWg`
and `openvpn.importAndConnect`
request itself. The checks require a full tunnel, resolvers carried by the
tunnel and an endpoint outside local and link-local networks. Verification
of a configuration signed by the API is implemented but stays disabled until
the backend signs configurations. See
[server authorization](server-authorization.md) for the checks and the backend
contract. The UI process also restricts its process and main-thread DACLs and
enables Windows mitigations; these are defence in depth only.

On a shared PC the runtime and a persistent kill switch belong to the Windows
account that armed them. The service releases them 30 s after that account's
last session logs off (not on shutdown, restart, sleep or Fast Startup), and
about 5 s after another account logs on while the owner has no session. An
elevated administrator can release them explicitly from the UI; an ordinary
Disconnect never stops another account's runtime. Details are in
[network protection](network-protection-recovery.md).

At service start the service upgrades an ovpn-dco driver older than the bundled
one (same major version) without waiting for an OpenVPN connection; the MSI
does the same during installation, and a full uninstall removes the FuzeVPN
adapter and driver package when no other OpenVPN product uses it.

Excluding applications from the VPN uses the unmodified Mullvad split tunnel
driver. In installed mode only, the service loads it as its own demand-start
kernel service, `FuzeVPNSplitTunnel`, while applications are excluded, after
checking the image against the SHA-256 digest compiled into the service. It
resets and unloads the driver when the exclusion ends. A driver another
product loaded is never touched; the feature is then unavailable. Details are
in [network protection](network-protection-recovery.md#applications).

## Updates and portable helper

Update packages are accepted only with the expected SHA-256, version,
architecture and distribution mode, and an Authenticode signature whose
publisher identity matches the running FuzeVPN binaries: subject name, root
public key (a machine root) and the Artifact Signing identity-validation EKU.
Their revocation status must be known; offline, the update is postponed rather
than installed. The integrated updater disconnects the VPN and lifts the kill
switch before it starts the installer, and says so in its confirmation dialog.

For portable updates initiated by 1.4.6, the update helper keeps the old
directory and waits for the replacement UI to render its first frame.
An early exit triggers a rollback attempt. If the new process is still alive
after 90 seconds without confirmation, both directories remain available.
The [first upgrade from older helpers](distribution.md#first-upgrade-from-an-earlier-portable-helper)
requires a separate manual transition.

The elevated portable helper reads its manifest from its own in-memory image
and checks that the file it pinned is the running image. Its locks live in a
private object namespace reserved to administrators. Pinned portable folders
can no longer be renamed or deleted, but other programs can again create,
rename and hard-link files inside them. `C:\ProgramData\FuzeVPN` and
`C:\ProgramData\FuzeVPN-Updates` are created by handle with a protected DACL;
a folder pre-created by another account is renamed aside and recreated, never
re-permissioned in place.

## Browser account sign-in

The account dialog offers browser sign-in alongside the existing e-mail and
password form. `lib/core/browser_auth.dart` implements a temporary loopback
receiver following the native-app pattern in
[RFC 8252](https://www.rfc-editor.org/rfc/rfc8252) and the S256 proof in
[RFC 7636](https://www.rfc-editor.org/rfc/rfc7636). It binds exclusively to
`127.0.0.1` on an ephemeral unprivileged port before opening the default browser.
The callback path is `/auth/callback`; the receiver never listens on a LAN
interface. Each attempt has independent cryptographically random state and
PKCE verifier values.

The public client identifier is `fuzevpn-windows` for both architectures and
distribution modes. The browser opens
`https://app.fuzevpn.com/desktop/connect` with `client_id`, `redirect_uri`,
`state`, `code_challenge` and `code_challenge_method=S256`. The Web application
authenticates the account and requests its consent through the API's
`POST /v1/auth/desktop/authorize` route. Windows accepts one state-matching
callback, then calls the public `POST /v1/auth/desktop/token` route once with
`client_id`, `code`, `redirect_uri` and `code_verifier`. There is no embedded
client secret, Web cookie or bearer token in this exchange.

The resulting desktop session follows the same profile validation, protected
storage and account identity initialization as password sign-in. It is
independent of the Web session. This signs in the account; VPN access still
requires an eligible subscription. The temporary authorization flow lasts at
most ten minutes through receipt of the token. After a token arrives in time,
normal local finalization completes. Reopening the browser retains the same
attempt; cancellation, logout, expiry and application disposal invalidate late
responses. A lost one-use token response requires a new explicit attempt.

Diagnostics record fixed stages and error codes for listener creation, browser
opening, callback validation and token exchange. Authorization URLs, codes,
state, verifiers and session tokens are excluded from logs and reports. These
local trace references are carried in `windows.support.timeline`; the common
schema-1 diagnostic error vocabulary is unchanged.

Network protection is implemented with Windows networking facilities, including
Windows Filtering Platform. While a tunnel is up, IPv4, IPv6 and traffic the
host forwards for virtual machines, WSL2 or connection sharing leave only
through it, kill switch or not; the kill switch decides what happens without a
tunnel (while connecting, after a drop, a crash or a restart).
Tunnel and protection state are observed separately.
An unavailable native observation remains an unknown state; it is not evidence
that a tunnel has stopped or that protections have been released.

Most controller and widget tests use injected API, storage and bridge doubles.
Native tests exercise parsers, policies, state machines and boundary checks;
the WireGuard connection path, the service caller checks and the filtering
policy run against in-memory doubles of the Service Control Manager, the
filtering engine and IP Helper. The hand-written parsers are also fuzzed
(`windows/fuzz/`).
They are distinct from testing a signed package, Windows elevation, a driver or
a real VPN connection on a target machine.

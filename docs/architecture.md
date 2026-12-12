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
| AmneziaWG engine | `windows/amneziawg/` and `fuzevpn_amneziawg` target | Separate Go process using Wintun |
| Installer and maintenance | `installer/` | WiX packages, installation checks and cleanup |

The interface ordinarily runs without administrator privileges. Installed mode
uses a Windows service for privileged work; portable mode starts the helper
through elevation. Native boundaries validate the installation or distribution
mode, callers and operation inputs. Runtime package signatures and architecture
checks are part of production distribution policy.

The broker starts `fuzevpn-amneziawg.exe` for AmneziaWG connections. This
process uses `wintun.dll`. The client tracks the active protocol separately
even though AmneziaWG and WireGuard share a native channel. See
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
OpenVPN DCO driver files retain their vendor signatures. These boundaries are
technical design choices; each component's licence still applies, as described
in [LICENSING.md](../LICENSING.md).

Account secrets and VPN identity material use the native protected-storage
bridge (DPAPI for the current Windows account: other code running as the same
account can read them). Preferences use application storage; they are not a
substitute for protected secret storage. Diagnostic reports and local traces
have separate bounded storage and consent rules.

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
`wireguard.connect`, `wireguard.connectAmneziaWg` and `openvpn.importAndConnect`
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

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
`tunnel.dll`. WireGuard for Windows gives a tunnel named "FuzeVPN" the same
service name. A registration without the switch of the FuzeVPN host belongs to
that program: it is never stopped, reused or deleted, and a connection is
refused with the stage `service_name_in_use` before anything is blocked.
A deleted service stays registered while another program, such as the Services
console, holds it open. A connection waits up to five seconds for it to go and
registers it again; after that it fails with the stage `service_deleting`.
OpenVPN DCO and Mullvad split tunnel driver files retain their vendor
signatures. These boundaries are
technical design choices; each component's licence still applies, as described
in [LICENSING.md](../LICENSING.md).

Account secrets and VPN identity material use the native protected-storage
bridge (DPAPI for the current Windows account: other code running as the same
account can read them). Preferences use application storage; they are not a
substitute for protected secret storage. Diagnostic reports and local traces
have separate bounded storage and consent rules.

An account session or a WireGuard identity that cannot be read is never taken
for an absent one, and never erased without a request. When the saved session
is still unreadable after the automatic retries, the interface offers a new
sign-in besides **Try again**; the old value stays on disk until that sign-in
succeeds and replaces it. For the WireGuard identity, the engine returns
`key_unavailable` when a value is damaged or can no longer be decrypted, and
`storage_failure` when the read may succeed later. Only the first offers
**Create a new identity**, on the connection page and in the account dialog. At
sign-in the replacement waits for a fresh read that shows no tunnel and no
protection, the engine refuses it otherwise, and this PC's former device is
removed from the account, because its key is lost.
Versions up to 1.0.17 share this storage but only know the classic session
token. The renewable session record therefore notes which classic token it was
stored with. When another account was signed in with one of those versions, or
when both the token and this PC's device are gone (a sign-out there), the
renewable session is erased at the next start instead of reopening the previous
account. A token removed alone, because the server refused it, changes nothing.
When the service cannot confirm a readable saved session, the account dialog
offers another verification and a sign-out, which needs no answer from the
service. When the service still refuses that session after the automatic
retries, but never with the `401 unauthorized` that ends one, a new sign-in is
offered as well: the refusal may come from the network in between, so the
session stays on disk until that sign-in succeeds. If the session is confirmed
while the sign-in form is open and no sign-in is under way, the form closes;
nothing connects.
A sign-out erases the saved session at once, before the VPN stops and before
the service answers: a window closed meanwhile does not open the account again.
The request that ends the session on the server is stored first, sent once the
VPN has stopped, and sent again later when no answer comes within 10 seconds, or
when the answer is not the API's: a page without one of its error codes comes
from a filter or a proxy on the network. A session that a new sign-in replaces is
ended in the same way: such a page may be all that refused it. Nor does a 404
without a code tell that the server cannot renew a session.

Every wait of the application, a `Retry-After` included, is measured on the
performance counter of Windows, which counts standby and which nobody can set.
Correcting the Windows clock, by hand or from a time server, neither shortens
nor extends a wait, and a finished one does not start again. The Windows clock
serves only for the dates given by the server or kept from one start to the
next (certificates, access tokens, Stealth entries, reports).

A session renewal that failed is not sent again before 10 seconds. A connection
or a server change that the user asks for, a verification asked again, and a
network change or a wake-up reported by Windows all end that pause, unless the
API itself asked for it.

The service runs one request at a time for all accounts; only the DNS lookup
of the API address, which can last seconds, happens beside the others. It opens
these files in the caller's profile, which that account controls. Each access
runs on its own thread and is given up after 5 seconds for a secret and 1 second
for a diagnostic line, plus half a second to cancel it. While an abandoned
access is still blocked, the account's next ones of the same kind fail at
once; for a minute after a timeout they get a tenth of that time. A secret
that was given up counts as unreadable, never as missing.

## Answers that are not the API's

A filter, a captive portal or a proxy can answer in place of the API, with any
status and a page of its own. The API names each refusal with a stable code, and
the client checks a success before it believes it. `ApiException.isForeign`
tells any other answer, and `ApiException.apiStatus` is then null.

Such an answer is worth no more than an API that cannot be reached. It confirms
nothing, erases nothing, and says nothing about the session, the account, this
PC, a server or a protocol. The wait it asks for is followed for one minute at
most. Whatever lasts depends on `apiStatus`; the raw status is for the
diagnostics and for the new sign-in offered above.

A request that returns nothing is confirmed by a 204 alone. The client cannot
tell a filter that also sends an empty 204, nor one that writes the exact form
of an API error.

## Protocol selection and preparation

**Automatic** is the default. The other choices, in display order, are
**WireGuard**, **OpenVPN**, **AmneziaWG** and **Stealth**. Stealth is always
listed; AmneziaWG is listed where a node and this build support it. OpenVPN
requires an explicit selection. The automatic sequence stays on the selected node
and stops at the first working connection.

1. Direct WireGuard.
2. AmneziaWG when supported by the node and local settings.
3. Stealth using the active WireGuard profile and eligible entries.

The protocol that last worked on a network goes first there. When it is
Stealth and the API cannot issue entries for now (unreachable, 408, 429, 5xx
or an answer that is not its own), the attempt goes on with the direct
protocols. An expired session or an account refusal still ends it.

The chosen node can leave the list of locations and come back. A connection
the user asks for never relies on an older list to refuse it: it reads the list
again first, for a few seconds at most, under the prepared protection when the
kill switch blocks. An automatic reconnection waits for the user instead.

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
local public keys and node. Private keys remain in native storage. The tunnel
service reads its key from a configuration file that only SYSTEM and
administrators can open. The broker overwrites and deletes it once loaded. Its
cleanups, the one at startup included, do the same to a temporary file left by
an engine that stopped while writing it.

Except with OpenVPN, a connection waits only for the profile it starts with.
Automatic starts direct WireGuard as soon as the server returns its
configuration, also on a device just enrolled or moved, and prepares the other
profiles behind it. It waits for them only when WireGuard gets no answer. A
protocol chosen by hand does not wait for the profile of another one once its
own is ready. Until then, it waits for a preparation in progress. Nothing is
prepared for OpenVPN: a connection with it waits for the end of that
preparation, which gives AmneziaWG up to 30 seconds to become active. Its own
request thus comes after those that change the same device, and AmneziaWG is
normally ready if OpenVPN then fails. Cancelling a connection never waits for
the background preparation, which goes on, nor for an answer it only reads
(session, subscription, devices, locations) or for a Stealth access. A request
that enrolls, removes or moves a device is always waited for.

An attached AmneziaWG profile locks the device to its node
(`device_location_locked`). The user never removes it: when a connection
or a migration targets another node, the client first calls
`DELETE /v1/devices/{id}/profiles/amneziawg`, resets the local AmneziaWG
identity, then moves the device. Preparation attaches a new profile on the
destination. A 404 written by the API means that the profile is already
gone: the change goes on. If the server keeps the profile, the server change
fails with a generic message and the device stays where it was. A removal is
recorded even when its connection was cancelled meanwhile. If the answer is
lost, the client reads the profile again, for five seconds at most, before it
next connects with it; an unreachable API leaves the saved copy in use.

An OpenVPN profile locks the device in the same way. A connection that moves
the device under WireGuard or AmneziaWG gives that profile back once, then
asks again. AmneziaWG takes over a network protection held by OpenVPN before
that engine stops, so the kill switch is never released in between.

A sign-out or an expired session forgets the device ID but keeps the local
keys. When the server then answers `device_location_locked`, the client
registers the same key on the nodes of the account's devices, those named
like this PC first. The node that holds the device returns its ID and moves
nothing; the connection then starts over as for a known device. When no node
answers, the message asks for the device's current server. If a server change
was still running for that device, signing in again follows it: the preparation
does not enroll this PC on the former server meanwhile.

When no server answers a prepared activation, on the last or only protocol
to try, the client reads the subscription, the device list and the profiles
again, once per connection command and for ten seconds at most. A
subscription that has ended becomes the reason shown. Otherwise the client
starts over only if something changed: a new endpoint, server key, address
or DNS, or a device that the account removed. A removed PC is enrolled again
only by a connection the user asked for; an automatic reconnection stops
there and leaves the kill switch in place. If another protocol connects
first, the WireGuard profile that got no answer is read again in the
background. After a cut or a temporary API error, the next preparation asks
again. The same applies to a configuration that the service resumed by
itself: the next attempts use the stored activation instead, and without one
for the requested server the client asks for it in the same attempt.

The stored activation can be replaced or dropped while a connection runs, by
that background reading or by the device list. The connection goes on when
the tunnel is the same (device, addresses, DNS, routes, server key and
endpoint) and starts over with the current activation otherwise. A tunnel
that has just answered is kept. If the account no longer holds this PC, the
rule above applies: only a connection the user asked for enrolls it again.

A device stays bound to the WireGuard key that enrolled it. As soon as that
key is created again, the client forgets the device, even when the user has
cancelled. If the account still lists it with another key
(`wireguard_profile_exists`), the card offers a new identity, which removes
that device first. When a window opened over the block shows that card before
it has read the account, the new identity verifies the saved session first,
through the prepared protection. If the account no longer holds it (404 on the attachment),
the client reads the device list again and enrolls the PC. A new identity
asked for under OpenVPN also deletes the local OpenVPN profile, then
reconnects with OpenVPN.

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
until the user asks for a connection. The store also keeps which account
the binding was made for: another account that signs in on this PC and does
not list the device has not removed it.

A connection nobody asked for, at launch or during an automatic recovery,
stops before the enrollment once the removal is known, from the device list or
from the server's `device_identity_revoked` answer. An automatic attempt reads
that list before it enrolls or attaches anything. It keeps its protection, a
card offers to add this PC back, and a revoked key is not renewed on its own
either. A removal learned while the VPN runs never stops the tunnel, which
would let traffic out unasked: the client says that this PC was removed and
schedules no further automatic reconnection. A device that leaves the account
with the AmneziaWG profile this client gives back is no removal.

Removing a device that the account no longer has (HTTP 404 with `not_found`)
counts as done: another client removed it, or the answer to an earlier request
was lost. This PC is then cleaned up as after any removal. Only the API confirms
one: a page that a filter sends in its place, even as a success, is a failure
that the person is told about.

An OpenVPN server change stops the tunnel before the server is asked to move
the device. When the server refuses, or its answer is lost, the client reads
the device list, then connects again to the server the device is really on: the
former one, or the new one if the change went through after all. Nothing is
connected when the list cannot be read or names another server; the kill switch
keeps blocking, and without it the client says that traffic is no longer
protected. Only a protocol the user chose is started again.

The server can also be moving the device under an identifier that never reached
this PC: the answer was lost, or the server says that a change is already
running. No request lists such a change, so the client reads the device list
for about ten minutes, also while the former server is connected again. Once
the device is on the requested server, that server is selected and the next
connection does not move the device back, even when it is the one that finds
the device there. This never connects, stops a tunnel or releases the kill
switch, and ends as soon as another server or protocol is chosen.

A session that expires takes the binding of this PC with it, but not the
marker of a server change (OpenVPN) still running for its device. When the same
account signs in again and still lists that device, the client takes the
binding back and follows the change. The marker is erased as soon as the
device can no longer be used here: removal, lost or replaced identity, sign-in
with another account. A session that could not be verified at launch (no
network, retained kill switch) follows the change as soon as it is verified,
whatever verified it; that connects nothing.

WireGuard and Stealth give the tunnel service the time of the whole connection
to start: the first time, Windows installs the driver before the adapter exists.
A service still starting at the deadline fails with the stage `adapter_pending`;
one that stopped fails at once.

The AmneziaWG engine creates its adapter itself. When Windows has not
delivered the adapter by the start deadline and the engine reports no
error, the failure carries the stage `adapter_pending` and the client asks
the user to wait instead of blaming the network. The engine opens an IPv4
socket alone when Windows refuses its pair of sockets, which happens without
the IPv6 protocol: the server is always reached over IPv4. Once the tunnel is
up, a route or IPv6 change that Windows refuses is tried again each second.
Five route refusals in a row end the tunnel. IPv6 stays blocked outside the
tunnel until its configuration succeeds, while IPv4 goes on.

An explicit disconnection stops the engine, then kills it after three
seconds. A killed engine forwards nothing, so the disconnection goes on and
releases the network protection even if Windows still holds the process;
the engine is collected by a later call. The end of a failed attempt follows
the same rule: without a protection to keep, the network is released, and the
failure keeps its own cause. A connection still requires the previous engine to
be gone. It leaves it three more seconds, then fails with the stage
`adapter_pending`. The rule also covers an AmneziaWG connection that cannot
stop the WireGuard tunnel service it replaces.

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
  both transmit and receive counters. The helper also asks the VPN resolver
  one DNS question. A matching reply confirms traffic, including a valid
  NXDOMAIN response. The helper repeats the question four times a second:
  Windows can drop it without an error until the broker opens the firewall
  for the tunnel. The helper checks `https://api.fuzevpn.com/healthz` only
  after an unusable reply, since that check needs the same resolver. Both
  probes use the tunnel interface and its assigned address. Only a check that
  passes four seconds or more after the adapter is ready confirms the
  connection: a filtering network can let a tunnel start and cut it within
  seconds, and Automatic must then go on to Stealth.

A handshake or traffic timeout lets Automatic try the next available step.
So does an engine that does not start on this PC (`tunnel_failure`,
`runtime_unavailable`): each protocol has its own adapter and files, and
network protection stays in place between steps. Cancellation, key failures
and network protection failures stop the sequence. A step reached because the
WireGuard engine did not start is not remembered for the network.

When every step fails, the message names no single protocol, since the user
chose none. It names a cause only if there is something to wait for (an
adapter that Windows is still preparing) or to repair (a missing file).

FuzeVPN confines the traffic to its own tunnel. Another VPN that carries the
route to the server therefore loses its transport, and the server stops
answering. Before each attempt the broker reads which interface leads to the
server. When the attempt then fails and that interface is the tunnel of another
VPN, the timeout carries the stage `other_vpn_active` and the client asks the
user to disconnect the other VPN. The connection is not refused beforehand,
because it works when the user excluded that VPN from the tunnel. Without kill
switch, WireGuard and Stealth confine the traffic only once they are connected:
in this case they check the return traffic a second time, and fail with the same
stage instead of showing a tunnel that carries nothing. OpenVPN names the other
VPN in the same way when its server does not answer (`openvpn_no_server_response`
or `openvpn_connection_timeout`). It runs that second check too, for 8 seconds at
most, and fails with `openvpn_no_server_response` only if the connection is lost
meanwhile, or if the adapter's counters show traffic that leaves and none that
comes back.

Wintun, WireGuardNT, ovpn-dco and TAP-Windows interfaces are recognized. Two
kinds are not, and keep the general message: the VPN built into Windows, which
looks like a PPPoE line, and the products that present an ordinary Ethernet
card.

## Stealth mode

The client uses `GET /v1/me/stealth` to check availability and the minimum
Xray-core version. After a 404 written by the API the option stays listed, with
a notice that Stealth is unavailable; a 404 without one of its codes is a read
that failed. With `available: false`, only a device with valid cached entries
can use Stealth. With `available: true`, `location_ids` identifies eligible new
locations. A device already enrolled on a node can request entries for that node
even when the list is empty. Enrollment still uses WireGuard. The service may
change this answer at any time: a connection that the last one would refuse asks
again before it says so, under the prepared protection when the kill switch
blocks. A read that failed is no refusal: the message then says that the
availability could not be checked.

Two refusals of the entries may end by themselves: `stealth_unavailable` for
the node, and `device_not_wireguard` when the API sees no active WireGuard
profile. They hold for five minutes; reading the availability again lifts
the first one earlier. Until then background work and automatic
reconnections do not ask again; a connection the user asks for does, once,
after the direct protocols when it runs under Automatic. For
`device_not_wireguard` the client first attaches the WireGuard profile
again. When the API refuses it, that answer is the reason shown, not the
availability of Stealth. When it answers 404, the client reads the device list:
a PC that is no longer there follows the rule for a removed PC. A device list
that shows this profile missing lifts that refusal at once, since any connection
then attaches it. While a tunnel is up, the renewal of the entries resumes after
the same delay.

A 404 of the API refuses the entries to this device, which the account may no
longer hold. Background work does not ask for them again, but each Stealth
connection first reads the device list, under the prepared protection when the
kill switch blocks. Under Automatic, the direct protocols come before that read.
A PC that is no longer listed follows the rule for a removed PC above; for one
that is still listed, a connection the user asks for asks for the entries again,
and an automatic reconnection does after five minutes. A cycle of automatic
attempts without the kill switch is shorter than that: one more attempt then
follows, once the five minutes have passed.

Entries that fail are replaced by asking the service once. When it gives the
same ones, they are not asked for again before the date it set for their
renewal, except by the next connection the user asks for, or after five
minutes by an automatic reconnection: the service may replace them sooner.

`POST /v1/devices/{id}/stealth` supplies the entries and keepalive interval
for that activation. The client stores them with the activation under DPAPI.
Signing out, an expired session and forgetting the device delete that record,
even when it was never read, for instance because an engine is missing.
Forgetting the device waits for the deletion and reports its failure with the
other cleanup steps. At startup, the client deletes a record left behind
without a session or without a known device, and one that belongs to another
device when it reads it. It keeps the record when the session or the device ID
cannot be read.

Selecting Stealth directly runs only step 3. In both modes Flutter starts
from the first entry on every connection and reconnection, even after a
successful relay attempt. It follows API order (node, then relay). For each
entry it tries the usable addresses with VLESS/REALITY over RAW, then over
XHTTP when offered. The broker receives one attempt per `wireguard.connectStealth`
call. It passes the parameters to the Go helper over a pipe, with only
`--fuzevpn-stealth-tunnel` on the command line. The helper checks for a
usable physical interface before tunnel setup and limits the number of
outbound TCP sockets according to the response policy. It binds each socket
to the physical interface that has the best route at that moment, never to a
FuzeVPN adapter, so that Stealth survives a change of network.

The helper returns a UDP port on `127.0.0.1`. The broker starts WireGuardNT
with that local endpoint, reads the local port of the driver and gives it to
the helper (`SOURCE <port>` on the same pipe). The relay serves that port of
`127.0.0.1` only. Datagrams wait in its socket until the port is known, then
those of any other local program are dropped, as are those that exceed its
buffer: they can neither hold one of the few connections the entry admits nor
stop the relay.
When the entry ends the UDP session, the relay leaves it at once, even under
constant traffic, and the next datagram opens another one.
When XHTTP replaces a connection, the old one is closed as soon as it is idle,
so that the replacement finds a free slot. Xray forwards the packets to the
original WireGuard endpoint through the chosen entry. The broker runs the same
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

With the kill switch, the block that a connection prepares also holds the
tunnel it is about to replace. If that connection goes no further, the former
tunnel carries nothing: `isConnected` answers false for both engines, and the
window shows the block, with Retry and Disconnect.

The UI image check alone cannot prove that the UI is not controlled by another
program running as the same user. The service therefore checks every
`wireguard.connect`, `wireguard.connectStealth`, `wireguard.connectAmneziaWg`
and `openvpn.importAndConnect`
request itself. The checks require a full tunnel, resolvers carried by the
tunnel and an endpoint that is not a loopback, link-local, multicast or
reserved address; private addresses are accepted. Verification of a
configuration signed by the API is implemented but stays disabled until the
backend signs configurations. See
[server authorization](server-authorization.md) for the checks and the backend
contract. The UI process also restricts its process and main-thread DACLs and
enables Windows mitigations; these are defence in depth only.

On a shared PC the runtime and a persistent kill switch belong to the Windows
account that armed them. The service releases them only once that account has no
session left and another account is using the PC: 30 s after the owner's last
session logs off beside an active account, or about 5 s after another account
logs on, reconnects or unlocks its session, after the PC wakes up with another
account active, or after the service starts. A logoff alone, a shutdown or
restart of any length, sleep and Fast Startup never release them. An owner whose
UI was started with its credentials in another account's session also counts as
present while that session is open. A runtime left with neither tunnel nor
block (dropped tunnel, no kill switch) is freed by a failed attempt, or offered
to the attempt of another account once that account's window has seen this for
one minute, until the owner sends a request. An elevated administrator can
release them explicitly from the UI; an ordinary Disconnect never stops another
account's runtime. The window of the account that loses its VPN this way ends
its automatic reconnection and waits for a press. Details are in
[network protection](network-protection-recovery.md).

At service start the service upgrades an ovpn-dco driver older than the bundled
one (same major version) without waiting for an OpenVPN connection; the MSI
does the same during installation. A full uninstall removes the adapter
FuzeVPN created, and its driver package when no other product uses it. A
connection never replaces the driver of another product either: Windows loads
one `ovpn-dco.sys` for every adapter, so when another OpenVPN product needs a
driver of another major version, FuzeVPN leaves it in place. OpenVPN is then
unavailable in FuzeVPN, unless its own adapter is already up to date; the other
protocols are not affected.

OpenVPN 3 opens an ovpn-dco adapter alone, and skips one that another product
uses or left configured. A connection therefore creates an adapter marked
FuzeVPN when there is none, even next to a compatible adapter of another
product. When those adapters all have one newer driver of the same major
version, the new one gets that driver and nothing else is installed. Where
Windows refuses the new adapter, a compatible adapter of another product is
still tried. Adapters that FuzeVPN 1.3.1 or older created carry no mark: they
stay as they are, next to one new adapter.

OpenVPN 3 tries the marked adapter first, wherever Windows lists it, and the
others only when it cannot open that one or finds it configured: the other
product keeps its own. The marked adapter alone also decides whether the tunnel
can carry IPv6. Without a started one, every other started ovpn-dco adapter must
have IPv6.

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
Their revocation status must be known; offline, the update is refused until the
user starts it again online. The integrated updater disconnects the VPN and
lifts the kill switch before it starts the installer, and says so in its
confirmation dialog.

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

Both elevated helpers (`fuzevpn-runtime.exe` and `fuzevpn-update.exe`) load DLLs
from System32 only, since other programs can write to the portable folder they
start from. They restrict the search in their first instruction and delay-load
the system DLLs whose initialization would search their folder before it.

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

A session that the server opened for a sign-in, with the browser or a password,
and that no sign-in ends up using (unreachable profile, active tunnel, lost
identity left as it is, protected store in error, late response) is ended on the
server like a sign-out: the request is kept in the protected store until the
server answers it. The application closed during the sign-in itself, before
that session is saved, keeps nothing to end it with: it ends on the server when
it expires.

Diagnostics record fixed stages and error codes for listener creation, browser
opening, callback validation and token exchange. Authorization URLs, codes,
state, verifiers and session tokens are excluded from logs and reports. These
local trace references are carried in `windows.support.timeline`; the common
schema-1 diagnostic error vocabulary is unchanged.

Network protection is implemented with Windows networking facilities, including
Windows Filtering Platform. While a tunnel is up, IPv4, IPv6 and traffic the
host forwards for virtual machines, WSL2 or connection sharing leave only
through it, kill switch or not, apart from the split tunneling exceptions; the
kill switch decides what happens without a tunnel (while connecting, after a
drop, a crash or a restart). An AmneziaWG attempt confines this traffic even
without it, for a minute at most. In inclusion mode, listed ranges are blocked
outside the tunnel while it is up, but the addresses of listed domains only
with the kill switch.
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

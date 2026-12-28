package main

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/amnezia-vpn/amneziawg-go/v3/conn"
	"github.com/amnezia-vpn/amneziawg-go/v3/tun/tuntest"
	"github.com/amnezia-vpn/amneziawg-windows/v3/conf"
	"github.com/amnezia-vpn/amneziawg-windows/v3/tunnel/winipcfg"
	"golang.org/x/sys/windows"
)

// These public test vectors are only used for local parser and device tests.
const profileFixture = `[Interface]
PrivateKey = dwdtCnMYpX08FsFyUbJmRd9ML4frwJkqsXf7pR25LCo=
Address = 10.240.0.2/32
DNS = 10.240.0.1
MTU = 1280
S1 = 16
S2 = 16
S3 = 16
S4 = 16
H1 = 1
H2 = 2
H3 = 3
H4 = 4
HeaderProtectionKey = hSDwCYkwp1R0i33ctD73Wg2/Og0mOBr066SpjqqbTmo=
RandomTrailers = on
DisableCookies = off

[Peer]
PublicKey = 3p7bfXt9wbTTW2HC7OQ1Nz+DQ8hbeGdNrfx+FG+IK08=
AllowedIPs = 0.0.0.0/0
Endpoint = 192.0.2.10:51821
PersistentKeepalive = 25
`

const (
	fixtureAddress     = "Address = 10.240.0.2/32"
	fixtureRoutes      = "AllowedIPs = 0.0.0.0/0"
	dualStackAddresses = fixtureAddress + ", fd0d:295d:995b:1234::2/128"
	dualStackRoutes    = fixtureRoutes + ", ::/0"
)

// The same profile with the private IPv6 host and default route the API adds
// to a dual-stack profile.
func dualStackFixture() string {
	return strings.NewReplacer(fixtureAddress, dualStackAddresses, fixtureRoutes, dualStackRoutes).
		Replace(profileFixture)
}

func framedReader(profile string) *bufio.Reader {
	return bufio.NewReaderSize(strings.NewReader(fmt.Sprintf("CONFIG %d\n%s", len(profile), profile)), 32)
}

func TestProfileFrameAppliesToPinnedEngine(t *testing.T) {
	config, err := readConfig(framedReader(profileFixture))
	if err != nil {
		t.Fatal("could not read fixture profile")
	}
	uapi, err := config.ToUAPI()
	if err != nil {
		t.Fatal("could not translate the fixture profile")
	}
	adapter := tuntest.NewChannelTUN().TUN()
	<-adapter.Events() // Suppress the test adapter's automatic transition to Up.
	engine, err := newConfiguredDevice(adapter, conn.NewDefaultBind(), uapi)
	defer engine.Close()
	if err != nil {
		t.Fatal("pinned engine rejected the fixture profile")
	}
	stats := peerStats{key: config.Peers[0].PublicKey.HexString()}
	if engine.IpcGetOperation(&stats) != nil || !stats.complete() || stats.handshake+stats.received+stats.sent != 0 {
		t.Fatal("expected the configured peer to have zero initial counters")
	}
}

func TestProfileFrameRejectsUnsupportedRoutesAndOptions(t *testing.T) {
	for _, change := range [][2]string{
		{"Address = 10.240.0.2/32", "Address = fd00::2/128"},
		{"AllowedIPs = 0.0.0.0/0", "AllowedIPs = 10.240.0.0/24"},
		{"Endpoint = 192.0.2.10:51821", "Endpoint = test.example:51821"},
		{"DisableCookies = off", "DisableCookies = on"},
		{"H2 = 2", "H2 = 1"},
		{"RandomTrailers = on", "RandomTrailers = on\nPostUp = something"},
	} {
		if _, err := readConfig(framedReader(strings.Replace(profileFixture, change[0], change[1], 1))); err == nil {
			t.Errorf("unexpectedly accepted change to %q", change[0])
		}
	}
	for _, frame := range []string{"CONFIG 65537\n", "CONFIG 4\nfoo", "CONFIG -1\n", "PROFILE 1\nx"} {
		if _, err := readConfig(bufio.NewReader(strings.NewReader(frame))); err == nil {
			t.Errorf("unexpectedly accepted malformed frame %q", frame)
		}
	}
}

func TestDualStackProfileKeepsFamiliesAligned(t *testing.T) {
	config, err := readConfig(framedReader(dualStackFixture()))
	if err != nil {
		t.Fatal("could not read the dual-stack fixture profile")
	}
	if dualStack, ok := tunnelFamilies(config.Interface.Addresses); !ok || !dualStack {
		t.Fatal("the dual-stack fixture did not keep both tunnel addresses")
	}
	for family, bits := range map[string]uint8{"IPv4": 32, "IPv6": 128} {
		if len(familyEntries(config.Interface.Addresses, bits)) != 1 ||
			len(familyEntries(config.Peers[0].AllowedIPs, bits)) != 1 {
			t.Errorf("expected one %s address and one %s default route", family, family)
		}
	}
	uapi, err := config.ToUAPI()
	if err != nil || !strings.Contains(uapi, "allowed_ip=0.0.0.0/0\n") || !strings.Contains(uapi, "allowed_ip=::/0\n") {
		t.Fatal("the engine did not receive both default routes")
	}
	for _, change := range [][2]string{
		// One family's address or route without the other.
		{dualStackRoutes, fixtureRoutes},
		{dualStackAddresses, fixtureAddress},
		{dualStackRoutes, fixtureRoutes + ", fc00::/7"},
		{dualStackRoutes, dualStackRoutes + ", 10.0.0.0/8"},
		// Only one private IPv6 host beside the IPv4 host.
		{dualStackAddresses, fixtureAddress + ", 2001:db8::2/128"},
		{dualStackAddresses, fixtureAddress + ", fe80::2/128"},
		{dualStackAddresses, fixtureAddress + ", fd0d:295d:995b:1234::2/64"},
		{dualStackAddresses, dualStackAddresses + ", fd0d:295d:995b:1234::3/128"},
		{dualStackAddresses, dualStackAddresses + ", 10.240.0.3/32"},
		{fixtureAddress, "Address = 10.240.0.2/24"},
		// The resolvers and the endpoint stay IPv4.
		{"DNS = 10.240.0.1", "DNS = fd0d:295d:995b:1234::1"},
		{"Endpoint = 192.0.2.10:51821", "Endpoint = [2001:db8::10]:51821"},
	} {
		if _, err := readConfig(framedReader(strings.Replace(dualStackFixture(), change[0], change[1], 1))); err == nil {
			t.Errorf("unexpectedly accepted change to %q", change[1])
		}
	}
}

// Records what setFamily asks of the interface, in order.
type recordedFamily struct {
	calls []string
}

func (target *recordedFamily) SetRoutesForFamily(_ winipcfg.AddressFamily, routes []*winipcfg.RouteData) error {
	call := "routes"
	for _, route := range routes {
		call += " " + route.Destination.String()
	}
	target.calls = append(target.calls, call)
	return nil
}

func (target *recordedFamily) SetIPAddressesForFamily(_ winipcfg.AddressFamily, addresses []net.IPNet) error {
	call := "addresses"
	for _, address := range addresses {
		call += " " + address.String()
	}
	target.calls = append(target.calls, call)
	return nil
}

// Setting the routes deletes the interface's routes, the local route of each
// address included. The addresses must therefore come last.
func TestFamilyRoutesAreSetBeforeItsAddresses(t *testing.T) {
	config, err := readConfig(framedReader(dualStackFixture()))
	if err != nil {
		t.Fatal("could not read the dual-stack fixture profile")
	}
	// Windows refuses a second identical route.
	config.Interface.DNS = append(config.Interface.DNS, config.Interface.DNS[0])
	for family, expected := range map[winipcfg.AddressFamily][]string{
		// AUDIT8516-126: the DNS server has its own route, or a local network
		// that contains its address would take the queries.
		windows.AF_INET:  {"routes 0.0.0.0/0 10.240.0.1/32", "addresses 10.240.0.2/32"},
		windows.AF_INET6: {"routes ::/0", "addresses fd0d:295d:995b:1234::2/128"},
	} {
		var target recordedFamily
		if err := setFamily(&target, family, config); err != nil {
			t.Fatal("could not set the family on the recording interface")
		}
		if !slices.Equal(target.calls, expected) {
			t.Errorf("family %d: got %q, expected %q", family, target.calls, expected)
		}
	}
}

func TestLateIPv6Adapter(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		start := time.Now()
		lookup := func(family winipcfg.AddressFamily) (*winipcfg.MibIPInterfaceRow, error) {
			if family != windows.AF_INET6 {
				t.Fatal("only the missing IPv6 family should be configured")
			}
			if time.Since(start) < 3100*time.Millisecond {
				return nil, windows.ERROR_NOT_FOUND
			}
			return &winipcfg.MibIPInterfaceRow{InterfaceIndex: 42}, nil
		}
		config, err := readConfig(framedReader(dualStackFixture()))
		if err != nil {
			t.Fatal(err)
		}
		var applied recordedFamily
		apply := func(row *winipcfg.MibIPInterfaceRow) error {
			if row.InterfaceIndex != 42 {
				t.Fatal("unexpected interface")
			}
			return setFamily(&applied, windows.AF_INET6, config)
		}
		pending, err := tryIPv6(t.Context(), lookup, apply, 3*time.Second)
		if err != nil || !pending || len(applied.calls) != 0 || time.Since(start) != 3*time.Second {
			t.Fatalf("expected a pending family at the initial deadline: %t %v", pending, err)
		}
		time.Sleep(time.Second) // next status tick, interface now available
		pending, err = tryIPv6(t.Context(), lookup, apply, 0)
		if err != nil || pending || !slices.Equal(applied.calls,
			[]string{"routes ::/0", "addresses fd0d:295d:995b:1234::2/128"}) {
			t.Fatalf("late IPv6 family was not installed: %t %v %v", pending, err, applied.calls)
		}
	})
}

func TestIPv6UnsupportedPendingAndCancelled(t *testing.T) {
	apply := func(*winipcfg.MibIPInterfaceRow) error {
		t.Fatal("must not configure a missing interface")
		return nil
	}
	for _, tt := range []struct {
		lookupErr error
		pending   bool
		wantErr   error
	}{
		{windows.ERROR_NOT_SUPPORTED, false, nil},
		{windows.ERROR_NOT_FOUND, true, nil},
		{windows.ERROR_ACCESS_DENIED, false, windows.ERROR_ACCESS_DENIED},
	} {
		lookup := func(winipcfg.AddressFamily) (*winipcfg.MibIPInterfaceRow, error) {
			return nil, tt.lookupErr
		}
		pending, err := tryIPv6(t.Context(), lookup, apply, 0)
		if pending != tt.pending || err != tt.wantErr {
			t.Errorf("lookup %v: got pending=%t, err=%v", tt.lookupErr, pending, err)
		}
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	lookup := func(winipcfg.AddressFamily) (*winipcfg.MibIPInterfaceRow, error) {
		cancel()
		return nil, windows.ERROR_NOT_FOUND
	}
	if pending, err := tryIPv6(ctx, lookup, apply, 3*time.Second); pending || err != context.Canceled {
		t.Fatalf("expected cancellation, got pending=%t, err=%v", pending, err)
	}
}

func TestPeerStatsIgnoreOtherPeers(t *testing.T) {
	stats := peerStats{key: "expected"}
	_, _ = stats.Write([]byte("public_key=expected\nlast_handshake_time_sec=41\nrx_bytes=42\ntx_bytes=43\n" +
		"public_key=other\nlast_handshake_time_sec=51\nrx_bytes=52\ntx_bytes=53\n"))
	if !stats.complete() || stats.handshake != 41 || stats.received != 42 || stats.sent != 43 {
		t.Fatalf("incorrect statistics for expected peer: %+v", stats)
	}
}

// A Windows whose IPv6 protocol is removed: the engine's bind opens an IPv4
// socket, then an IPv6 one that Windows refuses.
type bindWithoutIPv6 struct{ conn.Bind }

func (bindWithoutIPv6) Open(uint16) ([]conn.ReceiveFunc, uint16, error) {
	return nil, 0, windows.WSAEAFNOSUPPORT
}

func TestProfileHandshakeAndTrafficOverWindowsUDP(t *testing.T) {
	checkHandshakeAndTraffic(t, conn.NewDefaultBind)
}

// AUDIT8516-287: without IPv6 in Windows, the engine starts and carries both
// families of the profile over its IPv4 server address. The first case is the
// ordinary PC.
func TestAudit8516_287_EngineStartsWithoutIPv6(t *testing.T) {
	for name, bind := range map[string]conn.Bind{
		"with IPv6": conn.NewDefaultBind(), "without IPv6": bindWithoutIPv6{conn.NewDefaultBind()},
	} {
		t.Run(name, func(t *testing.T) {
			outbound := &outboundBind{Bind: bind, endpointIP: net.IPv4(127, 0, 0, 1)}
			checkHandshakeAndTraffic(t, func() conn.Bind { return outbound })
			if _, alone := outbound.Bind.(*ipv4Bind); alone != (name == "without IPv6") {
				t.Fatalf("unexpected sockets: %T", outbound.Bind)
			}
			if err := outbound.Send([][]byte{{1}}, &conn.StdNetEndpoint{}); err != net.ErrClosed {
				t.Fatalf("sent after the engine closed: %v", err)
			}
		})
	}
}

// Datagrams larger than the engine's buffers come from no peer: they are
// dropped, and do not use up the engine's tolerance to receive errors.
func TestIPv4BindSurvivesOversizedDatagram(t *testing.T) {
	bind := new(ipv4Bind)
	receive, port, err := bind.Open(0)
	if err != nil || len(receive) != 1 || port == 0 {
		t.Fatalf("IPv4 socket not opened: %v", err)
	}
	source, err := net.DialUDP("udp4", nil, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: int(port)})
	if err != nil {
		t.Fatal(err)
	}
	defer source.Close()
	for _, size := range []int{3000, 148} {
		if _, err := source.Write(make([]byte, size)); err != nil {
			t.Fatal(err)
		}
	}
	packets, sizes, endpoints := [][]byte{make([]byte, 2016)}, make([]int, 1), make([]conn.Endpoint, 1)
	if n, err := receive[0](packets, sizes, endpoints); n != 1 || err != nil || sizes[0] != 148 ||
		endpoints[0].DstToString() != source.LocalAddr().String() {
		t.Fatalf("received %d packets of %d bytes: %v", n, sizes[0], err)
	}
	if err := bind.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := receive[0](packets, sizes, endpoints); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("a closed socket must end its reader: %v", err)
	}
	if err := bind.Close(); err != nil {
		t.Fatalf("second close: %v", err)
	}
}

// AUDIT8516-288: a refusal that does not last changes nothing and does not
// end a working tunnel.
func TestAudit8516_288_TransientRefusalKeepsTheTunnel(t *testing.T) {
	refused := errors.New("refused")
	var route, ipv6 error
	attempts := 0
	upkeep := tunnelUpkeep{
		configureIPv6: func() (bool, error) { attempts++; return false, ipv6 },
		refreshRoute:  func() error { return route },
		ipv6Pending:   true,
	}
	ipv6 = refused
	for range 10 {
		if !upkeep.tick() || !upkeep.ipv6Pending {
			t.Fatal("a refused IPv6 configuration must be tried again without ending the IPv4 tunnel")
		}
	}
	ipv6 = nil
	if !upkeep.tick() || upkeep.ipv6Pending || attempts != 11 {
		t.Fatalf("IPv6 not configured by the next attempt (%d)", attempts)
	}
	for range 2 {
		route = refused
		for range toleratedRouteFailures {
			if !upkeep.tick() {
				t.Fatal("a brief route refusal ended the tunnel")
			}
		}
		route = nil
		if !upkeep.tick() || attempts != 11 {
			t.Fatal("the tunnel did not recover")
		}
	}
	route = refused
	for range toleratedRouteFailures {
		upkeep.tick()
	}
	if upkeep.tick() {
		t.Fatal("a lasting route refusal must end the tunnel")
	}
}

// Windows refuses the interface once, as when it disappears right after the
// routes were read: the index in force is kept and the next refresh succeeds.
type refusingBind struct {
	conn.Bind
	refusals, bound int
}

func (bind *refusingBind) Open(uint16) ([]conn.ReceiveFunc, uint16, error) {
	return []conn.ReceiveFunc{}, 1, nil
}

func (bind *refusingBind) BindSocketToInterface4(uint32, bool) error {
	if bind.refusals > 0 {
		bind.refusals--
		return windows.WSAEINVAL
	}
	bind.bound++
	return nil
}

func (bind *refusingBind) BindSocketToInterface6(uint32, bool) error { return nil }

func TestRefusedInterfaceIsTriedAgain(t *testing.T) {
	inner := &refusingBind{}
	bind := &outboundBind{Bind: inner, endpointIP: net.IPv4(127, 0, 0, 1)}
	if _, _, err := bind.Open(0); err != nil || inner.bound != 1 {
		t.Fatalf("not bound at start: %v", err)
	}
	bind.index, inner.refusals = ^uint32(0), 1
	if err := bind.refreshRoute(); err != windows.WSAEINVAL || bind.index != ^uint32(0) {
		t.Fatalf("the refused interface was retained: %v", err)
	}
	if err := bind.refreshRoute(); err != nil || inner.bound != 2 {
		t.Fatalf("not bound again: %v", err)
	}
}

func checkHandshakeAndTraffic(t *testing.T, clientBind func() conn.Bind) {
	t.Helper()
	clientConfig, err := readConfig(framedReader(dualStackFixture()))
	if err != nil {
		t.Fatal("could not read fixture profile")
	}
	clientKey, err := conf.NewPrivateKey()
	if err != nil {
		t.Fatal("could not generate client key")
	}
	serverKey, err := conf.NewPrivateKey()
	if err != nil {
		t.Fatal("could not generate server key")
	}
	clientIP := netip.MustParseAddr("10.240.0.2")
	serverIP := netip.MustParseAddr("10.240.0.1")
	clientIPv6 := netip.MustParseAddr("fd0d:295d:995b:1234::2")
	serverIPv6 := netip.MustParseAddr("2001:db8::1")
	clientTUN, serverTUN := tuntest.NewChannelTUN(), tuntest.NewChannelTUN()
	for _, adapter := range []*tuntest.ChannelTUN{clientTUN, serverTUN} {
		<-adapter.TUN().Events()
	}
	// The responder discovers the initiating peer's UDP tuple in the handshake.
	// Both engines use the same header protection and trailer mode from the fixture.
	serverConfig := &conf.Config{Name: tunnelName, Interface: clientConfig.Interface, Peers: []conf.Peer{{
		PublicKey: *clientKey.Public(),
		AllowedIPs: []conf.IPCidr{{IP: net.IP(clientIP.AsSlice()), Cidr: 32},
			{IP: net.IP(clientIPv6.AsSlice()), Cidr: 128}},
	}}}
	serverConfig.Interface.PrivateKey = *serverKey
	serverUAPI, err := serverConfig.ToUAPI()
	if err != nil {
		t.Fatal("could not translate the test responder's profile")
	}
	server, err := newConfiguredDevice(serverTUN.TUN(), conn.NewDefaultBind(), serverUAPI)
	defer server.Close()
	if err != nil || server.Up() != nil {
		t.Fatal("could not start the test responder")
	}
	serverState, err := server.IpcGet()
	if err != nil {
		t.Fatal("could not read the responder's ephemeral UDP port")
	}
	var serverPort uint16
	for line := range strings.SplitSeq(serverState, "\n") {
		if port, ok := strings.CutPrefix(line, "listen_port="); ok {
			value, _ := strconv.ParseUint(port, 10, 16)
			serverPort = uint16(value)
			break
		}
	}
	if serverPort == 0 {
		t.Fatal("the responder did not open a UDP port")
	}

	clientConfig.Interface.PrivateKey = *clientKey
	clientConfig.Peers[0].PublicKey = *serverKey.Public()
	clientConfig.Peers[0].Endpoint = conf.Endpoint{Host: "127.0.0.1", Port: serverPort}
	clientUAPI, err := clientConfig.ToUAPI()
	if err != nil {
		t.Fatal("could not translate the test initiator's profile")
	}
	started := uint64(time.Now().Unix())
	bind := clientBind()
	if outbound, ok := bind.(*outboundBind); ok {
		outbound.endpoint = clientConfig.Peers[0].Endpoint.String()
	}
	client, err := newConfiguredDevice(clientTUN.TUN(), bind, clientUAPI)
	defer client.Close()
	if err != nil || client.Up() != nil {
		t.Fatal("could not start the test initiator")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	exchangeTestPacket(t, ctx, clientTUN, serverTUN, tuntest.Ping(serverIP, clientIP))
	exchangeTestPacket(t, ctx, serverTUN, clientTUN, tuntest.Ping(clientIP, serverIP))
	// The dual-stack profile routes IPv6 through the same authenticated peer.
	exchangeTestPacket(t, ctx, clientTUN, serverTUN, ipv6TestPacket(serverIPv6, clientIPv6))
	exchangeTestPacket(t, ctx, serverTUN, clientTUN, ipv6TestPacket(clientIPv6, serverIPv6))
	stats := peerStats{key: clientConfig.Peers[0].PublicKey.HexString()}
	if client.IpcGetOperation(&stats) != nil || !stats.complete() ||
		stats.handshake < started || stats.received == 0 || stats.sent == 0 {
		t.Fatal("engine did not report a recent authenticated handshake and traffic in both directions")
	}
}

// A bare IPv6 header with no payload (next header 59), which is all the
// engine reads to choose and to verify the peer of a packet.
func ipv6TestPacket(dst, src netip.Addr) []byte {
	packet := make([]byte, 40)
	packet[0] = 0x60
	packet[6] = 59
	packet[7] = 64
	copy(packet[8:24], src.AsSlice())
	copy(packet[24:40], dst.AsSlice())
	return packet
}

func exchangeTestPacket(t *testing.T, ctx context.Context, from, to *tuntest.ChannelTUN, packet []byte) {
	t.Helper()
	select {
	case from.Outbound <- packet:
	case <-ctx.Done():
		t.Fatal("timed out writing to the in-memory TUN")
	}
	select {
	case received := <-to.Inbound:
		if !bytes.Equal(received, packet) {
			t.Fatal("the tunnel changed the packet")
		}
	case <-ctx.Done():
		t.Fatal("timed out receiving through the authenticated tunnel")
	}
}

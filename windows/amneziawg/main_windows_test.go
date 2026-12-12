package main

import (
	"bufio"
	"bytes"
	"context"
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
	for family, expected := range map[winipcfg.AddressFamily][]string{
		windows.AF_INET:  {"routes 0.0.0.0/0", "addresses 10.240.0.2/32"},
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

func TestProfileHandshakeAndTrafficOverWindowsUDP(t *testing.T) {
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
	client, err := newConfiguredDevice(clientTUN.TUN(), conn.NewDefaultBind(), clientUAPI)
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

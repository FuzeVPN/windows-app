// SPDX-License-Identifier: MPL-2.0

package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/xtls/xray-core/app/policy"
	"github.com/xtls/xray-core/app/proxyman"
	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/protocol"
	"github.com/xtls/xray-core/common/serial"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/proxy/freedom"
	"github.com/xtls/xray-core/proxy/vless"
	vlessin "github.com/xtls/xray-core/proxy/vless/inbound"
	"github.com/xtls/xray-core/transport/internet"
	"github.com/xtls/xray-core/transport/internet/reality"
	"github.com/xtls/xray-core/transport/internet/splithttp"
	"github.com/xtls/xray-core/transport/internet/udp"
	"golang.org/x/sys/windows"
)

// Only the two fixture destinations are accepted. Each maps to a local
// socket, so a wrong VLESS target fails the round trip without sending data
// outside the machine. The entry is reached through the real dialer, and
// therefore through its connection limit.
type testRelay struct {
	entry    *stealthDialer
	endpoint string
}

func (testRelay) DestIpAddress() net.IP { return nil }

func (r testRelay) Dial(ctx context.Context, source xnet.Address, dest xnet.Destination,
	options *internet.SocketConfig) (net.Conn, error) {
	switch dest.String() {
	case "tcp:192.0.2.10:443":
		return r.entry.Dial(ctx, source, xnet.TCPDestination(
			xnet.IPAddress(r.entry.remote.Addr().AsSlice()), xnet.Port(r.entry.remote.Port())), options)
	case "udp:198.51.100.35:51820":
		return net.Dial("udp4", r.endpoint)
	}
	return nil, errors.New("unexpected test destination")
}

// The real Stealth client, and an Xray entry that forwards to a simulated
// WireGuard server.
type relayFixture struct {
	node   *net.UDPConn
	local  *net.UDPAddr
	sender *localSender
	slots  chan struct{}

	exchanges byte
}

// With shortLived, the entry ends a stream after a second without traffic and
// the client admits any source and replaces an XHTTP connection after a second.
func startRelay(t *testing.T, fixture string, connections int, shortLived bool) *relayFixture {
	t.Helper()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	cfg, err := decodeStealth([]byte(strings.Replace(fixture, `"maxParallelConnections":2`,
		fmt.Sprintf(`"maxParallelConnections":%d`, connections), 1)))
	must(err)
	key, err := ecdh.X25519().GenerateKey(rand.Reader)
	must(err)
	cfg.publicKey = key.PublicKey().Bytes()
	site := httptest.NewUnstartedServer(http.NotFoundHandler())
	site.EnableHTTP2 = true
	site.Config.ErrorLog = log.New(io.Discard, "", 0)
	site.StartTLS()
	t.Cleanup(site.Close)
	node, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	must(err)
	t.Cleanup(func() { node.Close() })
	probe, err := net.Listen("tcp4", "127.0.0.1:0")
	must(err)
	entry := probe.Addr().(*net.TCPAddr).AddrPort()
	var index uint32
	must(windows.GetBestInterfaceEx(&windows.SockaddrInet4{Addr: [4]byte{127, 0, 0, 1}}, &index))
	slots := make(chan struct{}, connections)
	internet.UseAlternativeSystemDialer(testRelay{
		&stealthDialer{entry, func(netip.Addr) (uint32, error) { return index, nil }, slots},
		node.LocalAddr().String()})
	security := serial.ToTypedMessage(&reality.Config{
		Type: "tcp", Dest: site.Listener.Addr().String(), ServerNames: []string{cfg.ServerName},
		PrivateKey: key.Bytes(), ShortIds: [][]byte{cfg.shortID[:]},
	})
	stream := &internet.StreamConfig{
		ProtocolName: "tcp", SecurityType: security.Type, SecuritySettings: []*serial.TypedMessage{security},
	}
	if cfg.Type == "vless-reality-xhttp" {
		stream.ProtocolName = "splithttp"
		stream.TransportSettings = []*internet.TransportConfig{{
			ProtocolName: stream.ProtocolName, Settings: serial.ToTypedMessage(cfg.xhttp()),
		}}
	}
	apps := cfg.xray(32000).App
	if shortLived {
		apps[len(apps)-1] = serial.ToTypedMessage(&policy.Config{Level: map[uint32]*policy.Policy{0: {
			Timeout: &policy.Policy_Timeout{ConnectionIdle: &policy.Second{Value: 1}},
		}}})
	}
	server, err := core.New(&core.Config{
		App: apps,
		Inbound: []*core.InboundHandlerConfig{{
			ReceiverSettings: serial.ToTypedMessage(&proxyman.ReceiverConfig{
				PortList: &xnet.PortList{Range: []*xnet.PortRange{xnet.SinglePortRange(xnet.Port(entry.Port()))}},
				Listen:   xnet.NewIPOrDomain(xnet.LocalHostIP), StreamSettings: stream,
			}),
			ProxySettings: serial.ToTypedMessage(&vlessin.Config{
				Users:      []*protocol.User{{Account: serial.ToTypedMessage(&vless.Account{Id: cfg.UUID})}},
				Decryption: "none",
			}),
		}},
		Outbound: []*core.OutboundHandlerConfig{{
			ProxySettings: serial.ToTypedMessage(&freedom.Config{FinalRules: []*freedom.FinalRuleConfig{{
				Action: freedom.RuleAction_Allow, Networks: []xnet.Network{xnet.Network_UDP},
			}}}),
		}},
	})
	probe.Close()
	must(err)
	must(server.Start())
	t.Cleanup(func() { server.Close() })
	sender := newLocalSender()
	var client *core.Instance
	var port uint16
	if shortLived {
		client, port, err = startShortLived(t.Context(), cfg)
	} else {
		client, port, err = startStealth(t.Context(), cfg, sender)
	}
	must(err)
	t.Cleanup(func() { client.Close() })
	local := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: int(port)}
	return &relayFixture{node: node, local: local, sender: sender, slots: slots}
}

// startStealth, with an XHTTP connection that is replaced after one second
// instead of 30 to 50 minutes.
func startShortLived(ctx context.Context, cfg *stealthConfig) (*core.Instance, uint16, error) {
	probe, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		return nil, 0, err
	}
	port := probe.LocalAddr().(*net.UDPAddr).AddrPort().Port()
	config := cfg.xray(port)
	settings, err := config.Outbound[0].SenderSettings.GetInstance()
	if err != nil {
		return nil, 0, err
	}
	xhttp := cfg.xhttp()
	xhttp.Xmux.HMaxReusableSecs = &splithttp.RangeConfig{From: 1, To: 1}
	settings.(*proxyman.SenderConfig).StreamSettings.TransportSettings[0].Settings = serial.ToTypedMessage(xhttp)
	config.Outbound[0].SenderSettings = serial.ToTypedMessage(settings)
	udp.AdmitSource = func(*net.UDPAddr) bool { return true }
	engine, err := core.NewWithContext(ctx, config)
	probe.Close()
	if err != nil {
		return nil, 0, err
	}
	return engine, port, engine.Start()
}

func (r *relayFixture) dial(t *testing.T) *net.UDPConn {
	t.Helper()
	conn, err := net.DialUDP("udp4", nil, r.local)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	return conn
}

func (r *relayFixture) admit(source *net.UDPConn) {
	r.sender.admit(source.LocalAddr().(*net.UDPAddr).AddrPort().Port())
}

func relayDatagram(kind byte, size int) []byte {
	datagram := make([]byte, size)
	datagram[0] = kind
	return datagram
}

// Both directions, sending again at each interval: an isolated UDP loss does
// not explain a failure. Late datagrams of an earlier exchange are ignored.
func (r *relayFixture) roundTrip(peer *net.UDPConn, limit, interval time.Duration) error {
	r.exchanges++
	datagram, reply := relayDatagram(1, 148), relayDatagram(2, 92)
	datagram[1], reply[1] = r.exchanges, r.exchanges
	buf := make([]byte, 2048)
	receive := func(conn *net.UDPConn, expected []byte) (*net.UDPAddr, error) {
		conn.SetReadDeadline(time.Now().Add(interval))
		for {
			n, addr, err := conn.ReadFromUDP(buf)
			if err != nil || bytes.Equal(buf[:n], expected) {
				return addr, err
			}
		}
	}
	var err error
	for end := time.Now().Add(limit); time.Now().Before(end); {
		if _, err := peer.Write(datagram); err != nil {
			return err
		}
		var addr *net.UDPAddr
		if addr, err = receive(r.node, datagram); err != nil {
			err = fmt.Errorf("activation did not receive UDP datagram: %w", err)
			continue
		}
		if _, err := r.node.WriteToUDP(reply, addr); err != nil {
			return err
		}
		if _, err = receive(peer, reply); err == nil {
			return nil
		}
		err = fmt.Errorf("peer did not receive UDP response: %w", err)
	}
	return fmt.Errorf("%w, %d of %d connections used", err, len(r.slots), cap(r.slots))
}

func checkRelay(t *testing.T, fixture string) {
	relay := startRelay(t, fixture, 2, false)
	peer := relay.dial(t)
	relay.admit(peer)
	if err := relay.roundTrip(peer, 10*time.Second, 10*time.Second); err != nil {
		t.Fatal(err)
	}
}

// AUDIT8516-285: a datagram from any other local program holds none of the
// connections the entry admits, before or after WireGuard's port is known.
// AUDIT151-18: a datagram larger than the relay's buffer, from any source,
// does not end the listener.
func checkForeignSender(t *testing.T, fixture string) {
	relay := startRelay(t, fixture, 1, false)
	foreign, peer := relay.dial(t), relay.dial(t)
	// Windows lets another program take WireGuard's port on another loopback
	// address.
	namesake, err := net.DialUDP("udp4", &net.UDPAddr{
		IP: net.IPv4(127, 0, 0, 2), Port: peer.LocalAddr().(*net.UDPAddr).Port}, relay.local)
	if err != nil {
		t.Fatal(err)
	}
	defer namesake.Close()
	send := func(source *net.UDPConn, size int) {
		t.Helper()
		if n, err := source.Write(relayDatagram(3, size)); err != nil || n != size {
			t.Fatalf("sent %d of %d bytes: %v", n, size, err)
		}
	}
	send(foreign, 148)
	send(namesake, 148)
	send(foreign, 9000)
	// WireGuard's first datagram leaves before its port is known: it is
	// delivered without a second one.
	first := relayDatagram(1, 148)
	if _, err := peer.Write(first); err != nil {
		t.Fatal(err)
	}
	time.Sleep(200 * time.Millisecond)
	if len(relay.slots) != 0 {
		t.Fatal("a connection was opened before WireGuard's port was known")
	}
	relay.admit(peer)
	relay.node.SetReadDeadline(time.Now().Add(8 * time.Second))
	buf := make([]byte, 2048)
	if n, _, err := relay.node.ReadFromUDP(buf); err != nil || !bytes.Equal(buf[:n], first) {
		t.Fatalf("WireGuard's first datagram was not the first one delivered: %v (%d of 1 connections used)",
			err, len(relay.slots))
	}
	for _, size := range []int{148, 8193, 65507} {
		send(foreign, size)
		send(namesake, size)
	}
	send(peer, 8193)
	if err := relay.roundTrip(peer, 6*time.Second, time.Second); err != nil {
		t.Fatal(err)
	}
}

// AUDIT8516-286: with a single connection allowed, the one that XHTTP retires
// leaves its slot to its replacement, whether its last stream ended before
// the replacement was needed or after.
func checkRetiredConnection(t *testing.T, fixture string) {
	relay := startRelay(t, fixture, 1, true)
	peer := relay.dial(t)
	if err := relay.roundTrip(peer, 8*time.Second, time.Second); err != nil {
		t.Fatal(err)
	}
	// The entry ends the stream after two seconds. The next datagrams, one per
	// second, must open another one at once: on the old stream they are lost.
	time.Sleep(2500 * time.Millisecond)
	if len(relay.slots) != 1 {
		t.Fatal("the entry closed the connection, not only the stream")
	}
	if err := relay.roundTrip(peer, 8*time.Second, time.Second); err != nil {
		t.Fatal(err)
	}
	next := relay.dial(t)
	for range 5 {
		time.Sleep(300 * time.Millisecond)
		if err := relay.roundTrip(peer, 2*time.Second, time.Second); err != nil {
			t.Fatal(err)
		}
	}
	if err := relay.roundTrip(next, 300*time.Millisecond, 300*time.Millisecond); err == nil {
		t.Fatal("a second connection was opened beyond the limit")
	}
	if err := relay.roundTrip(next, 8*time.Second, time.Second); err != nil {
		t.Fatalf("after the end of the previous stream: %v", err)
	}
}

// The records the broker exchanges with the helper, over the real entry point.
func checkHelperRecords(t *testing.T, fixture string) {
	if _, err := newStealthDialer(netip.MustParseAddrPort("192.0.2.10:443"), 2); err != nil {
		t.Skipf("no usable physical interface: %v", err)
	}
	stealthBuild = core.Version()
	for record, admitted := range map[string]bool{"SOURCE 51820\n": true, "SOURCE 0\n": false} {
		input, broker := io.Pipe()
		output, helper := io.Pipe()
		ended := make(chan string, 1)
		go func() { ended <- runStealth(input, helper) }()
		if _, err := fmt.Fprintf(broker, "CONFIG %d\n%s", len(fixture), fixture); err != nil {
			t.Fatal(err)
		}
		var port uint16
		if _, err := fmt.Fscanf(output, "READY %d\n", &port); err != nil || port == 0 {
			t.Fatalf("relay not ready: %v", err)
		}
		if _, err := io.WriteString(broker, record); err != nil {
			t.Fatal(err)
		}
		if admitted {
			for source, served := range map[string]bool{"127.0.0.1:51820": true,
				"127.0.0.1:51821": false, "127.0.0.2:51820": false} {
				if udp.AdmitSource(net.UDPAddrFromAddrPort(netip.MustParseAddrPort(source))) != served {
					t.Fatalf("the relay does not serve exactly the source it was given: %s", source)
				}
			}
			select {
			case <-ended:
				t.Fatal("the attempt ended with its source")
			case <-time.After(200 * time.Millisecond):
			}
			broker.Close()
		}
		select {
		case code := <-ended:
			if code != "" {
				t.Fatalf("unexpected error %q", code)
			}
		case <-time.After(5 * time.Second):
			t.Fatal("the attempt did not end")
		}
	}
}

func TestStealthSourceRecord(t *testing.T) {
	if port, err := readSource(bufio.NewReaderSize(strings.NewReader("SOURCE 51820\n"), 32)); err != nil || port != 51820 {
		t.Fatalf("valid source refused: %d, %v", port, err)
	}
	for _, record := range []string{"", "SOURCE 51820", "SOURCE 0\n", "SOURCE 65536\n", "SOURCE -1\n",
		"SOURCE \n", "51820\n", "SOURCE 5 1\n", "SOURCE 51820\r\n", strings.Repeat("0", 64) + "\n"} {
		if _, err := readSource(bufio.NewReaderSize(strings.NewReader(record), 32)); err == nil {
			t.Errorf("invalid source accepted: %q", record)
		}
	}
}

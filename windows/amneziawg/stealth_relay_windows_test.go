// SPDX-License-Identifier: MPL-2.0

package main

import (
	"bytes"
	"crypto/ecdh"
	"crypto/rand"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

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
)

// Only the two fixture destinations are accepted. Each maps to a local
// socket, so a wrong VLESS target fails the round trip without sending data
// outside the machine.
type testRelay struct{ entry, endpoint string }

func (r testRelay) Dial(network, address string) (net.Conn, error) {
	switch {
	case network == "tcp" && address == "192.0.2.10:443":
		return net.Dial("tcp4", r.entry)
	case network == "udp" && address == "198.51.100.35:51820":
		return net.Dial("udp4", r.endpoint)
	}
	return nil, errors.New("unexpected test destination")
}

func checkRelay(t *testing.T, fixture string) {
	t.Helper()
	cfg, err := decodeStealth([]byte(fixture))
	if err != nil {
		t.Fatal(err)
	}
	key, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	cfg.publicKey = key.PublicKey().Bytes()
	site := httptest.NewUnstartedServer(http.NotFoundHandler())
	site.EnableHTTP2 = true
	site.Config.ErrorLog = log.New(io.Discard, "", 0)
	site.StartTLS()
	defer site.Close()
	node, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer node.Close()
	probe, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := probe.Addr().(*net.TCPAddr).Port
	relay := testRelay{probe.Addr().String(), node.LocalAddr().String()}
	internet.UseAlternativeSystemDialer(internet.WithAdapter(relay))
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
	server, err := core.New(&core.Config{
		App: cfg.xray(32000).App,
		Inbound: []*core.InboundHandlerConfig{{
			ReceiverSettings: serial.ToTypedMessage(&proxyman.ReceiverConfig{
				PortList: &xnet.PortList{Range: []*xnet.PortRange{xnet.SinglePortRange(xnet.Port(port))}},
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
	if err != nil {
		t.Fatal(err)
	}
	if err = server.Start(); err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	client, localPort, err := startStealth(t.Context(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	peer, err := net.DialUDP("udp4", nil, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: int(localPort)})
	if err != nil {
		t.Fatal(err)
	}
	defer peer.Close()
	deadline := time.Now().Add(10 * time.Second)
	node.SetDeadline(deadline)
	peer.SetDeadline(deadline)
	datagram := make([]byte, 148)
	datagram[0] = 1
	if _, err := peer.Write(datagram); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 2048)
	n, addr, err := node.ReadFromUDP(buf)
	if err != nil || !bytes.Equal(buf[:n], datagram) {
		t.Fatalf("activation did not receive UDP datagram: %v", err)
	}
	reply := make([]byte, 92)
	reply[0] = 2
	if _, err := node.WriteToUDP(reply, addr); err != nil {
		t.Fatal(err)
	}
	n, err = peer.Read(buf)
	if err != nil || !bytes.Equal(buf[:n], reply) {
		t.Fatalf("peer did not receive UDP response: %v", err)
	}
}

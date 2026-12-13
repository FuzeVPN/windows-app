// SPDX-License-Identifier: MPL-2.0

package main

import (
	"bytes"
	"strings"
	"testing"

	"github.com/xtls/xray-core/app/proxyman"
	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/proxy/dokodemo"
	"github.com/xtls/xray-core/proxy/vless"
	vlessout "github.com/xtls/xray-core/proxy/vless/outbound"
	"github.com/xtls/xray-core/transport/internet/reality"
	"github.com/xtls/xray-core/transport/internet/splithttp"
)

// Public test vectors only. All TCP dials of the engine tests are intercepted.
const stealthBase = `{
  "address":"192.0.2.10","port":443,
  "serverName":"www.example.test","fingerprint":"chrome",
  "uuid":"aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee",
  "publicKey":"hSDwCYkwp1R0i33ctD73Wg2_Og0mOBr066SpjqqbTmo","shortId":"aabb",
  "endpoint":"198.51.100.35:51820","maxParallelConnections":2,`

const stealthFixture = stealthBase + `"type":"vless-reality-raw"}`
const stealthXHTTPFixture = stealthBase + `"type":"vless-reality-xhttp","path":"/entry","mode":"auto"}`

func TestStealthXrayContract(t *testing.T) {
	if core.Version() != "26.11.9" {
		t.Fatal("unexpected embedded Xray version")
	}
	for _, fixture := range []string{stealthFixture, stealthXHTTPFixture} {
		cfg, err := decodeStealth([]byte(fixture))
		if err != nil {
			t.Fatal(err)
		}
		x := cfg.xray(41666)
		if len(x.Inbound) != 1 || len(x.Outbound) != 1 {
			t.Fatal("extra Xray handler")
		}
		receiver, _ := x.Inbound[0].ReceiverSettings.GetInstance()
		in := receiver.(*proxyman.ReceiverConfig)
		if in.Listen.AsAddress() != xnet.LocalHostIP || len(in.PortList.Range) != 1 ||
			in.PortList.Range[0].From != 41666 || in.PortList.Range[0].To != 41666 {
			t.Fatal("listener must use one loopback port")
		}
		rewrite, _ := x.Inbound[0].ProxySettings.GetInstance()
		dest := rewrite.(*dokodemo.Config)
		if len(dest.AllowedNetworks) != 1 || dest.AllowedNetworks[0] != xnet.Network_UDP ||
			dest.RewriteAddress.AsAddress().String() != "198.51.100.35" || dest.RewritePort != 51820 {
			t.Fatal("changed the activation destination")
		}
		route, _ := x.Outbound[0].ProxySettings.GetInstance()
		entry := route.(*vlessout.Config).Vnext
		account, _ := entry.User.Account.GetInstance()
		if entry.Address.AsAddress().String() != "192.0.2.10" || entry.Port != 443 ||
			account.(*vless.Account).Id != cfg.UUID || account.(*vless.Account).Encryption != "none" {
			t.Fatal("wrong VLESS outbound")
		}
		sender, _ := x.Outbound[0].SenderSettings.GetInstance()
		stream := sender.(*proxyman.SenderConfig).StreamSettings
		secured, _ := stream.SecuritySettings[0].GetInstance()
		tls := secured.(*reality.Config)
		if tls.Fingerprint != "chrome" || tls.ServerName != "www.example.test" || tls.SpiderX != "" ||
			!bytes.Equal(tls.PublicKey, cfg.publicKey) || !bytes.Equal(tls.ShortId, []byte{170, 187, 0, 0, 0, 0, 0, 0}) {
			t.Fatal("wrong REALITY options")
		}
		if fixture == stealthFixture {
			if stream.ProtocolName != "tcp" || len(stream.TransportSettings) != 0 {
				t.Fatal("wrong raw transport")
			}
		} else {
			transport, _ := stream.TransportSettings[0].Settings.GetInstance()
			http := transport.(*splithttp.Config)
			if stream.ProtocolName != "splithttp" || http.Mode != "auto" || http.Path != "/entry" ||
				http.Xmux.MaxConnections.From != 2 || http.Xmux.MaxConnections.To != 2 {
				t.Fatal("wrong XHTTP options")
			}
		}
	}
}

func TestStealthOriginalEndpoint(t *testing.T) {
	for target, host := range map[string]string{
		"[2001:db8::35]:51820": "2001:db8::35", "node.example.test:51820": "node.example.test",
	} {
		cfg, err := decodeStealth([]byte(strings.Replace(stealthFixture, "198.51.100.35:51820", target, 1)))
		if err != nil || cfg.targetHost != host || cfg.targetPort != 51820 {
			t.Fatal("invalid activation endpoint")
		}
	}
}

func TestStealthRejectsMalformedConfiguration(t *testing.T) {
	for _, change := range [][2]string{
		{"192.0.2.10", "localhost"}, {"192.0.2.10", "127.0.0.1"}, {"192.0.2.10", "::ffff:192.0.2.10"},
		{"192.0.2.10", "fe80::a%2"}, {"443", "65536"}, {"443", "0"},
		{"www.example.test", "fuzevpn.com"}, {"www.example.test", "bad-.test"},
		{"www.example.test", "192.0.2.1"}, {"chrome", "firefox"},
		{"aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee", "00000000-0000-0000-0000-000000000000"},
		{"aabb", "aa0"}, {"aabb", "zz11"}, {"aabb", "112233445566778899"},
		{"hSDwCYkw", "hSDw%Ykw"}, {"198.51.100.35:51820", "127.0.0.1:42"},
		{"198.51.100.35:51820", "[node.example.test]:51820"}, {"198.51.100.35:51820", "node.example.test"},
		{`"maxParallelConnections":2`, `"maxParallelConnections":4`},
		{"vless-reality-raw", "vless-reality-xhttp"},
		{`"type":`, `"type":"vless-reality-raw","type":`}, {`"type":`, `"log":{},"type":`},
		{"}", "}{}"}, {"}", `,"mode":"auto"}`},
	} {
		value := strings.Replace(stealthFixture, change[0], change[1], 1)
		if _, err := decodeStealth([]byte(value)); err == nil {
			t.Fatalf("invalid field accepted: %s", change[0])
		}
		var output bytes.Buffer
		if runStealth(framedReader(value), &output) != "invalid_config" || output.Len() != 0 {
			t.Fatalf("invalid field accepted or logged: %s", change[0])
		}
	}
	for _, invalid := range []string{"?test", "/x?token=3", "/x#bad", "/"} {
		if _, err := decodeStealth([]byte(strings.Replace(stealthXHTTPFixture, "/entry", invalid, 1))); err == nil {
			t.Fatal("invalid path accepted")
		}
	}
}

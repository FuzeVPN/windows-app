// SPDX-License-Identifier: MPL-2.0

package main

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"os"
	"os/exec"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/xtls/xray-core/transport/internet"
)

// Keep Xray's process-wide dialer and any asynchronous retries in the same
// lifetime as one helper. No dial in these tests can reach the real network.
func TestStealthLoopbackTransport(t *testing.T) {
	const childMode = "FUZEVPN_TEST_STEALTH_TRANSPORT"
	checks := map[string]func(*testing.T, string){
		"handshake": checkLoopbackTransport, "relay": checkRelay,
		"foreign": checkForeignSender, "retired": checkRetiredConnection,
		"helper": checkHelperRecords,
	}
	fixtures := map[string]string{"raw": stealthFixture, "xhttp": stealthXHTTPFixture}
	if check, transport, ok := strings.Cut(os.Getenv(childMode), "-"); ok {
		checks[check](t, fixtures[transport])
		return
	}
	for _, mode := range []string{
		"handshake-raw", "handshake-xhttp", "relay-raw", "relay-xhttp",
		"foreign-raw", "foreign-xhttp", "retired-xhttp", "helper-raw",
	} {
		t.Run(mode, func(t *testing.T) {
			t.Parallel()
			ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
			defer cancel()
			cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestStealthLoopbackTransport$")
			cmd.Env = append(os.Environ(), childMode+"="+mode)
			if stealthBuild != "" {
				// Neither inherited logging nor a malformed XUDP setting may
				// affect the broker's child, including package initialization.
				cmd.Env = append(cmd.Env, "XRAY_XUDP_SHOW=true", "XRAY_XUDP_BASEKEY=invalid")
			}
			output, err := cmd.CombinedOutput()
			if err != nil {
				t.Fatalf("transport test failed: %v\n%s", err, output)
			}
			if strings.TrimSpace(string(output)) != "PASS" {
				t.Fatal("unexpected output from Xray")
			}
		})
	}
}

type transportProbe struct {
	peer       chan net.Conn
	unexpected atomic.Bool
}

func (p *transportProbe) Dial(network, address string) (net.Conn, error) {
	if network != "tcp" || address != "192.0.2.10:443" {
		p.unexpected.Store(true)
		return nil, errors.New("unexpected destination")
	}
	client, server := net.Pipe()
	select {
	case p.peer <- server:
		return client, nil
	default:
		client.Close()
		server.Close()
		return nil, errors.New("probe busy")
	}
}

func checkLoopbackTransport(t *testing.T, fixture string) {
	cfg, err := decodeStealth([]byte(fixture))
	if err != nil {
		t.Fatal("test profile rejected")
	}
	probe := &transportProbe{peer: make(chan net.Conn, 1)}
	internet.UseAlternativeSystemDialer(internet.WithAdapter(probe))
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	sender := newLocalSender()
	instance, port, err := startStealth(ctx, cfg, sender)
	if err != nil || port == 0 {
		t.Fatal("loopback listener unavailable")
	}
	local := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: int(port)}
	defer func() {
		cancel()
		if err := instance.Close(); err != nil {
			t.Error("could not stop Xray")
		}
		listener, err := net.ListenUDP("udp4", local)
		if err != nil {
			t.Error("listener still bound after shutdown")
		} else {
			listener.Close()
		}
	}()
	udp, err := net.DialUDP("udp4", nil, local)
	if err != nil {
		t.Fatal(err)
	}
	defer udp.Close()
	sender.admit(udp.LocalAddr().(*net.UDPAddr).AddrPort().Port())
	datagram := make([]byte, 148)
	datagram[0] = 1
	if _, err := udp.Write(datagram); err != nil {
		t.Fatal(err)
	}
	select {
	case peer := <-probe.peer:
		defer peer.Close()
		deadline, _ := ctx.Deadline()
		if err := peer.SetDeadline(deadline); err != nil {
			t.Fatal(err)
		}
		// Inspect the real ClientHello without issuing a certificate or
		// accepting a session. The client must use the entry's SNI.
		seen := false
		server := tls.Server(peer, &tls.Config{
			GetConfigForClient: func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
				seen = hello.ServerName == "www.example.test" &&
					slices.Contains(hello.SupportedVersions, tls.VersionTLS13) &&
					slices.Contains(hello.SupportedCurves, tls.X25519MLKEM768)
				return nil, errors.New("end of offline probe")
			},
		})
		if server.HandshakeContext(ctx) == nil || !seen {
			t.Fatal("expected a TLS 1.3 ClientHello with the configured SNI and hybrid key exchange")
		}
	case <-ctx.Done():
		t.Fatal("UDP did not trigger a TCP connection to the entry")
	}
	if probe.unexpected.Load() {
		t.Fatal("unexpected connection outside the selected entry")
	}
}

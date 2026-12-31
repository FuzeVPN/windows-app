// SPDX-License-Identifier: MPL-2.0

package main

import (
	"context"
	"net"
	"net/netip"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/amnezia-vpn/amneziawg-windows/v3/conf"
	"golang.org/x/net/dns/dnsmessage"
	"golang.org/x/sys/windows"
)

func probeResolver(t *testing.T) (*net.UDPConn, uint32) {
	t.Helper()
	var index uint32
	if err := windows.GetBestInterfaceEx(&windows.SockaddrInet4{Addr: [4]byte{127, 0, 0, 1}}, &index); err != nil {
		t.Fatal(err)
	}
	server, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { server.Close() })
	if err := server.SetDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatal(err)
	}
	return server, index
}

func TestProbeDNSLoopback(t *testing.T) {
	question := dnsmessage.Question{
		Name: dnsmessage.MustNewName("fuzevpn.com."), Class: dnsmessage.ClassINET, Type: dnsmessage.TypeA,
	}
	for _, tc := range []struct {
		name string
		want bool
		edit func(*dnsmessage.Message)
	}{
		{"A", true, nil},
		{"NXDOMAIN", true, func(m *dnsmessage.Message) { m.RCode, m.Answers = dnsmessage.RCodeNameError, nil }},
		{"mismatched ID", false, func(m *dnsmessage.Message) { m.ID++ }},
		{"wrong opcode", false, func(m *dnsmessage.Message) { m.OpCode = 1 }},
		{"missing question", false, func(m *dnsmessage.Message) { m.Questions = nil }},
		{"wrong class", false, func(m *dnsmessage.Message) { m.Questions[0].Class = dnsmessage.ClassCHAOS }},
		{"wrong type", false, func(m *dnsmessage.Message) { m.Questions[0].Type = dnsmessage.TypeAAAA }},
		{"wrong name", false, func(m *dnsmessage.Message) { m.Questions[0].Name = dnsmessage.MustNewName("example.test.") }},
		{"extra question", false, func(m *dnsmessage.Message) { m.Questions = append(m.Questions, question) }},
		{"missing answer", false, func(m *dnsmessage.Message) { m.Answers = nil }},
		{"wrong answer class", false, func(m *dnsmessage.Message) { m.Answers[0].Header.Class = dnsmessage.ClassCHAOS }},
		{"unrelated answer", false, func(m *dnsmessage.Message) { m.Answers[0].Header.Name = dnsmessage.MustNewName("example.test.") }},
		{"NXDOMAIN with answer", false, func(m *dnsmessage.Message) { m.RCode = dnsmessage.RCodeNameError }},
		{"not a reply", false, func(m *dnsmessage.Message) { m.Response = false }},
		{"truncated", false, func(m *dnsmessage.Message) { m.Truncated = true }},
		{"server failure", false, func(m *dnsmessage.Message) { m.RCode = dnsmessage.RCodeServerFailure }},
		{"malformed", false, nil},
		{"oversized", false, nil},
		{"larger than the buffer", false, nil},
		{"canceled while reading", false, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			server, index := probeResolver(t)
			resolver := server.LocalAddr().(*net.UDPAddr).AddrPort()
			ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
			defer cancel()
			done := make(chan [2]bool, 1)
			go func() {
				confirmed, answered := probeDNS(ctx, index, resolver.Addr().AsSlice(), resolver)
				done <- [2]bool{confirmed, answered}
			}()

			var packet [1024]byte
			n, client, err := server.ReadFromUDPAddrPort(packet[:])
			if err != nil {
				t.Fatal(err)
			}
			var message dnsmessage.Message
			if client.Addr() != resolver.Addr() || message.Unpack(packet[:n]) != nil || message.Response ||
				len(message.Questions) != 1 || message.Questions[0] != question {
				t.Fatal("expected a single fuzevpn.com. IN A query from the bound loopback address")
			}
			if tc.name == "canceled while reading" {
				cancel()
			} else {
				message.Response = true
				message.Answers = []dnsmessage.Resource{{
					Header: dnsmessage.ResourceHeader{Name: question.Name, Class: question.Class, TTL: 60},
					Body:   &dnsmessage.AResource{A: [4]byte{192, 0, 2, 1}},
				}}
				if tc.edit != nil {
					tc.edit(&message)
				}
				wire, err := message.Pack()
				if err != nil {
					t.Fatal(err)
				}
				switch tc.name {
				case "malformed":
					wire = wire[:len(wire)-1]
				case "oversized":
					wire = append(wire, make([]byte, 513-len(wire))...)
				case "larger than the buffer":
					wire = append(wire, make([]byte, 600-len(wire))...)
				}
				if _, err := server.WriteToUDPAddrPort(wire, client); err != nil {
					t.Fatal(err)
				}
			}
			select {
			case got := <-done:
				if want := [2]bool{tc.want, tc.name != "canceled while reading"}; got != want {
					t.Fatalf("probeDNS returned %v, want %v", got, want)
				}
			case <-time.After(time.Second):
				t.Fatal("probeDNS did not finish promptly")
			}
		})
	}
}

func TestProbeDNSRejectsUnboundOrWrongFamily(t *testing.T) {
	server, index := probeResolver(t)
	resolver := server.LocalAddr().(*net.UDPAddr).AddrPort()
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	ip := net.IP(resolver.Addr().AsSlice())
	v6 := netip.AddrPortFrom(netip.IPv6Loopback(), resolver.Port())
	accepted := func(index uint32, localIP net.IP, resolver netip.AddrPort) bool {
		confirmed, answered := probeDNS(ctx, index, localIP, resolver)
		return confirmed || answered
	}
	if accepted(0, ip, resolver) || accepted(index, net.IPv6loopback, resolver) ||
		accepted(index, ip, v6) || accepted(index, net.IPv4zero, resolver) ||
		accepted(index, ip, netip.AddrPortFrom(resolver.Addr(), 0)) || ctx.Err() != nil {
		t.Fatal("expected invalid bindings to be rejected before the DNS exchange")
	}
}

// No interface has this address, so that every check fails at once and sends
// nothing. The unusable last server ends the loop.
func TestRefusedProbeIsTriedAgainQuickly(t *testing.T) {
	_, index := probeResolver(t)
	refused := net.IPv4(192, 0, 2, 1)
	var elapsed time.Duration
	for range 5 { // A busy computer can delay the checks themselves.
		started := time.Now()
		if probeTunnel(t.Context(), index, []conf.IPCidr{{IP: net.IPv4(192, 0, 2, 2), Cidr: 32}},
			[]net.IP{refused, refused, refused, net.IPv4zero}, checkTraffic) {
			t.Fatal("a refused check was taken for traffic")
		}
		if elapsed = time.Since(started); elapsed < 1500*time.Millisecond {
			return
		}
	}
	t.Fatalf("three refused checks took %v", elapsed)
}

// A filtering network can let a tunnel start and cut it within seconds. Taken
// for a working one, it kept Automatic from going on to Stealth.
func TestTunnelIsConfirmedOnceItHasLasted(t *testing.T) {
	for _, tunnel := range []struct{ silentFrom, silentUntil, confirmedAfter time.Duration }{
		{silentFrom: 700 * time.Millisecond, silentUntil: time.Hour},
		{silentFrom: 3900 * time.Millisecond, silentUntil: time.Hour},
		{confirmedAfter: 4 * time.Second},
		// Lost packets only delay the answer.
		{silentFrom: time.Second, silentUntil: 6 * time.Second, confirmedAfter: 6 * time.Second},
	} {
		synctest.Test(t, func(t *testing.T) {
			// The broker gives up 15 seconds after the handshake.
			ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
			defer cancel()
			started := time.Now()
			confirmed := probeTunnel(ctx, 1, []conf.IPCidr{{IP: net.IPv4(192, 0, 2, 2), Cidr: 32}},
				[]net.IP{net.IPv4(192, 0, 2, 1)}, func(context.Context, uint32, net.IP, netip.AddrPort) bool {
					elapsed := time.Since(started)
					return elapsed < tunnel.silentFrom || elapsed >= tunnel.silentUntil
				})
			elapsed := time.Since(started)
			if confirmed != (tunnel.confirmedAfter != 0) || confirmed && elapsed != tunnel.confirmedAfter {
				t.Errorf("%+v: confirmed %v after %v", tunnel, confirmed, elapsed)
			}
		})
	}
}

// answerProbes is the resolver of the tunnel. reply gives the code of the
// answer to the nth question it receives, or false to leave it without one.
func answerProbes(t *testing.T, reply func(nth int, name string) (dnsmessage.RCode, bool)) (uint32, netip.AddrPort) {
	t.Helper()
	server, index := probeResolver(t)
	if err := server.SetDeadline(time.Now().Add(10 * time.Second)); err != nil {
		t.Fatal(err)
	}
	go func() {
		var packet [1024]byte
		for nth := 0; ; nth++ {
			n, client, err := server.ReadFromUDPAddrPort(packet[:])
			if err != nil {
				return
			}
			var message dnsmessage.Message
			if message.Unpack(packet[:n]) != nil || len(message.Questions) != 1 {
				continue
			}
			code, answered := reply(nth, message.Questions[0].Name.String())
			if !answered {
				continue
			}
			message.Response, message.RCode, message.Additionals = true, code, nil
			if wire, err := message.Pack(); err == nil {
				server.WriteToUDPAddrPort(wire, client)
			}
		}
	}()
	return index, server.LocalAddr().(*net.UDPAddr).AddrPort()
}

// Until the service opens the firewall for the tunnel, Windows can drop the
// first question without an error for its sender. The whole check used to wait
// four seconds for the answer.
func TestQuestionLostByFirewallIsAskedAgainQuickly(t *testing.T) {
	var confirmed bool
	var elapsed time.Duration
	for range 5 { // A busy computer can delay the checks themselves.
		index, resolver := answerProbes(t, func(nth int, _ string) (dnsmessage.RCode, bool) {
			return dnsmessage.RCodeNameError, nth > 0
		})
		started := time.Now()
		confirmed = checkTraffic(t.Context(), index, resolver.Addr().AsSlice(), resolver)
		if elapsed = time.Since(started); confirmed && elapsed < 1500*time.Millisecond {
			return
		}
	}
	t.Fatalf("one lost question: confirmed %v after %v", confirmed, elapsed)
}

// The HTTPS check asks the same resolver for its own server. When nothing
// answers yet, it would only keep the next question waiting for four seconds.
func TestHTTPSCheckFollowsAnUnusableAnswerOnly(t *testing.T) {
	for _, answers := range []bool{true, false} {
		var https atomic.Bool
		for range 5 { // A busy computer can delay the answers.
			index, resolver := answerProbes(t, func(_ int, name string) (dnsmessage.RCode, bool) {
				if name == "api.fuzevpn.com." {
					https.Store(true)
					return dnsmessage.RCodeNameError, true
				}
				return dnsmessage.RCodeServerFailure, answers
			})
			if checkTraffic(t.Context(), index, resolver.Addr().AsSlice(), resolver) {
				t.Fatal("no check could succeed")
			}
			if https.Load() == answers {
				break
			}
		}
		if https.Load() != answers {
			t.Fatalf("the resolver answers: %v, HTTPS check: %v", answers, https.Load())
		}
	}
}

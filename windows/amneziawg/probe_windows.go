package main

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"math/bits"
	"net"
	"net/http"
	"net/netip"
	"os"
	"syscall"
	"time"

	"github.com/amnezia-vpn/amneziawg-windows/v3/conf"
	"golang.org/x/net/dns/dnsmessage"
	"golang.org/x/sys/windows"
)

const probeURL = "https://api.fuzevpn.com/healthz"

// A filtering network can let a tunnel start and cut it within seconds. Only
// an answer that comes after this time confirms the tunnel, so that Automatic
// can still go on to Stealth.
const settleTime = 4 * time.Second

func probeTunnel(ctx context.Context, index uint32, addresses []conf.IPCidr, servers []net.IP,
	check func(context.Context, uint32, net.IP, netip.AddrPort) bool) bool {
	if index == 0 || len(addresses) == 0 || len(servers) == 0 {
		return false
	}
	started := time.Now()
	for attempt := 0; ctx.Err() == nil; attempt++ {
		address := addresses[(attempt/len(servers))%len(addresses)].IP
		server := servers[attempt%len(servers)]
		if !usableIPv4(address) || !usableIPv4(server) {
			return false
		}
		ip, _ := netip.AddrFromSlice(server.To4())
		// A check that fails at once must not be repeated without a pause.
		pause := 100 * time.Millisecond
		if check(ctx, index, address, netip.AddrPortFrom(ip, 53)) {
			if pause = settleTime - time.Since(started); pause <= 0 {
				return true
			}
		}
		timer := time.NewTimer(pause)
		select {
		case <-timer.C:
		case <-ctx.Done():
			timer.Stop()
			return false
		}
	}
	return false
}

// One answer of the tunnel's own resolver proves traffic in both directions,
// even when the control plane is unreachable. The HTTPS check needs that
// resolver too: it is only tried after an unusable answer.
func checkTraffic(ctx context.Context, index uint32, localIP net.IP, resolver netip.AddrPort) bool {
	confirmed, answered := probeDNS(ctx, index, localIP, resolver)
	return confirmed || answered && attemptProbe(ctx, index, localIP, resolver)
}

func bindTunnelIPv4(index uint32) func(string, string, syscall.RawConn) error {
	return func(_, _ string, socket syscall.RawConn) error {
		const ipUnicastIf = 31
		var bindErr error
		// Both Windows architectures use little-endian order for socket values.
		// IP_UNICAST_IF expects the IPv4 index in network byte order.
		err := socket.Control(func(handle uintptr) {
			bindErr = windows.SetsockoptInt(windows.Handle(handle), windows.IPPROTO_IP,
				ipUnicastIf, int(bits.ReverseBytes32(index)))
		})
		if err != nil {
			return err
		}
		return bindErr
	}
}

// A connected UDP socket pins the source address and accepts packets from
// the configured tunnel resolver only. This check bypasses the system DNS
// cache. No returned address is used. A matching negative answer also
// proves that the authenticated tunnel carried data in both directions.
func probeDNS(ctx context.Context, index uint32, localIP net.IP, resolver netip.AddrPort) (confirmed, answered bool) {
	if ctx.Err() != nil || index == 0 || localIP.To4() == nil || localIP.IsUnspecified() ||
		!resolver.Addr().Is4() || resolver.Addr().IsUnspecified() || resolver.Port() == 0 {
		return false, false
	}
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	dialer := net.Dialer{LocalAddr: &net.UDPAddr{IP: localIP}, Control: bindTunnelIPv4(index)}
	conn, err := dialer.DialContext(ctx, "udp4", resolver.String())
	if err != nil {
		return false, false
	}
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	defer stop()

	var id [2]byte
	rand.Read(id[:])
	question := dnsmessage.Question{
		Name: dnsmessage.MustNewName("fuzevpn.com."), Class: dnsmessage.ClassINET, Type: dnsmessage.TypeA,
	}
	query := dnsmessage.Message{
		Header:    dnsmessage.Header{ID: binary.BigEndian.Uint16(id[:]), RecursionDesired: true},
		Questions: []dnsmessage.Question{question},
	}
	request, err := query.Pack()
	if err != nil {
		return false, false
	}
	var packet [513]byte // No EDNS: reject truncated or oversized responses.
	var n int
	for {
		if _, err := conn.Write(request); err != nil {
			return false, false
		}
		// Until the service opens the firewall for the tunnel, Windows can drop
		// the question without an error: ask again instead of waiting.
		conn.SetReadDeadline(time.Now().Add(250 * time.Millisecond))
		if n, err = conn.Read(packet[:]); !errors.Is(err, os.ErrDeadlineExceeded) {
			break
		}
	}
	answered = n > 0
	var reply dnsmessage.Message
	if err != nil || ctx.Err() != nil || n > 512 || reply.Unpack(packet[:n]) != nil ||
		reply.ID != query.ID || !reply.Response || reply.Truncated || reply.OpCode != 0 ||
		len(reply.Questions) != 1 || reply.Questions[0] != question {
		return false, answered
	}
	if reply.RCode == dnsmessage.RCodeNameError {
		return len(reply.Answers) == 0, answered
	}
	if reply.RCode == dnsmessage.RCodeSuccess {
		for _, answer := range reply.Answers {
			if answer.Header.Type == question.Type && answer.Header.Class == question.Class &&
				answer.Header.Name == question.Name {
				return true, answered
			}
		}
	}
	return false, answered
}

func attemptProbe(ctx context.Context, index uint32, localIP net.IP, server netip.AddrPort) bool {
	ctx, cancel := context.WithTimeout(ctx, 4*time.Second)
	defer cancel()

	bindInterface := bindTunnelIPv4(index)
	resolver := &net.Resolver{
		PreferGo: true,
		Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
			dialer := net.Dialer{Control: bindInterface}
			if network == "tcp" || network == "tcp4" {
				dialer.LocalAddr = &net.TCPAddr{IP: localIP}
				network = "tcp4"
			} else {
				dialer.LocalAddr = &net.UDPAddr{IP: localIP}
				network = "udp4"
			}
			return dialer.DialContext(ctx, network, server.String())
		},
	}
	dialer := net.Dialer{LocalAddr: &net.TCPAddr{IP: localIP}, Resolver: resolver, Control: bindInterface}
	transport := &http.Transport{
		// The transport detaches connection setup from request cancellation.
		// Use the original four-second budget for this one-request probe.
		DialContext: func(_ context.Context, _, address string) (net.Conn, error) {
			return dialer.DialContext(ctx, "tcp4", address)
		},
		DisableKeepAlives:      true,
		MaxResponseHeaderBytes: 16 * 1024,
	}
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport, CheckRedirect: func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}}
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, probeURL, nil)
	if err != nil {
		return false
	}
	response, err := client.Do(request)
	if err != nil {
		return false
	}
	defer response.Body.Close()
	return response.StatusCode >= 200 && response.StatusCode < 300
}

package main

import (
	"context"
	"math/bits"
	"net"
	"net/http"
	"syscall"
	"time"

	"github.com/amnezia-vpn/amneziawg-windows/v3/conf"
	"golang.org/x/sys/windows"
)

const probeURL = "https://api.fuzevpn.com/healthz"

func probeTunnel(ctx context.Context, index uint32, addresses []conf.IPCidr, servers []net.IP) bool {
	for attempt := 0; ctx.Err() == nil; attempt++ {
		address := addresses[(attempt/len(servers))%len(addresses)].IP
		server := servers[attempt%len(servers)]
		if attemptProbe(ctx, index, address, server) {
			return true
		}
		timer := time.NewTimer(time.Second)
		select {
		case <-timer.C:
		case <-ctx.Done():
			timer.Stop()
			return false
		}
	}
	return false
}

func attemptProbe(ctx context.Context, index uint32, localIP, server net.IP) bool {
	ctx, cancel := context.WithTimeout(ctx, 4*time.Second)
	defer cancel()

	bindInterface := func(_, _ string, socket syscall.RawConn) error {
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
			return dialer.DialContext(ctx, network, net.JoinHostPort(server.String(), "53"))
		},
	}
	dialer := net.Dialer{LocalAddr: &net.TCPAddr{IP: localIP}, Resolver: resolver, Control: bindInterface}
	transport := &http.Transport{
		DialContext: func(ctx context.Context, _, address string) (net.Conn, error) {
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

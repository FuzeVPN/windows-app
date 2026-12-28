// SPDX-License-Identifier: MPL-2.0

package main

import (
	"context"
	"errors"
	"math/bits"
	"net"
	"net/netip"
	"runtime"
	"sync"
	"syscall"
	"time"

	"github.com/amnezia-vpn/amneziawg-windows/v3/tunnel/winipcfg"
	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/transport/internet"
	"golang.org/x/sys/windows"
)

// Each helper serves a single attempt. Pin only its TCP sockets to the
// physical interface, without changing system routes. The interface is chosen
// for each connection: the tunnel outlives a change of network.
type stealthDialer struct {
	remote netip.AddrPort
	// The index of the interface towards the entry, outside the tunnel.
	route func(netip.Addr) (uint32, error)
	slots chan struct{}
}

func newStealthDialer(remote netip.AddrPort, max int) (*stealthDialer, error) {
	addr := remote.Addr()
	if !validStealthIP(addr) || remote.Port() == 0 || max < 1 || max > 3 {
		return nil, errInvalidConfig
	}
	// No attempt starts without a usable interface.
	if _, err := stealthRoute(addr); err != nil {
		return nil, err
	}
	return &stealthDialer{remote, stealthRoute, make(chan struct{}, max)}, nil
}

// FuzeVPN's own adapters are left out of the choice: once the tunnel is up,
// its default routes would send the entry connection back into it.
func stealthRoute(remote netip.Addr) (uint32, error) {
	family := winipcfg.AddressFamily(windows.AF_INET)
	if remote.Is6() {
		family = windows.AF_INET6
	}
	routes, err := winipcfg.GetIPForwardTable2(family)
	if err != nil {
		return 0, err
	}
	index, luid := bestRoute(routes, remote.AsSlice(), func(luid winipcfg.LUID) (uint32, bool) {
		adapter, metric, up := activeInterface(luid, family)
		return metric, up && adapter.Alias() != "FuzeVPN" && adapter.Alias() != tunnelName
	})
	if index == 0 {
		return 0, windows.WSAEHOSTUNREACH
	}
	adapter, err := luid.Interface()
	if err != nil || adapter.Type == winipcfg.IfTypeSoftwareLoopback || adapter.Type == winipcfg.IfTypeTunnel {
		return 0, windows.WSAEHOSTUNREACH
	}
	addresses, err := winipcfg.GetUnicastIPAddressTable(family)
	if err != nil {
		return 0, err
	}
	for _, row := range addresses {
		// In particular, a link-local IPv6 address alone is not enough.
		if row.InterfaceLUID == luid && !row.SkipAsSource &&
			row.DadState == winipcfg.DadStatePreferred && row.Address.IP().IsGlobalUnicast() {
			return index, nil
		}
	}
	return 0, windows.WSAEHOSTUNREACH
}

func (d *stealthDialer) bind(_, _ string, socket syscall.RawConn) error {
	route, err := d.route(d.remote.Addr())
	if err != nil {
		return err
	}
	return bindToInterface(socket, d.remote.Addr().Is4(), route)
}

func bindToInterface(socket syscall.RawConn, ipv4 bool, route uint32) error {
	// Option 31 is IPV6_UNICAST_IF (host order) or IP_UNICAST_IF
	// (network order). Both supported Windows architectures are little endian.
	const unicastIf = 31
	level, index := windows.IPPROTO_IPV6, route
	if ipv4 {
		level, index = windows.IPPROTO_IP, bits.ReverseBytes32(index)
	}
	var bindErr error
	if err := socket.Control(func(fd uintptr) {
		bindErr = windows.SetsockoptInt(windows.Handle(fd), level, unicastIf, int(index))
	}); err != nil {
		return err
	}
	return bindErr
}

func (*stealthDialer) DestIpAddress() net.IP { return nil }

func (d *stealthDialer) Dial(ctx context.Context, _ xnet.Address, dest xnet.Destination,
	_ *internet.SocketConfig) (net.Conn, error) {
	// Ignore proxy-supplied socket options. Only the exact numeric TCP
	// destination selected by the broker can leave the machine.
	if dest.Network != xnet.Network_TCP || dest.Address == nil || !dest.Address.Family().IsIP() ||
		!dest.Address.IP().Equal(d.remote.Addr().AsSlice()) || uint16(dest.Port) != d.remote.Port() {
		return nil, errors.New("invalid entry destination")
	}
	select {
	case d.slots <- struct{}{}:
	default:
		return nil, errors.New("entry connection limit")
	}
	network := "tcp4"
	if d.remote.Addr().Is6() {
		network = "tcp6"
	}
	dialer := net.Dialer{Control: d.bind, Timeout: 4 * time.Second,
		KeepAliveConfig: net.KeepAliveConfig{Enable: true, Idle: 45 * time.Second, Interval: 45 * time.Second}}
	conn, err := dialer.DialContext(ctx, network, d.remote.String())
	if err != nil {
		<-d.slots
		return nil, err
	}
	// Xray can abandon a failed REALITY handshake without closing it.
	// Count pending and open sockets until Close, including a GC close.
	closeOnce := sync.OnceValue(func() error {
		err := conn.Close()
		<-d.slots
		return err
	})
	bounded := &stealthConn{conn, closeOnce}
	runtime.AddCleanup(bounded, func(release func() error) { _ = release() }, closeOnce)
	return bounded, nil
}

type stealthConn struct {
	net.Conn
	closeOnce func() error
}

func (c *stealthConn) Close() error { return c.closeOnce() }

// Keep the wrapper (and its cleanup) alive while the underlying socket is
// still serving a blocking operation, even if it is the last one.
func (c *stealthConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	runtime.KeepAlive(c)
	return n, err
}

func (c *stealthConn) Write(p []byte) (int, error) {
	n, err := c.Conn.Write(p)
	runtime.KeepAlive(c)
	return n, err
}

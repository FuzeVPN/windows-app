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

// Each helper serves a single attempt. Capture the route before announcing
// READY, while WireGuard's default routes are still absent. Pin only these
// TCP sockets to the original interface, without changing system routes.
type stealthDialer struct {
	remote netip.AddrPort
	index  uint32
	luid   winipcfg.LUID
	slots  chan struct{}
}

func newStealthDialer(remote netip.AddrPort, max int) (*stealthDialer, error) {
	addr := remote.Addr()
	if !validStealthIP(addr) || remote.Port() == 0 || max < 1 || max > 3 {
		return nil, errInvalidConfig
	}
	var sa windows.Sockaddr
	var family winipcfg.AddressFamily
	if addr.Is4() {
		sa, family = &windows.SockaddrInet4{Addr: addr.As4()}, windows.AF_INET
	} else {
		sa, family = &windows.SockaddrInet6{Addr: addr.As16()}, windows.AF_INET6
	}
	var index uint32
	if windows.GetBestInterfaceEx(sa, &index) != nil || index == 0 {
		return nil, windows.WSAEHOSTUNREACH
	}
	luid, err := winipcfg.LUIDFromIndex(index)
	if err != nil {
		return nil, err
	}
	adapter, err := luid.Interface()
	if err != nil || adapter.OperStatus != winipcfg.IfOperStatusUp ||
		adapter.Type == winipcfg.IfTypeSoftwareLoopback || adapter.Type == winipcfg.IfTypeTunnel ||
		adapter.Alias() == "FuzeVPN" || adapter.Alias() == tunnelName {
		return nil, windows.WSAEHOSTUNREACH
	}
	addresses, err := winipcfg.GetUnicastIPAddressTable(family)
	if err != nil {
		return nil, err
	}
	for _, row := range addresses {
		// In particular, a link-local IPv6 address alone is not enough.
		if row.InterfaceLUID == luid && !row.SkipAsSource &&
			row.DadState == winipcfg.DadStatePreferred && row.Address.IP().IsGlobalUnicast() {
			return &stealthDialer{remote, index, luid, make(chan struct{}, max)}, nil
		}
	}
	return nil, windows.WSAEHOSTUNREACH
}

func (d *stealthDialer) bind(_, _ string, socket syscall.RawConn) error {
	// Windows may reuse interface indices after a network change.
	luid, err := winipcfg.LUIDFromIndex(d.index)
	if err != nil || luid != d.luid || d.index == 0 {
		return windows.WSAEHOSTUNREACH
	}
	// Option 31 is IPV6_UNICAST_IF (host order) or IP_UNICAST_IF
	// (network order). Both supported Windows architectures are little endian.
	const unicastIf = 31
	level, index := windows.IPPROTO_IPV6, d.index
	if d.remote.Addr().Is4() {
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

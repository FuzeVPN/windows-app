// SPDX-License-Identifier: MPL-2.0

package main

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"testing"

	"github.com/amnezia-vpn/amneziawg-windows/v3/tunnel/winipcfg"
	xnet "github.com/xtls/xray-core/common/net"
	"golang.org/x/sys/windows"
)

func TestStealthDialerRejectsInvalidTargetsAndLimits(t *testing.T) {
	for _, target := range []string{
		"0.0.0.0:443", "127.0.0.1:443", "224.0.0.1:443", "[::1]:443", "[::]:443",
		"[fe80::1]:443", "[2001:db8::1%12]:443", "[::ffff:192.0.2.1]:443", "192.0.2.1:0",
	} {
		if _, err := newStealthDialer(netip.MustParseAddrPort(target), 1); !errors.Is(err, errInvalidConfig) {
			t.Errorf("accepted invalid entry %s", target)
		}
	}
	for _, limit := range []int{0, 4} {
		if _, err := newStealthDialer(netip.MustParseAddrPort("192.0.2.1:443"), limit); !errors.Is(err, errInvalidConfig) {
			t.Errorf("accepted invalid limit %d", limit)
		}
	}
}

func TestStealthDialerPinnedSocket(t *testing.T) {
	for _, target := range []string{"127.0.0.1:0", "[::1]:0"} {
		t.Run(target, func(t *testing.T) {
			listener, err := net.Listen("tcp", target)
			if err != nil {
				if target == "[::1]:0" {
					t.Skip("IPv6 disabled")
				}
				t.Fatal(err)
			}
			defer listener.Close()
			remote := listener.Addr().(*net.TCPAddr).AddrPort()
			var sa windows.Sockaddr = &windows.SockaddrInet4{Addr: [4]byte{127, 0, 0, 1}}
			if remote.Addr().Is6() {
				sa = &windows.SockaddrInet6{Addr: remote.Addr().As16()}
			}
			var index uint32
			if err := windows.GetBestInterfaceEx(sa, &index); err != nil {
				t.Fatal(err)
			}
			// Only this fixture deliberately permits loopback. Exercise the
			// actual Winsock binding and cap without a public connection.
			var lost error
			route := func(address netip.Addr) (uint32, error) {
				if address != remote.Addr() {
					t.Errorf("route requested for %s", address)
				}
				return index, lost
			}
			d := &stealthDialer{remote, route, make(chan struct{}, 1)}
			addr, port := xnet.IPAddress(remote.Addr().AsSlice()), xnet.Port(remote.Port())
			dest := xnet.TCPDestination(addr, port)
			for _, other := range []xnet.Destination{
				{}, xnet.UDPDestination(addr, port), xnet.TCPDestination(addr, 0),
				xnet.TCPDestination(xnet.DomainAddress("localhost"), port),
				xnet.TCPDestination(xnet.AnyIP, port),
			} {
				if _, err := d.Dial(t.Context(), nil, other, nil); err == nil || err.Error() != "invalid entry destination" {
					t.Fatalf("unexpected result for a different destination: %v", err)
				}
			}
			canceled, cancel := context.WithCancel(t.Context())
			cancel()
			if _, err := d.Dial(canceled, nil, dest, nil); err == nil {
				t.Fatal("canceled dial succeeded")
			}
			lost = windows.WSAEHOSTUNREACH
			if _, err := d.Dial(t.Context(), nil, dest, nil); !errors.Is(err, windows.WSAEHOSTUNREACH) {
				t.Fatalf("connection without a usable interface: %v", err)
			}
			lost = nil
			for range 2 {
				c, err := d.Dial(t.Context(), nil, dest, nil)
				if err != nil {
					t.Fatal(err)
				}
				if _, err := d.Dial(t.Context(), nil, dest, nil); err == nil {
					t.Fatal("exceeded simultaneous connection limit")
				}
				if c.Close() != nil || c.Close() != nil || len(d.slots) != 0 {
					t.Fatal("failed to release exactly one connection")
				}
			}
		})
	}
}

// AUDIT151-19: the interface chosen before READY can disappear while the
// tunnel stays up. The next connection must leave through the current one.
func TestAudit151_19_InterfaceChosenForEachConnection(t *testing.T) {
	for _, test := range []struct {
		network, address string
		family           winipcfg.AddressFamily
		level            int
	}{
		{"udp4", "192.0.2.1:443", windows.AF_INET, windows.IPPROTO_IP},
		{"udp6", "[2001:db8::1]:443", windows.AF_INET6, windows.IPPROTO_IPV6},
	} {
		t.Run(test.network, func(t *testing.T) {
			rows, err := winipcfg.GetIPInterfaceTable(test.family)
			if err != nil || len(rows) < 2 {
				t.Skipf("two interfaces are needed: %v", err)
			}
			var current uint32
			d := &stealthDialer{netip.MustParseAddrPort(test.address),
				func(netip.Addr) (uint32, error) { return current, nil }, make(chan struct{}, 1)}
			for _, row := range rows[:2] {
				current = row.InterfaceIndex
				socket, err := net.ListenUDP(test.network, nil)
				if err != nil {
					t.Fatal(err)
				}
				defer socket.Close()
				raw, err := socket.SyscallConn()
				if err != nil {
					t.Fatal(err)
				}
				if err := d.bind("", "", raw); err != nil {
					t.Fatal(err)
				}
				var bound int
				if err := raw.Control(func(fd uintptr) {
					bound, err = windows.GetsockoptInt(windows.Handle(fd), test.level, 31)
				}); err != nil {
					t.Fatal(err)
				}
				// Windows takes the IPv4 index in network order but returns it in host order.
				if err != nil || uint32(bound) != current {
					t.Fatalf("socket bound to %d instead of %d: %v", bound, current, err)
				}
			}
		})
	}
}

func TestBestRoute(t *testing.T) {
	const tunnel, wifi, ethernet, down = winipcfg.LUID(1), winipcfg.LUID(2), winipcfg.LUID(3), winipcfg.LUID(4)
	metrics := map[winipcfg.LUID]uint32{wifi: 50, ethernet: 25}
	usable := func(luid winipcfg.LUID) (uint32, bool) {
		metric, ok := metrics[luid]
		return metric, ok
	}
	row := func(luid winipcfg.LUID, prefix string, metric uint32) winipcfg.MibIPforwardRow2 {
		_, network, err := net.ParseCIDR(prefix)
		if err != nil {
			t.Fatal(err)
		}
		route := winipcfg.MibIPforwardRow2{InterfaceLUID: luid, InterfaceIndex: uint32(luid) + 10, Metric: metric}
		if err := route.DestinationPrefix.SetIPNet(*network); err != nil {
			t.Fatal(err)
		}
		return route
	}
	for _, test := range []struct {
		name, endpoint string
		routes         []winipcfg.MibIPforwardRow2
		want           winipcfg.LUID
	}{
		{"the tunnel's own halves never win", "192.0.2.1", []winipcfg.MibIPforwardRow2{
			row(tunnel, "128.0.0.0/1", 0), row(wifi, "0.0.0.0/0", 0)}, wifi},
		{"lowest total metric", "192.0.2.1", []winipcfg.MibIPforwardRow2{
			row(wifi, "0.0.0.0/0", 0), row(ethernet, "0.0.0.0/0", 0), row(down, "0.0.0.0/0", 0)}, ethernet},
		{"most specific route first", "192.0.2.1", []winipcfg.MibIPforwardRow2{
			row(ethernet, "0.0.0.0/0", 0), row(wifi, "192.0.2.0/24", 300)}, wifi},
		{"IPv6", "2001:db8::1", []winipcfg.MibIPforwardRow2{
			row(tunnel, "2000::/3", 0), row(ethernet, "fe80::/64", 0), row(wifi, "::/0", 0)}, wifi},
		{"no route left", "192.0.2.1", []winipcfg.MibIPforwardRow2{
			row(tunnel, "0.0.0.0/0", 0), row(down, "0.0.0.0/0", 0), row(wifi, "198.51.100.0/24", 0)}, 0},
	} {
		index, luid := bestRoute(test.routes, net.ParseIP(test.endpoint), usable)
		if luid != test.want || (test.want == 0) != (index == 0) || (index != 0 && index != uint32(test.want)+10) {
			t.Errorf("%s: interface %d (index %d)", test.name, luid, index)
		}
	}
}

// Before any tunnel exists, the choice is the one Windows makes.
func TestStealthRouteFollowsWindows(t *testing.T) {
	remote := netip.MustParseAddr("192.0.2.1")
	index, err := stealthRoute(remote)
	if err != nil {
		t.Skipf("no usable default route: %v", err)
	}
	var windowsIndex uint32
	if err := windows.GetBestInterfaceEx(&windows.SockaddrInet4{Addr: remote.As4()}, &windowsIndex); err != nil {
		t.Fatal(err)
	}
	luid, err := winipcfg.LUIDFromIndex(windowsIndex)
	if err != nil {
		t.Fatal(err)
	}
	if adapter, err := luid.Interface(); err != nil || adapter.Alias() == "FuzeVPN" || adapter.Alias() == tunnelName {
		t.Skipf("a FuzeVPN tunnel is active: %v", err)
	}
	if index != windowsIndex {
		t.Fatalf("interface %d chosen instead of %d", index, windowsIndex)
	}
}

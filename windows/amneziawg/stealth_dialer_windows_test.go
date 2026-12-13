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
			luid, err := winipcfg.LUIDFromIndex(index)
			if err != nil {
				t.Fatal(err)
			}
			// Only this fixture deliberately permits loopback. Exercise the
			// actual Winsock binding and cap without a public connection.
			d := &stealthDialer{remote, index, luid, make(chan struct{}, 1)}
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
			d.luid = 0
			if _, err := d.Dial(t.Context(), nil, dest, nil); !errors.Is(err, windows.WSAEHOSTUNREACH) {
				t.Fatalf("changed adapter was not rejected: %v", err)
			}
			d.luid = luid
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

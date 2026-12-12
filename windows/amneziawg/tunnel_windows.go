// SPDX-License-Identifier: MIT
//
// Windows adapter setup and socket selection are adapted from
// amneziawg-windows/v3 v3.1.20260814 (Copyright 2019-2021 WireGuard LLC).

package main

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strconv"
	"sync"
	"time"

	"github.com/amnezia-vpn/amneziawg-go/v3/conn"
	"github.com/amnezia-vpn/amneziawg-go/v3/device"
	"github.com/amnezia-vpn/amneziawg-go/v3/tun"
	"github.com/amnezia-vpn/amneziawg-windows/v3/conf"
	"github.com/amnezia-vpn/amneziawg-windows/v3/tunnel/winipcfg"
	"golang.org/x/sys/windows"
)

// A stable interface GUID keeps Windows from creating a new network identity
// each time the broker changes profiles or restarts the helper.
var tunnelGUID = windows.GUID{Data1: 0x7f18abc3, Data2: 0x7f51, Data3: 0x4693,
	Data4: [8]byte{0xae, 0x26, 0x08, 0x6a, 0x0d, 0x81, 0x1b, 0xaf}}

func serveTunnel(ctx context.Context, config *conf.Config, output io.Writer) string {
	uapi, err := config.ToUAPI()
	if err != nil {
		return "engine_config"
	}
	if ctx.Err() != nil {
		return ""
	}
	adapter, err := tun.CreateTUNWithRequestedGUID(tunnelName, &tunnelGUID, tunnelMTU)
	if err != nil {
		return "adapter_create"
	}
	nativeTun := adapter.(*tun.NativeTun)
	luid := winipcfg.LUID(nativeTun.LUID())
	if luid == 0 {
		adapter.Close()
		return "adapter_create"
	}

	peer := config.Peers[0]
	bind := &outboundBind{Bind: conn.NewDefaultBind(), tunnel: luid,
		endpointIP: netip.MustParseAddr(peer.Endpoint.Host).AsSlice(), endpoint: peer.Endpoint.String()}
	engine, err := newConfiguredDevice(adapter, bind, uapi)
	defer engine.Close()
	defer clearAdapter(luid)
	if err != nil {
		return "engine_config"
	}
	if err := engine.Up(); err != nil {
		return "engine_start"
	}
	iface, err := waitForAdapter(ctx, luid.IPInterface, windows.AF_INET, 10*time.Second)
	if err == nil {
		err = configureIPv4(iface, luid, config)
	}
	applyIPv6 := func(row *winipcfg.MibIPInterfaceRow) error {
		return configureIPv6(row, luid, config)
	}
	ipv6Pending := false
	if err == nil && len(familyEntries(config.Interface.Addresses, 128)) != 0 {
		ipv6Pending, err = tryIPv6(ctx, luid.IPInterface, applyIPv6, 3*time.Second)
	}
	if ctx.Err() != nil {
		return ""
	}
	if err != nil {
		return "adapter_config"
	}
	if _, err := fmt.Fprintf(output, "READY %d\n", luid); err != nil {
		return ""
	}
	peerKey := peer.PublicKey.HexString()
	if code := writeStats(output, engine, peerKey); code != "" {
		return code
	}

	// WFP is owned by the broker for the entire handover, including teardown.
	// The HTTPS probe uses only the broker-authorized tunnel interface, over
	// IPv4: the resolvers are IPv4 and a profile always carries that family.
	probeCtx, stopProbe := context.WithCancel(ctx)
	defer stopProbe()
	probe := make(chan struct{}, 1)
	go func() {
		if probeTunnel(probeCtx, iface.InterfaceIndex, familyEntries(config.Interface.Addresses, 32), config.Interface.DNS) {
			probe <- struct{}{}
		}
	}()

	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return ""
		case <-engine.Wait():
			return "engine_stopped"
		case <-probe:
			if _, err := fmt.Fprintln(output, "PROBE"); err != nil {
				return ""
			}
		case <-ticker.C:
			if ipv6Pending {
				ipv6Pending, err = tryIPv6(ctx, luid.IPInterface, applyIPv6, 0)
				if ctx.Err() != nil {
					return ""
				}
				if err != nil {
					return "adapter_config"
				}
			}
			if bind.refreshRoute() != nil {
				return "outer_route"
			}
			if code := writeStats(output, engine, peerKey); code != "" {
				return code
			}
		}
	}
}

func newConfiguredDevice(adapter tun.Device, bind conn.Bind, uapi string) (*device.Device, error) {
	configured := make(chan struct{})
	engine := device.NewDevice(&startupTUN{Device: adapter, configured: configured}, bind,
		device.NewLogger(device.LogLevelSilent, ""))
	err := engine.IpcSet(uapi)
	close(configured)
	return engine, err
}

type startupTUN struct {
	tun.Device
	configured <-chan struct{}
}

func (adapter *startupTUN) Read(buffers [][]byte, sizes []int, offset int) (int, error) {
	if adapter.configured != nil {
		// The pinned engine can enter its first TUN read before setting S4.
		// After the config is applied, let it compute the read offset again.
		<-adapter.configured
		adapter.configured = nil
		return 0, nil
	}
	return adapter.Device.Read(buffers, sizes, offset)
}

type interfaceLookup func(winipcfg.AddressFamily) (*winipcfg.MibIPInterfaceRow, error)

func waitForAdapter(ctx context.Context, lookup interfaceLookup, family winipcfg.AddressFamily,
	timeout time.Duration) (*winipcfg.MibIPInterfaceRow, error) {
	if timeout == 0 {
		return lookup(family)
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	ticker := time.NewTicker(75 * time.Millisecond)
	defer ticker.Stop()
	for {
		iface, err := lookup(family)
		if family == windows.AF_INET6 && err == windows.ERROR_NOT_SUPPORTED {
			return nil, err
		}
		if err == nil && iface.InterfaceIndex != 0 {
			return iface, nil
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-ticker.C:
		}
	}
}

// The entries of one family: 32 address bits for IPv4, 128 for IPv6.
func familyEntries(entries []conf.IPCidr, bits uint8) []conf.IPCidr {
	var matching []conf.IPCidr
	for index := range entries {
		if entries[index].Bits() == bits {
			matching = append(matching, entries[index])
		}
	}
	return matching
}

func configureIPv4(iface *winipcfg.MibIPInterfaceRow, luid winipcfg.LUID,
	config *conf.Config) error {
	iface.NLMTU = tunnelMTU
	iface.UseAutomaticMetric = false
	iface.Metric = 0
	iface.DadTransmits = 0
	if err := iface.Set(); err != nil {
		return err
	}
	if err := setFamily(luid, windows.AF_INET, config); err != nil {
		return err
	}
	if err := luid.SetDNS(windows.AF_INET, config.Interface.DNS, nil); err != nil {
		return err
	}
	if len(familyEntries(config.Interface.Addresses, 128)) == 0 {
		// An IPv4 profile routes no IPv6: drop a default route that an
		// interrupted dual-stack session may have left on this interface.
		_ = luid.FlushRoutes(windows.AF_INET6)
	}
	return nil
}

// An unsupported family can stay off. An interface that Windows has not
// published yet is retried once per status tick, even after the initial
// startup wait expires. Only the tunnel loop applies and clears the routes.
func tryIPv6(ctx context.Context, lookup interfaceLookup, apply func(*winipcfg.MibIPInterfaceRow) error,
	wait time.Duration) (pending bool, err error) {
	if ctx.Err() != nil {
		return false, ctx.Err()
	}
	iface, err := waitForAdapter(ctx, lookup, windows.AF_INET6, wait)
	if ctx.Err() != nil {
		return false, ctx.Err()
	}
	switch err {
	case windows.ERROR_NOT_SUPPORTED:
		return false, nil
	case context.DeadlineExceeded, windows.ERROR_NOT_FOUND, windows.ERROR_FILE_NOT_FOUND:
		return true, nil
	case nil:
		if iface.InterfaceIndex == 0 {
			return true, nil
		}
		return false, apply(iface)
	default:
		return false, err
	}
}

func configureIPv6(iface *winipcfg.MibIPInterfaceRow, luid winipcfg.LUID, config *conf.Config) error {
	iface.NLMTU = tunnelMTU
	iface.UseAutomaticMetric = false
	iface.Metric = 0
	iface.DadTransmits = 0
	iface.RouterDiscoveryBehavior = winipcfg.RouterDiscoveryDisabled
	if err := iface.Set(); err != nil {
		return err
	}
	return setFamily(luid, windows.AF_INET6, config)
}

// The interface operations of one family, as winipcfg.LUID offers them.
type familyTarget interface {
	SetRoutesForFamily(family winipcfg.AddressFamily, routes []*winipcfg.RouteData) error
	SetIPAddressesForFamily(family winipcfg.AddressFamily, addresses []net.IPNet) error
}

// Replaces the addresses and routes of one family with the profile's own.
// Each route is the default route of its family, sent into the tunnel.
func setFamily(target familyTarget, family winipcfg.AddressFamily, config *conf.Config) error {
	bits, nextHop := uint8(32), net.IPv4zero
	if family == windows.AF_INET6 {
		bits, nextHop = 128, net.IPv6zero
	}
	var routes []*winipcfg.RouteData
	for _, route := range familyEntries(config.Peers[0].AllowedIPs, bits) {
		routes = append(routes, &winipcfg.RouteData{Destination: route.IPNet(), NextHop: nextHop})
	}
	// Routes before addresses. Setting the routes deletes every route the
	// interface has in this family, and that includes the local route Windows
	// gives each address. Without it Windows drops what the tunnel delivers
	// to the address as not locally destined.
	if err := target.SetRoutesForFamily(family, routes); err != nil {
		return err
	}
	var addresses []net.IPNet
	for _, address := range familyEntries(config.Interface.Addresses, bits) {
		addresses = append(addresses, address.IPNet())
	}
	return target.SetIPAddressesForFamily(family, addresses)
}

func clearAdapter(luid winipcfg.LUID) {
	// Windows can retain active route and DNS state while removing an adapter.
	// Wintun still owns the adapter here and removes it when the engine closes.
	for _, family := range []winipcfg.AddressFamily{windows.AF_INET, windows.AF_INET6} {
		_ = luid.FlushRoutes(family)
		_ = luid.FlushDNS(family)
		_ = luid.FlushIPAddresses(family)
	}
}

// Retain the pinned Windows socket implementation while selecting an external
// interface before any peer can send and again after routing changes.
type outboundBind struct {
	conn.Bind
	mu         sync.RWMutex
	tunnel     winipcfg.LUID
	endpointIP net.IP
	endpoint   string
	index      uint32
	opened     bool
}

func (bind *outboundBind) Open(port uint16) ([]conn.ReceiveFunc, uint16, error) {
	bind.mu.Lock()
	defer bind.mu.Unlock()
	receive, port, err := bind.Bind.Open(port)
	if err != nil {
		return nil, 0, err
	}
	bind.index = ^uint32(0)
	if err := bind.refreshRouteLocked(); err != nil {
		bind.Bind.Close()
		return nil, 0, err
	}
	bind.opened = true
	return receive, port, nil
}

func (bind *outboundBind) Close() error {
	bind.mu.Lock()
	defer bind.mu.Unlock()
	bind.opened = false
	return bind.Bind.Close()
}

func (bind *outboundBind) Send(buffers [][]byte, endpoint conn.Endpoint) error {
	bind.mu.RLock()
	defer bind.mu.RUnlock()
	if !bind.opened {
		return net.ErrClosed
	}
	if bind.index == 0 || endpoint.DstToString() != bind.endpoint {
		return windows.WSAEHOSTUNREACH
	}
	return bind.Bind.Send(buffers, endpoint)
}

func (bind *outboundBind) refreshRoute() error {
	bind.mu.Lock()
	defer bind.mu.Unlock()
	if !bind.opened {
		return net.ErrClosed
	}
	return bind.refreshRouteLocked()
}

func (bind *outboundBind) refreshRouteLocked() error {
	index, err := outerRouteIndex(bind.tunnel, bind.endpointIP)
	if err != nil {
		return err
	}
	if index != bind.index {
		if err := bind.Bind.(conn.BindSocketToInterface).BindSocketToInterface4(index, index == 0); err != nil {
			return err
		}
		bind.index = index
	}
	return nil
}

func outerRouteIndex(tunnel winipcfg.LUID, endpoint net.IP) (uint32, error) {
	routes, err := winipcfg.GetIPForwardTable2(windows.AF_INET)
	if err != nil {
		return 0, err
	}
	var index uint32
	bestPrefixLength := -1
	var bestMetric uint64
	for _, route := range routes {
		prefix := route.DestinationPrefix.IPNet()
		if route.InterfaceLUID == tunnel || route.InterfaceIndex == 0 || !prefix.Contains(endpoint) {
			continue
		}
		adapter, err := route.InterfaceLUID.Interface()
		if err != nil || adapter.OperStatus != winipcfg.IfOperStatusUp {
			continue
		}
		iface, err := route.InterfaceLUID.IPInterface(windows.AF_INET)
		if err != nil {
			continue
		}
		length := int(route.DestinationPrefix.PrefixLength)
		metric := uint64(route.Metric) + uint64(iface.Metric)
		if length > bestPrefixLength || (length == bestPrefixLength && metric < bestMetric) {
			index, bestPrefixLength, bestMetric = route.InterfaceIndex, length, metric
		}
	}
	return index, nil
}

// The engine's Get operation serializes its state in memory. Emit only the
// three counters belonging to the configured server key, never the state blob.
type peerStats struct {
	key                       string
	handshake, received, sent uint64
	fields                    uint8
}

func writeStats(output io.Writer, engine *device.Device, peerKey string) string {
	stats := peerStats{key: peerKey}
	if engine.IpcGetOperation(&stats) != nil || !stats.complete() {
		return "engine_stats"
	}
	if _, err := fmt.Fprintf(output, "STATS %d %d %d\n", stats.handshake, stats.received, stats.sent); err != nil {
		return "status_pipe"
	}
	return ""
}

func (stats *peerStats) Write(data []byte) (int, error) {
	matched := false
	for line := range bytes.Lines(data) {
		key, value, ok := bytes.Cut(bytes.TrimSuffix(line, []byte("\n")), []byte("="))
		if !ok {
			continue
		}
		if string(key) == "public_key" {
			matched = string(value) == stats.key
		}
		if !matched {
			continue
		}
		switch string(key) {
		case "last_handshake_time_sec":
			stats.read(value, &stats.handshake, 1)
		case "rx_bytes":
			stats.read(value, &stats.received, 2)
		case "tx_bytes":
			stats.read(value, &stats.sent, 4)
		}
	}
	return len(data), nil
}

func (stats *peerStats) read(value []byte, target *uint64, field uint8) {
	if number, err := strconv.ParseUint(string(value), 10, 64); err == nil {
		*target = number
		stats.fields |= field
	}
}

func (stats *peerStats) complete() bool {
	return stats.fields == 7
}

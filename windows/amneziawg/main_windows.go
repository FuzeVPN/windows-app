package main

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"strconv"
	"strings"

	"github.com/amnezia-vpn/amneziawg-windows/v3/conf"
)

const (
	serviceSwitch = "--fuzevpn-amneziawg-tunnel"
	tunnelName    = "FuzeAWG"
	tunnelMTU     = 1280
	maxConfigSize = 64 * 1024
)

var errInvalidConfig = errors.New("invalid tunnel configuration")

func main() {
	if len(os.Args) != 2 {
		os.Exit(1)
	}
	var code string
	switch os.Args[1] {
	case serviceSwitch:
		code = run(os.Stdin, os.Stdout)
	case stealthSwitch:
		code = runStealth(os.Stdin, os.Stdout)
	default:
		os.Exit(1)
	}
	if code != "" {
		fmt.Fprintf(os.Stdout, "ERROR %s\n", code)
		os.Exit(1)
	}
}

func run(input io.Reader, output io.Writer) string {
	reader := bufio.NewReaderSize(input, 32)
	config, err := readConfig(reader)
	if err != nil {
		return "invalid_config"
	}
	defer clear(config.Interface.PrivateKey[:])
	defer clear(config.Interface.HeaderProtectionKey[:])

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() {
		// The broker holds the write end for the lifetime of the tunnel.
		// A byte after the framed configuration also ends the session.
		_, _ = reader.ReadByte()
		cancel()
	}()
	return serveTunnel(ctx, config, output)
}

func readConfig(reader *bufio.Reader) (*conf.Config, error) {
	data, err := readFrame(reader)
	if err != nil {
		return nil, err
	}
	defer clear(data)
	config, err := conf.FromWgQuick(string(data), tunnelName)
	if err != nil || !validConfig(config) {
		return nil, errInvalidConfig
	}
	config.DeduplicateNetworkEntries()
	return config, nil
}

func readFrame(reader *bufio.Reader) ([]byte, error) {
	line, err := reader.ReadSlice('\n')
	if err != nil || len(line) > 16 {
		return nil, errInvalidConfig
	}
	length, ok := strings.CutPrefix(string(line[:len(line)-1]), "CONFIG ")
	if !ok {
		return nil, errInvalidConfig
	}
	size, err := strconv.ParseUint(length, 10, 32)
	if err != nil || size == 0 || size > maxConfigSize {
		return nil, errInvalidConfig
	}
	data := make([]byte, int(size))
	if _, err := io.ReadFull(reader, data); err != nil {
		clear(data)
		return nil, errInvalidConfig
	}
	return data, nil
}

func validConfig(config *conf.Config) bool {
	iface := &config.Interface
	if iface.PrivateKey.IsZero() || iface.HeaderProtectionKey.IsZero() ||
		iface.MTU != tunnelMTU || iface.ListenPort != 0 || iface.TableOff ||
		len(iface.Addresses) == 0 || len(iface.DNS) == 0 || len(iface.DNSSearch) != 0 ||
		iface.PreUp != "" || iface.PostUp != "" || iface.PreDown != "" || iface.PostDown != "" ||
		iface.JunkPacketCount != 0 || iface.JunkPacketMinSize != 0 || iface.JunkPacketMaxSize != 0 ||
		len(iface.IPackets) != 0 || iface.ContentPaddingAddition != "" || iface.RekeyAfterTime != "" ||
		iface.RekeyTimeout != "" || iface.RejectAfterTime != "" || iface.KeepaliveTimeout != "" ||
		iface.MaxHandshakeAttempts != "" || iface.RandomTrailers != "on" ||
		(iface.DisableCookies != "" && iface.DisableCookies != "off") {
		return false
	}
	if iface.InitPacketJunkSize != 16 || iface.ResponsePacketJunkSize != 16 ||
		iface.CookieReplyPacketJunkSize != 16 || iface.TransportPacketJunkSize != 16 ||
		!distinctHeaders([4]string{iface.InitPacketMagicHeader, iface.ResponsePacketMagicHeader,
			iface.UnderloadPacketMagicHeader, iface.TransportPacketMagicHeader}) {
		return false
	}
	dualStack, ok := tunnelFamilies(iface.Addresses)
	if !ok {
		return false
	}
	for _, server := range iface.DNS {
		if !usableIPv4(server) {
			return false
		}
	}
	if len(config.Peers) != 1 {
		return false
	}
	peer := &config.Peers[0]
	endpoint, err := netip.ParseAddr(peer.Endpoint.Host)
	if err != nil || !endpoint.Is4() || !usableIPv4(endpoint.AsSlice()) || peer.Endpoint.Port != 51821 ||
		peer.PublicKey.IsZero() || !peer.PresharedKey.IsZero() || !fullTunnel(peer.AllowedIPs, dualStack) {
		return false
	}
	_, err = strconv.ParseUint(peer.PersistentKeepalive, 10, 16)
	return err == nil
}

// A profile carries one IPv4 host and, when it is dual stack, one private
// IPv6 host. The endpoint and the resolvers are IPv4 in both shapes.
func tunnelFamilies(addresses []conf.IPCidr) (dualStack, ok bool) {
	var hosts [2]int
	for _, address := range addresses {
		switch {
		case address.Cidr == 32 && usableIPv4(address.IP):
			hosts[0]++
		case address.Cidr == 128 && address.IP.To4() == nil && address.IP.IsPrivate():
			hosts[1]++
		default:
			return false, false
		}
	}
	return hosts[1] == 1, hosts[0] == 1 && hosts[1] <= 1
}

// The default route of each family the profile carries, and nothing else.
func fullTunnel(routes []conf.IPCidr, dualStack bool) bool {
	wanted := map[string]bool{"0.0.0.0/0": true}
	if dualStack {
		wanted["::/0"] = true
	}
	if len(routes) != len(wanted) {
		return false
	}
	for index := range routes {
		route := routes[index].String()
		if !wanted[route] {
			return false
		}
		delete(wanted, route)
	}
	return true
}

func distinctHeaders(headers [4]string) bool {
	seen := make(map[uint32]bool, len(headers))
	for _, header := range headers {
		number, err := strconv.ParseUint(header, 10, 32)
		if err != nil || seen[uint32(number)] {
			return false
		}
		seen[uint32(number)] = true
	}
	return true
}

func usableIPv4(ip net.IP) bool {
	return ip.To4() != nil && ip.IsGlobalUnicast()
}

// SPDX-License-Identifier: MPL-2.0

package main

import (
	"bufio"
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json/v2"
	"fmt"
	"io"
	"net"
	"net/netip"
	"regexp"
	"strconv"
	"strings"

	xlog "github.com/xtls/xray-core/common/log"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/transport/internet"
	"github.com/xtls/xray-core/transport/internet/udp"
)

const stealthSwitch = "--fuzevpn-stealth-tunnel"

// Set only by the build that verifies the Xray patches.
var stealthBuild string

// One attempt per process. Only this bounded profile can cross the private
// pipe. In particular neither an Xray config nor a selectable local proxy
// can be supplied by the UI.
type stealthProfile struct {
	Address                netip.Addr `json:"address"`
	Port                   uint16     `json:"port"`
	Type                   string     `json:"type"`
	UUID                   string     `json:"uuid"`
	ServerName             string     `json:"serverName"`
	PublicKey              string     `json:"publicKey"`
	ShortID                string     `json:"shortId"`
	Fingerprint            string     `json:"fingerprint"`
	Path                   string     `json:"path"`
	Mode                   string     `json:"mode"`
	Endpoint               string     `json:"endpoint"`
	MaxParallelConnections int        `json:"maxParallelConnections"`
}

type stealthConfig struct {
	stealthProfile
	publicKey  []byte
	shortID    [8]byte
	targetHost string
	targetPort uint16
}

var (
	stealthUUID  = regexp.MustCompile(`^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$`)
	stealthPath  = regexp.MustCompile(`^/[A-Za-z0-9/_-]{1,64}$`)
	stealthLabel = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)
)

func validStealthName(name string) bool {
	if len(name) < 4 || len(name) > 253 || !strings.Contains(name, ".") ||
		strings.Trim(name, "0123456789.") == "" {
		return false
	}
	for label := range strings.SplitSeq(name, ".") {
		if !stealthLabel.MatchString(label) {
			return false
		}
	}
	return true
}

func validStealthIP(address netip.Addr) bool {
	return address.IsGlobalUnicast() && address.Zone() == "" && !address.Is4In6()
}

func decodeStealth(data []byte) (*stealthConfig, error) {
	var p stealthProfile
	if json.Unmarshal(data, &p, json.RejectUnknownMembers(true)) != nil ||
		!validStealthIP(p.Address) || p.Port == 0 ||
		p.MaxParallelConnections < 1 || p.MaxParallelConnections > 3 ||
		p.Fingerprint != "chrome" || !validStealthName(p.ServerName) ||
		p.ServerName == "fuzevpn.com" || strings.HasSuffix(p.ServerName, ".fuzevpn.com") ||
		!stealthUUID.MatchString(p.UUID) || p.UUID == "00000000-0000-0000-0000-000000000000" ||
		len(p.ShortID) < 2 || len(p.ShortID) > 16 || strings.ToLower(p.ShortID) != p.ShortID {
		return nil, errInvalidConfig
	}
	switch p.Type {
	case "vless-reality-raw":
		if p.Path != "" || p.Mode != "" {
			return nil, errInvalidConfig
		}
	case "vless-reality-xhttp":
		if p.Mode != "auto" || !stealthPath.MatchString(p.Path) {
			return nil, errInvalidConfig
		}
	default:
		return nil, errInvalidConfig
	}
	key, err := base64.RawURLEncoding.Strict().DecodeString(p.PublicKey)
	if err != nil || len(p.PublicKey) != 43 || len(key) != 32 {
		return nil, errInvalidConfig
	}
	cfg := &stealthConfig{stealthProfile: p, publicKey: key}
	if _, err := hex.Decode(cfg.shortID[:], []byte(p.ShortID)); err != nil {
		return nil, errInvalidConfig
	}
	host, port, err := net.SplitHostPort(p.Endpoint)
	if err != nil {
		return nil, errInvalidConfig
	}
	number, err := strconv.ParseUint(port, 10, 16)
	if err != nil || number == 0 {
		return nil, errInvalidConfig
	}
	if ip, err := netip.ParseAddr(host); err == nil {
		if !validStealthIP(ip) || ip.Is6() != strings.HasPrefix(p.Endpoint, "[") {
			return nil, errInvalidConfig
		}
	} else {
		// Forward a DNS name in the VLESS destination without resolving
		// it on the physical interface.
		host = strings.TrimSuffix(strings.ToLower(host), ".")
		if !validStealthName(host) || strings.HasPrefix(p.Endpoint, "[") {
			return nil, errInvalidConfig
		}
	}
	cfg.targetHost, cfg.targetPort = host, uint16(number)
	return cfg, nil
}

// Xray's default logger writes addresses to the process's stdout. Only
// READY and fixed error codes may be emitted on the broker pipe.
type quietXray struct{}

func (quietXray) Handle(xlog.Message)     {}
func (quietXray) Severity() xlog.Severity { return xlog.Severity_Unknown }

func init() { xlog.RegisterHandler(quietXray{}) }

func runStealth(input io.Reader, output io.Writer) string {
	reader := bufio.NewReaderSize(input, 32)
	data, err := readFrame(reader)
	if err != nil {
		return "invalid_config"
	}
	cfg, err := decodeStealth(data)
	clear(data)
	if err != nil || core.Version() != stealthBuild {
		return "invalid_config"
	}
	dialer, err := newStealthDialer(netip.AddrPortFrom(cfg.Address, cfg.Port), cfg.MaxParallelConnections)
	if err != nil {
		return "network"
	}
	// The global hook is installed once, before any Xray goroutine exists.
	internet.UseAlternativeSystemDialer(dialer)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	sender := newLocalSender()
	engine, port, err := startStealth(ctx, cfg, sender)
	if err != nil {
		return "network"
	}
	defer engine.Close()
	if _, err := fmt.Fprintf(output, "READY %d\n", port); err == nil {
		if source, err := readSource(reader); err == nil {
			sender.admit(source)
			// EOF or an unexpected third command terminates this attempt.
			_, _ = reader.ReadByte()
		}
	}
	cancel()
	return ""
}

// The only local sender the relay serves: WireGuardNT, from the port that the
// broker reads in the driver and the address Windows gives it to reach
// 127.0.0.1. Any program can send to the loopback listener, even from the same
// port of another loopback address, and each source would hold one of the few
// connections the entry admits.
type localSender struct {
	port  int
	known chan struct{}
}

func newLocalSender() *localSender { return &localSender{known: make(chan struct{})} }

func (s *localSender) admit(port uint16) {
	s.port = int(port)
	close(s.known)
}

// WireGuard sends its first datagram before the broker can read its port.
// Until then the datagrams wait in the socket.
func (s *localSender) admits(source *net.UDPAddr) bool {
	<-s.known
	return source.Port == s.port && source.IP.Equal(net.IPv4(127, 0, 0, 1))
}

func readSource(reader *bufio.Reader) (uint16, error) {
	line, err := reader.ReadSlice('\n')
	if err != nil {
		return 0, err
	}
	number, ok := strings.CutPrefix(string(line[:len(line)-1]), "SOURCE ")
	port, err := strconv.ParseUint(number, 10, 16)
	if !ok || err != nil || port == 0 {
		return 0, errInvalidConfig
	}
	return uint16(port), nil
}

func startStealth(ctx context.Context, cfg *stealthConfig, sender *localSender) (*core.Instance, uint16, error) {
	udp.AdmitSource = sender.admits
	// Xray's inbound requires a concrete port. Announce only a successfully
	// bound socket and retry if another process claimed our temporary port.
	for range 3 {
		probe, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if err != nil {
			return nil, 0, err
		}
		port := probe.LocalAddr().(*net.UDPAddr).AddrPort().Port()
		engine, err := core.NewWithContext(ctx, cfg.xray(port))
		probe.Close()
		if err != nil {
			return nil, 0, err
		}
		if err = engine.Start(); err == nil {
			return engine, port, nil
		}
		engine.Close()
	}
	return nil, 0, net.ErrClosed
}

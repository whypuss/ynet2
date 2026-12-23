package proto

import (
	"errors"
	"fmt"
	"net"
	"net/url"
	"strconv"
	"strings"
)

type Mode string

const (
	ModeHybrid Mode = "hybrid"
	ModeUDP    Mode = "udp"
	ModeTLS    Mode = "tls"
)

const (
	Version3 byte = 0x03

	// Wire opcodes for YNet2 Vision & Native QUIC streams.
	OpVisionOpenTCP byte = 0x11
	OpNativeOpenTCP byte = 0x21
	OpNativeHello   byte = 0x20
)

type ServerConfig struct {
	Listen     string `json:"listen"`
	UDPListen  string `json:"udp_listen,omitempty"`
	Token      string `json:"token"`
	Cert       string `json:"cert,omitempty"`
	Key        string `json:"key,omitempty"`
	SNI        string `json:"sni,omitempty"`
	Masquerade string `json:"masquerade,omitempty"`
	Mode       Mode   `json:"mode,omitempty"`
	UpMbps     uint32 `json:"up_mbps,omitempty"`
	DownMbps   uint32 `json:"down_mbps,omitempty"`
}

func (c *ServerConfig) EffectiveUDPListen() string {
	if strings.TrimSpace(c.UDPListen) != "" {
		return strings.TrimSpace(c.UDPListen)
	}
	return c.Listen
}

func (c *ServerConfig) TLSEnabled() bool {
	return c.Mode != ModeUDP
}

func (c *ServerConfig) UDPEnabled() bool {
	return c.Mode != ModeTLS
}

type ClientConfig struct {
	Server     string `json:"server"`
	UDPServer  string `json:"udp_server,omitempty"`
	Token      string `json:"token"`
	SNI        string `json:"sni,omitempty"`
	PinSHA256  string `json:"pin_sha256,omitempty"`
	Insecure   bool   `json:"insecure,omitempty"`
	Mode       Mode   `json:"mode,omitempty"`
	UpMbps     uint32 `json:"up_mbps,omitempty"`
	DownMbps   uint32 `json:"down_mbps,omitempty"`
	Socks5Addr string `json:"socks5,omitempty"`
	HTTPAddr   string `json:"http,omitempty"`
}

func (c *ClientConfig) EffectiveUDPServer() string {
	if strings.TrimSpace(c.UDPServer) != "" {
		return strings.TrimSpace(c.UDPServer)
	}
	return c.Server
}

// ParseURI parses a ynet2:// share link:
// ynet2://<token>@<host>:<port>/?mode=hybrid&pinSHA256=<hex>&sni=<sni>&udpPort=<port>&upMbps=<n>&downMbps=<n>#name
func ParseURI(raw string) (*ClientConfig, string, error) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return nil, "", fmt.Errorf("parse ynet2 uri: %w", err)
	}
	if !strings.EqualFold(u.Scheme, "ynet2") {
		return nil, "", fmt.Errorf("unsupported scheme %q (want ynet2)", u.Scheme)
	}
	token := ""
	if u.User != nil {
		token = u.User.Username()
	}
	if token == "" {
		return nil, "", errors.New("ynet2 uri missing token")
	}
	host := u.Hostname()
	port := u.Port()
	if host == "" {
		return nil, "", errors.New("ynet2 uri missing host")
	}
	if port == "" {
		port = "443"
	}
	q := u.Query()
	cfg := &ClientConfig{
		Server:    net.JoinHostPort(host, port),
		Token:     token,
		SNI:       strings.TrimSpace(q.Get("sni")),
		PinSHA256: strings.ToLower(strings.ReplaceAll(strings.TrimSpace(q.Get("pinSHA256")), ":", "")),
		Mode:      Mode(strings.ToLower(strings.TrimSpace(q.Get("mode")))),
	}
	if cfg.Mode == "" {
		cfg.Mode = ModeHybrid
	}
	if v := strings.TrimSpace(q.Get("insecure")); v == "1" || strings.EqualFold(v, "true") {
		cfg.Insecure = true
	}
	if up := strings.TrimSpace(q.Get("udpPort")); up != "" {
		cfg.UDPServer = net.JoinHostPort(host, up)
	}
	if v, err := strconv.ParseUint(strings.TrimSpace(q.Get("upMbps")), 10, 32); err == nil {
		cfg.UpMbps = uint32(v)
	}
	if v, err := strconv.ParseUint(strings.TrimSpace(q.Get("downMbps")), 10, 32); err == nil {
		cfg.DownMbps = uint32(v)
	}
	name := u.Fragment
	if name == "" {
		name = host
	}
	return cfg, name, nil
}

// BuildURI encodes cfg into a canonical ynet2:// share URI.
func BuildURI(cfg *ClientConfig, name string) string {
	host, port, err := net.SplitHostPort(cfg.Server)
	if err != nil {
		host = cfg.Server
		port = "443"
	}
	q := url.Values{}
	mode := cfg.Mode
	if mode == "" {
		mode = ModeHybrid
	}
	q.Set("mode", string(mode))
	if cfg.PinSHA256 != "" {
		q.Set("pinSHA256", strings.ToLower(strings.ReplaceAll(cfg.PinSHA256, ":", "")))
	}
	if cfg.SNI != "" {
		q.Set("sni", cfg.SNI)
	}
	if cfg.Insecure && cfg.PinSHA256 == "" {
		q.Set("insecure", "1")
	}
	if cfg.UDPServer != "" && cfg.UDPServer != cfg.Server {
		if _, uport, err := net.SplitHostPort(cfg.UDPServer); err == nil && uport != "" && uport != port {
			q.Set("udpPort", uport)
		}
	}
	if cfg.UpMbps > 0 {
		q.Set("upMbps", strconv.FormatUint(uint64(cfg.UpMbps), 10))
	}
	if cfg.DownMbps > 0 {
		q.Set("downMbps", strconv.FormatUint(uint64(cfg.DownMbps), 10))
	}
	u := &url.URL{
		Scheme:   "ynet2",
		User:     url.User(cfg.Token),
		Host:     net.JoinHostPort(host, port),
		Path:     "/",
		RawQuery: q.Encode(),
		Fragment: name,
	}
	return u.String()
}

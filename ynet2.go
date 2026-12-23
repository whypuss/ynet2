// Package ynet2 implements the YNet2 (WhyNet v5.0 Zero-Work) hybrid proxy protocol:
//   - Zero-Header In-Place AES-NI 1-RTT WhyUDP (0B wire overhead, full 1452B MTU,
//     1-bit ConnectionIDGenerator + trailing 16B AEAD tag sampling, AddrPort zero-alloc)
//   - Two-Gear WhyTLS-Vision (Gear 1: 0-RTT keep-alive connection recycling for short flows;
//     Gear 2: zero-reflect inner-TLS 1.3 cut-through + Linux kernel splice(2) zero-copy)
//   - 86x Zero-Alloc Ghost Gate (precomputed SHA-256 midstate, spiral delta=0 first)
package ynet2

import (
	"log"

	"github.com/whypuss/ynet2/pkg/client"
	"github.com/whypuss/ynet2/pkg/proto"
	"github.com/whypuss/ynet2/pkg/server"
)

const Version = "1.0.0"

type (
	Mode         = proto.Mode
	ServerConfig = proto.ServerConfig
	ClientConfig = proto.ClientConfig
	Server       = server.Server
	Client       = client.Client
)

const (
	ModeHybrid = proto.ModeHybrid
	ModeUDP    = proto.ModeUDP
	ModeTLS    = proto.ModeTLS
)

func NewServer(cfg *ServerConfig, logger *log.Logger) (*Server, error) {
	return server.New(cfg, logger)
}

func NewClient(cfg *ClientConfig, logger *log.Logger) (*Client, error) {
	return client.New(cfg, logger)
}

func ParseURI(raw string) (*ClientConfig, string, error) {
	return proto.ParseURI(raw)
}

func BuildURI(cfg *ClientConfig, name string) string {
	return proto.BuildURI(cfg, name)
}

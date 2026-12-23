package transport

import (
	"context"
	"net"
	"os"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/sagernet/quic-go"
	"github.com/sagernet/quic-go/congestion"
	bbr2 "github.com/sagernet/sing-quic/congestion_meta2"
	hycong "github.com/sagernet/sing-quic/hysteria/congestion"
)

var (
	lowMemoryOnce sync.Once
	lowMemory     bool
)

func totalMemoryBytes() uint64 {
	switch runtime.GOOS {
	case "linux":
		if b, err := os.ReadFile("/proc/meminfo"); err == nil {
			for _, line := range strings.Split(string(b), "\n") {
				if !strings.HasPrefix(line, "MemTotal:") {
					continue
				}
				fields := strings.Fields(line)
				if len(fields) >= 2 {
					if kb, err := strconv.ParseUint(fields[1], 10, 64); err == nil {
						return kb * 1024
					}
				}
			}
		}
	case "darwin", "windows", "freebsd", "openbsd", "netbsd":
		return 8 << 30
	}
	return 0
}

func LowMemory() bool {
	lowMemoryOnce.Do(func() {
		if v := strings.TrimSpace(os.Getenv("YNET2_LOW_MEM")); v != "" {
			lowMemory = v == "1" || strings.EqualFold(v, "true")
			return
		}
		total := totalMemoryBytes()
		lowMemory = total > 0 && total < 180<<20
	})
	return lowMemory
}

func SockBufBytes() int {
	if LowMemory() {
		return 2 << 20
	}
	return 16 << 20
}

func DefaultQUICConfig() *quic.Config {
	streamWin := uint64(8 << 20)
	connWin := uint64(16 << 20)
	if LowMemory() {
		streamWin = 2 << 20
		connWin = 4 << 20
	}
	maxStreamWin := streamWin * 4
	maxConnWin := connWin * 4
	if total := totalMemoryBytes(); total > 0 && total < 2<<30 {
		if maxStreamWin > 16<<20 {
			maxStreamWin = 16 << 20
		}
		if maxConnWin > 24<<20 {
			maxConnWin = 24 << 20
		}
	}
	return &quic.Config{
		HandshakeIdleTimeout:           10 * time.Second,
		MaxIdleTimeout:                 45 * time.Second,
		KeepAlivePeriod:                15 * time.Second,
		InitialPacketSize:              1350,
		DisablePathMTUDiscovery:        false,
		MaxIncomingStreams:             1024,
		InitialStreamReceiveWindow:     streamWin,
		MaxStreamReceiveWindow:         maxStreamWin,
		InitialConnectionReceiveWindow: connWin,
		MaxConnectionReceiveWindow:     maxConnWin,
		EnableDatagrams:                true,
	}
}

func ApplyCongestion(qconn *quic.Conn, mbps uint32) {
	if qconn == nil {
		return
	}
	const initMSS = congestion.ByteCount(1350)
	if mbps > 0 && !LowMemory() {
		bps := uint64(mbps) * 125_000
		if bps < 65536 {
			bps = 65536
		}
		qconn.SetCongestionControl(hycong.NewBrutalSender(bps, initMSS, false, nil))
		return
	}
	profile := bbr2.ProfileStandard
	if LowMemory() {
		profile = bbr2.ProfileConservative
	}
	qconn.SetCongestionControl(bbr2.NewBbrSenderWithProfile(initMSS, profile))
}

// DNSCache provides a lightweight TTL cache for outbound TCP hostnames so repeated
// streams to the same domain skip redundant OS/cgo DNS lookups.
type dnsEntry struct {
	ip      string
	expires time.Time
}

type DNSCache struct {
	mu      sync.RWMutex
	entries map[string]dnsEntry
	dialer  net.Dialer
}

func NewDNSCache() *DNSCache {
	return &DNSCache{
		entries: make(map[string]dnsEntry, 256),
		dialer:  net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second},
	}
}

func (c *DNSCache) DialTCP(ctx context.Context, targetAddr string) (net.Conn, error) {
	host, port, err := net.SplitHostPort(targetAddr)
	if err != nil {
		return c.dialer.DialContext(ctx, "tcp", targetAddr)
	}
	if net.ParseIP(host) != nil {
		return c.dialer.DialContext(ctx, "tcp", targetAddr)
	}
	now := time.Now()
	c.mu.RLock()
	e, ok := c.entries[host]
	c.mu.RUnlock()
	if ok && now.Before(e.expires) {
		if conn, derr := c.dialer.DialContext(ctx, "tcp", net.JoinHostPort(e.ip, port)); derr == nil {
			return conn, nil
		}
	}
	ips, rerr := net.DefaultResolver.LookupHost(ctx, host)
	if rerr != nil || len(ips) == 0 {
		return c.dialer.DialContext(ctx, "tcp", targetAddr)
	}
	chosen := ips[0]
	c.mu.Lock()
	if len(c.entries) > 4096 {
		c.entries = make(map[string]dnsEntry, 256)
	}
	c.entries[host] = dnsEntry{ip: chosen, expires: now.Add(60 * time.Second)}
	c.mu.Unlock()
	return c.dialer.DialContext(ctx, "tcp", net.JoinHostPort(chosen, port))
}

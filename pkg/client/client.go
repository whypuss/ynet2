package client

import (
	"bufio"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"sync"
	"sync/atomic"
	"time"

	"github.com/sagernet/quic-go"
	"github.com/whypuss/ynet2/pkg/proto"
	"github.com/whypuss/ynet2/pkg/transport"
)

var clientCopyPool = sync.Pool{
	New: func() any {
		b := make([]byte, 64*1024)
		return &b
	},
}

type DialTCPFunc func(ctx context.Context, network, addr string) (net.Conn, error)
type ListenUDPFunc func(ctx context.Context, addr string) (net.PacketConn, net.Addr, error)

type Client struct {
	cfg    *proto.ClientConfig
	logger *log.Logger
	gate   *proto.TCPGate

	dialTCPFn   DialTCPFunc
	listenUDPFn ListenUDPFunc

	ctx    context.Context
	cancel context.CancelFunc

	vision *proto.VisionPool

	udpMu      sync.RWMutex
	udpTr      *quic.Transport
	udpConn    *quic.Conn
	udpPC      net.PacketConn
	udpRTTNs   atomic.Int64
	udpHealthy atomic.Bool

	pktMu       sync.RWMutex
	pktConns    map[uint32]*virtualPacketConn
	nextAssocID atomic.Uint32

	socksLn net.Listener
	httpLn  net.Listener
}

func New(cfg *proto.ClientConfig, logger *log.Logger) (*Client, error) {
	if logger == nil {
		logger = log.Default()
	}
	if cfg.Mode == "" {
		cfg.Mode = proto.ModeHybrid
	}
	ctx, cancel := context.WithCancel(context.Background())
	c := &Client{
		cfg:      cfg,
		logger:   logger,
		gate:     proto.NewTCPGate(cfg.Token),
		ctx:      ctx,
		cancel:   cancel,
		pktConns: make(map[uint32]*virtualPacketConn),
	}
	maxIdle := 8
	if transport.LowMemory() {
		maxIdle = 2
	}
	c.vision = proto.NewVisionPool(maxIdle, c.dialRawWhyTLS)
	return c, nil
}

func (c *Client) SetDialTCP(fn DialTCPFunc)     { c.dialTCPFn = fn }
func (c *Client) SetListenUDP(fn ListenUDPFunc) { c.listenUDPFn = fn }

func (c *Client) dialRawWhyTLS(ctx context.Context) (net.Conn, net.Conn, *proto.RecordBoundedConn, error) {
	var rawConn net.Conn
	var err error
	if c.dialTCPFn != nil {
		rawConn, err = c.dialTCPFn(ctx, "tcp", c.cfg.Server)
	} else {
		d := &net.Dialer{Timeout: 8 * time.Second, KeepAlive: 15 * time.Second}
		rawConn, err = d.DialContext(ctx, "tcp", c.cfg.Server)
	}
	if err != nil {
		return nil, nil, nil, err
	}
	tlsConn, rbc, err := proto.DialWhyTLS(ctx, rawConn, c.gate, c.cfg.SNI, c.cfg.Insecure, c.cfg.PinSHA256)
	if err != nil {
		_ = rawConn.Close()
		return nil, nil, nil, err
	}
	return tlsConn, rawConn, rbc, nil
}

func (c *Client) dialWhyUDP(ctx context.Context) error {
	var rawPC net.PacketConn
	var raddr net.Addr
	var err error
	if c.listenUDPFn != nil {
		rawPC, raddr, err = c.listenUDPFn(ctx, c.cfg.EffectiveUDPServer())
	} else {
		udpAddr, rerr := net.ResolveUDPAddr("udp", c.cfg.EffectiveUDPServer())
		if rerr != nil {
			return rerr
		}
		network := "udp4"
		if udpAddr.IP != nil && udpAddr.IP.To4() == nil {
			network = "udp6"
		}
		uc, lerr := net.ListenUDP(network, nil)
		if lerr != nil {
			uc, lerr = net.ListenUDP("udp", nil)
			if lerr != nil {
				return lerr
			}
		}
		_ = uc.SetReadBuffer(transport.SockBufBytes())
		_ = uc.SetWriteBuffer(transport.SockBufBytes())
		rawPC = uc
		raddr = udpAddr
	}
	if err != nil {
		return err
	}

	quicSNI := c.cfg.SNI
	if quicSNI == "" {
		quicSNI = "localhost"
	}
	tlsConf := proto.BuildClientTLSConfig(quicSNI, c.cfg.Insecure || c.cfg.SNI == "", c.cfg.PinSHA256, []string{"h3"})
	tr := &quic.Transport{
		Conn:                             rawPC,
		ConnectionIDGenerator:            proto.NewYNet2CIDGenerator(),
		StatelessResetKey:                nil,
		DisableVersionNegotiationPackets: true,
		PacketCodec:                      proto.NewStealthUDPCodec(c.cfg.Token, false),
	}
	t0 := time.Now()
	qconn, err := tr.Dial(ctx, raddr, tlsConf, transport.DefaultQUICConfig())
	if err != nil {
		_ = tr.Close()
		_ = rawPC.Close()
		return err
	}
	rtt := time.Since(t0)
	transport.ApplyCongestion(qconn, c.cfg.UpMbps)

	c.udpMu.Lock()
	oldConn, oldTr, oldPC := c.udpConn, c.udpTr, c.udpPC
	c.udpConn = qconn
	c.udpTr = tr
	c.udpPC = rawPC
	c.udpRTTNs.Store(int64(rtt))
	c.udpHealthy.Store(true)
	c.udpMu.Unlock()

	if oldConn != nil {
		_ = oldConn.CloseWithError(0, "replaced")
	}
	if oldTr != nil {
		_ = oldTr.Close()
	}
	if oldPC != nil {
		_ = oldPC.Close()
	}

	go c.datagramReadLoop(qconn)
	return nil
}

func (c *Client) datagramReadLoop(qconn *quic.Conn) {
	defer func() {
		c.udpMu.Lock()
		if c.udpConn == qconn {
			c.udpHealthy.Store(false)
		}
		c.udpMu.Unlock()
	}()
	for {
		raw, err := qconn.ReceiveDatagram(c.ctx)
		if err != nil {
			return
		}
		assocID, addr, payload, err := proto.DecodeUDPPacket(raw)
		if err != nil {
			continue
		}
		c.pktMu.RLock()
		pc := c.pktConns[assocID]
		c.pktMu.RUnlock()
		if pc != nil {
			cp := make([]byte, len(payload))
			copy(cp, payload)
			select {
			case pc.rxCh <- udpRelayMsg{addr: addr, data: cp}:
			default:
			}
		}
	}
}

// Connect establishes ONLY the transports needed for cfg.Mode (ZERO redundant 256KB mux lane!).
func (c *Client) Connect(ctx context.Context) error {
	wantUDP := c.cfg.Mode != proto.ModeTLS
	wantTLS := c.cfg.Mode != proto.ModeUDP

	var udpErr error
	if wantUDP {
		dctx, cancel := context.WithTimeout(ctx, 6*time.Second)
		udpErr = c.dialWhyUDP(dctx)
		cancel()
	}
	if wantTLS {
		prewarmN := 4
		if transport.LowMemory() {
			prewarmN = 1
		}
		c.vision.Prewarm(c.ctx, prewarmN)
	}
	if !wantTLS && udpErr != nil {
		return fmt.Errorf("ynet2 udp connect failed: %w", udpErr)
	}
	c.logger.Printf("[ynet2-client] connected tcp=%s udp=%s mode=%s udpHealthy=%v",
		c.cfg.Server, c.cfg.EffectiveUDPServer(), c.cfg.Mode, c.udpHealthy.Load())
	return nil
}

func (c *Client) openVisionTCP(ctx context.Context, targetAddr string) (net.Conn, error) {
	entry, ok := c.vision.Acquire()
	if !ok {
		tc, rc, rbc, err := c.dialRawWhyTLS(ctx)
		if err != nil {
			return nil, err
		}
		entry = proto.VisionEntry{TLSConn: tc, RawConn: rc, RBC: rbc}
	}
	return proto.NewClientVisionConn(
		entry.TLSConn,
		entry.RawConn,
		entry.RBC,
		targetAddr,
		nil,
		func(tc, rc net.Conn, rbc *proto.RecordBoundedConn) {
			c.vision.Put(tc, rc, rbc)
		},
	), nil
}

func (c *Client) openNativeQUIC(ctx context.Context, targetAddr string) (net.Conn, error) {
	c.udpMu.RLock()
	qconn := c.udpConn
	healthy := c.udpHealthy.Load()
	c.udpMu.RUnlock()
	if !healthy || qconn == nil {
		if err := c.dialWhyUDP(ctx); err != nil {
			return nil, err
		}
		c.udpMu.RLock()
		qconn = c.udpConn
		c.udpMu.RUnlock()
	}
	st, err := qconn.OpenStream()
	if err != nil {
		st, err = qconn.OpenStreamSync(ctx)
		if err != nil {
			return nil, err
		}
	}
	return &clientNativeQUICConn{stream: st, targetAddr: targetAddr}, nil
}

// DialTCP routes streams using RTT-Aware Smart Hybrid:
//   - ModeTLS / !udpHealthy / (ModeHybrid && udpRTT < 65ms): 0-RTT Recycled WhyTLS-Vision + splice(2)
//   - ModeUDP / (ModeHybrid && udpRTT >= 65ms): 0-RTT Zero-Header WhyUDP Native QUIC Stream
func (c *Client) DialTCP(ctx context.Context, targetAddr string) (net.Conn, error) {
	if c.cfg.Mode == proto.ModeTLS {
		return c.openVisionTCP(ctx, targetAddr)
	}
	if c.cfg.Mode == proto.ModeUDP {
		return c.openNativeQUIC(ctx, targetAddr)
	}
	// ModeHybrid:
	udpOK := c.udpHealthy.Load()
	udpRTT := time.Duration(c.udpRTTNs.Load())
	if !udpOK || (udpRTT > 0 && udpRTT < 65*time.Millisecond) {
		if conn, err := c.openVisionTCP(ctx, targetAddr); err == nil {
			return conn, nil
		}
	}
	if conn, err := c.openNativeQUIC(ctx, targetAddr); err == nil {
		return conn, nil
	}
	return c.openVisionTCP(ctx, targetAddr)
}

// ListenPacket creates an in-process full-cone UDP relay PacketConn over QUIC Datagrams.
func (c *Client) ListenPacket() net.PacketConn {
	id := c.nextAssocID.Add(1)
	pc := &virtualPacketConn{
		id:     id,
		client: c,
		rxCh:   make(chan udpRelayMsg, 128),
		done:   make(chan struct{}),
	}
	c.pktMu.Lock()
	c.pktConns[id] = pc
	c.pktMu.Unlock()
	return pc
}

func (c *Client) StartProxies() error {
	if c.cfg.Socks5Addr != "" {
		ln, err := net.Listen("tcp", c.cfg.Socks5Addr)
		if err != nil {
			return err
		}
		c.socksLn = ln
		go c.acceptSocks5Loop()
		c.logger.Printf("[ynet2-client] SOCKS5 listening on %s", ln.Addr().String())
	}
	if c.cfg.HTTPAddr != "" {
		ln, err := net.Listen("tcp", c.cfg.HTTPAddr)
		if err != nil {
			return err
		}
		c.httpLn = ln
		go c.acceptHTTPLoop()
		c.logger.Printf("[ynet2-client] HTTP proxy listening on %s", ln.Addr().String())
	}
	return nil
}

func (c *Client) Close() error {
	c.cancel()
	if c.socksLn != nil {
		_ = c.socksLn.Close()
	}
	if c.httpLn != nil {
		_ = c.httpLn.Close()
	}
	if c.vision != nil {
		c.vision.Close()
	}
	c.udpMu.Lock()
	if c.udpConn != nil {
		_ = c.udpConn.CloseWithError(0, "closed")
	}
	if c.udpTr != nil {
		_ = c.udpTr.Close()
	}
	if c.udpPC != nil {
		_ = c.udpPC.Close()
	}
	c.udpMu.Unlock()
	return nil
}

// --- Client Native QUIC 0-RTT Stream ---

type clientNativeQUICConn struct {
	stream     *quic.Stream
	targetAddr string
	writeMu    sync.Mutex
	reqSent    atomic.Bool
	readMu     sync.Mutex
	ackRead    bool
}

func (n *clientNativeQUICConn) ensureReqSent() error {
	if n.reqSent.Load() {
		return nil
	}
	n.writeMu.Lock()
	defer n.writeMu.Unlock()
	if n.reqSent.Load() {
		return nil
	}
	if err := proto.WriteNativeOpenTCPWithData(n.stream, n.targetAddr, 24+proto.FastRandIntn(49), nil); err != nil {
		return err
	}
	n.reqSent.Store(true)
	return nil
}

func (n *clientNativeQUICConn) Read(p []byte) (int, error) {
	if !n.ackRead {
		n.readMu.Lock()
		if !n.ackRead {
			if err := n.ensureReqSent(); err != nil {
				n.readMu.Unlock()
				return 0, err
			}
			if err := proto.ReadNativeOpenAck(n.stream); err != nil {
				n.readMu.Unlock()
				return 0, err
			}
			n.ackRead = true
		}
		n.readMu.Unlock()
	}
	return n.stream.Read(p)
}

func (n *clientNativeQUICConn) Write(p []byte) (int, error) {
	if !n.reqSent.Load() {
		n.writeMu.Lock()
		if !n.reqSent.Load() {
			err := proto.WriteNativeOpenTCPWithData(n.stream, n.targetAddr, 24+proto.FastRandIntn(49), p)
			if err == nil {
				n.reqSent.Store(true)
			}
			n.writeMu.Unlock()
			if err != nil {
				return 0, err
			}
			return len(p), nil
		}
		n.writeMu.Unlock()
	}
	return n.stream.Write(p)
}

func (n *clientNativeQUICConn) CloseWrite() error                  { return n.stream.Close() }
func (n *clientNativeQUICConn) Close() error                       { n.stream.CancelRead(0); return n.stream.Close() }
func (n *clientNativeQUICConn) LocalAddr() net.Addr                { return &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)} }
func (n *clientNativeQUICConn) RemoteAddr() net.Addr               { return &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)} }
func (n *clientNativeQUICConn) SetDeadline(t time.Time) error      { return n.stream.SetDeadline(t) }
func (n *clientNativeQUICConn) SetReadDeadline(t time.Time) error  { return n.stream.SetReadDeadline(t) }
func (n *clientNativeQUICConn) SetWriteDeadline(t time.Time) error { return n.stream.SetWriteDeadline(t) }

// --- Virtual PacketConn ---

type udpRelayMsg struct {
	addr string
	data []byte
}

type virtualPacketConn struct {
	id     uint32
	client *Client
	rxCh   chan udpRelayMsg
	done   chan struct{}
	once   sync.Once
}

func (v *virtualPacketConn) ReadFrom(p []byte) (int, net.Addr, error) {
	select {
	case msg := <-v.rxCh:
		n := copy(p, msg.data)
		addr, err := net.ResolveUDPAddr("udp", msg.addr)
		if err != nil {
			return n, &net.UDPAddr{}, nil
		}
		return n, addr, nil
	case <-v.done:
		return 0, nil, net.ErrClosed
	}
}

func (v *virtualPacketConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	v.client.udpMu.RLock()
	qconn := v.client.udpConn
	healthy := v.client.udpHealthy.Load()
	v.client.udpMu.RUnlock()
	if !healthy || qconn == nil {
		return 0, errors.New("ynet2 udp lane unavailable")
	}
	var stack [2048]byte
	pkt, err := proto.AppendUDPPacket(stack[:0], v.id, addr.String(), p)
	if err != nil {
		return 0, err
	}
	if err := qconn.SendDatagram(pkt); err != nil {
		return 0, err
	}
	return len(p), nil
}

func (v *virtualPacketConn) Close() error {
	v.once.Do(func() {
		close(v.done)
		v.client.pktMu.Lock()
		delete(v.client.pktConns, v.id)
		v.client.pktMu.Unlock()
	})
	return nil
}

func (v *virtualPacketConn) LocalAddr() net.Addr                { return &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)} }
func (v *virtualPacketConn) SetDeadline(t time.Time) error      { return nil }
func (v *virtualPacketConn) SetReadDeadline(t time.Time) error  { return nil }
func (v *virtualPacketConn) SetWriteDeadline(t time.Time) error { return nil }

// --- Minimal Local SOCKS5 & HTTP CONNECT Proxies ---

func (c *Client) acceptSocks5Loop() {
	for {
		conn, err := c.socksLn.Accept()
		if err != nil {
			return
		}
		go c.handleSocks5(conn)
	}
}

func (c *Client) handleSocks5(conn net.Conn) {
	defer conn.Close()
	var hdr [2]byte
	if _, err := io.ReadFull(conn, hdr[:]); err != nil || hdr[0] != 0x05 {
		return
	}
	methods := make([]byte, hdr[1])
	if _, err := io.ReadFull(conn, methods); err != nil {
		return
	}
	_, _ = conn.Write([]byte{0x05, 0x00})

	var req [4]byte
	if _, err := io.ReadFull(conn, req[:]); err != nil || req[0] != 0x05 || req[1] != 0x01 {
		return
	}
	var host string
	switch req[3] {
	case 0x01:
		var ip [4]byte
		if _, err := io.ReadFull(conn, ip[:]); err != nil {
			return
		}
		host = net.IP(ip[:]).String()
	case 0x03:
		var dlen [1]byte
		if _, err := io.ReadFull(conn, dlen[:]); err != nil {
			return
		}
		dom := make([]byte, dlen[0])
		if _, err := io.ReadFull(conn, dom); err != nil {
			return
		}
		host = string(dom)
	case 0x04:
		var ip [16]byte
		if _, err := io.ReadFull(conn, ip[:]); err != nil {
			return
		}
		host = net.IP(ip[:]).String()
	default:
		return
	}
	var portBuf [2]byte
	if _, err := io.ReadFull(conn, portBuf[:]); err != nil {
		return
	}
	target := net.JoinHostPort(host, fmt.Sprintf("%d", binary.BigEndian.Uint16(portBuf[:])))
	remote, err := c.DialTCP(c.ctx, target)
	if err != nil {
		_, _ = conn.Write([]byte{0x05, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return
	}
	defer remote.Close()
	_, _ = conn.Write([]byte{0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
	relayPair(conn, remote)
}

func (c *Client) acceptHTTPLoop() {
	for {
		conn, err := c.httpLn.Accept()
		if err != nil {
			return
		}
		go c.handleHTTP(conn)
	}
}

func (c *Client) handleHTTP(conn net.Conn) {
	defer conn.Close()
	br := bufio.NewReader(conn)
	req, err := http.ReadRequest(br)
	if err != nil {
		return
	}
	target := req.Host
	if _, _, splitErr := net.SplitHostPort(target); splitErr != nil {
		if req.Method == http.MethodConnect {
			target = net.JoinHostPort(target, "443")
		} else {
			target = net.JoinHostPort(target, "80")
		}
	}
	remote, err := c.DialTCP(c.ctx, target)
	if err != nil {
		_, _ = io.WriteString(conn, "HTTP/1.1 502 Bad Gateway\r\n\r\n")
		return
	}
	defer remote.Close()
	if req.Method == http.MethodConnect {
		_, _ = io.WriteString(conn, "HTTP/1.1 200 Connection Established\r\n\r\n")
		relayPair(conn, remote)
		return
	}
	if err := req.Write(remote); err != nil {
		return
	}
	relayPair(conn, remote)
}

func relayPair(a, b net.Conn) {
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		bp := clientCopyPool.Get().(*[]byte)
		_, _ = io.CopyBuffer(b, a, *bp)
		clientCopyPool.Put(bp)
		if cw, ok := b.(interface{ CloseWrite() error }); ok {
			_ = cw.CloseWrite()
		}
	}()
	go func() {
		defer wg.Done()
		bp := clientCopyPool.Get().(*[]byte)
		_, _ = io.CopyBuffer(a, b, *bp)
		clientCopyPool.Put(bp)
		if cw, ok := a.(interface{ CloseWrite() error }); ok {
			_ = cw.CloseWrite()
		}
	}()
	wg.Wait()
}

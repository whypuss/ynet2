package server

import (
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"log"
	"net"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/sagernet/quic-go"
	"github.com/whypuss/ynet2/pkg/proto"
	"github.com/whypuss/ynet2/pkg/transport"
)

var relayCopyPool = sync.Pool{
	New: func() any {
		b := make([]byte, 64*1024)
		return &b
	},
}

var udpRelayBufPool = sync.Pool{
	New: func() any {
		b := make([]byte, 2048)
		return &b
	},
}

type TCPStreamHandler func(ctx context.Context, stream net.Conn, targetAddr string)
type OutboundDialTCPFunc func(ctx context.Context, addr string) (net.Conn, error)

type Server struct {
	cfg     *proto.ServerConfig
	tlsCert tls.Certificate
	pinHex  string
	logger  *log.Logger

	streamHandler TCPStreamHandler
	dialTCPFn     OutboundDialTCPFunc

	ctx    context.Context
	cancel context.CancelFunc

	gate      *proto.TCPGate
	clock     *proto.ClockCalibrator
	tcpReplay *proto.ReplayCache
	ghostSem  chan struct{}
	dnsCache  *transport.DNSCache

	tcpLn  net.Listener
	tcpTLS *tls.Config
	udpPC  net.PacketConn
	quicTr *quic.Transport
	quicLn *quic.Listener
}

func New(cfg *proto.ServerConfig, logger *log.Logger) (*Server, error) {
	if logger == nil {
		logger = log.Default()
	}
	var cert tls.Certificate
	var pin string
	var err error
	if cfg.Cert != "" && cfg.Key != "" {
		cert, err = tls.LoadX509KeyPair(cfg.Cert, cfg.Key)
		if err != nil {
			return nil, fmt.Errorf("load tls cert/key: %w", err)
		}
		pin, _ = proto.CertPinSHA256File(cfg.Cert)
	} else {
		host := strings.TrimSpace(cfg.SNI)
		if host == "" {
			host = "localhost"
		}
		certPEM, keyPEM, p, genErr := proto.GenerateSelfSignedCert(host, 3650)
		if genErr != nil {
			return nil, fmt.Errorf("generate cert: %w", genErr)
		}
		cert, err = tls.X509KeyPair(certPEM, keyPEM)
		if err != nil {
			return nil, err
		}
		pin = p
	}

	ctx, cancel := context.WithCancel(context.Background())
	return &Server{
		cfg:       cfg,
		tlsCert:   cert,
		pinHex:    pin,
		logger:    logger,
		ctx:       ctx,
		cancel:    cancel,
		gate:      proto.NewTCPGate(cfg.Token),
		clock:     proto.NewClockCalibrator(),
		tcpReplay: proto.NewReplayCache(10*time.Minute, 65536),
		ghostSem:  make(chan struct{}, 128),
		dnsCache:  transport.NewDNSCache(),
	}, nil
}

func (s *Server) SetTCPStreamHandler(fn TCPStreamHandler) { s.streamHandler = fn }
func (s *Server) SetDialTCP(fn OutboundDialTCPFunc)       { s.dialTCPFn = fn }
func (s *Server) PinSHA256() string                       { return s.pinHex }

func (s *Server) TCPAddr() string {
	if s.tcpLn != nil {
		return s.tcpLn.Addr().String()
	}
	return ""
}

func (s *Server) UDPAddr() string {
	if s.quicLn != nil {
		return s.quicLn.Addr().String()
	}
	return ""
}

func (s *Server) Start() error {
	listenAddr := s.cfg.Listen
	quicAddr := s.cfg.EffectiveUDPListen()
	var tcpErr, udpErr error

	go func() {
		syncCtx, cancel := context.WithTimeout(s.ctx, 5*time.Second)
		defer cancel()
		if off, ok := s.clock.Sync(syncCtx); ok && off != 0 {
			s.logger.Printf("[ynet2-server] calibrated UTC clock offset=%v", off.Round(time.Second))
		}
	}()

	if s.cfg.TLSEnabled() {
		s.tcpTLS = &tls.Config{
			MinVersion:   tls.VersionTLS13,
			Certificates: []tls.Certificate{s.tlsCert},
			NextProtos:   []string{"http/1.1"},
		}
		ln, err := net.Listen("tcp", listenAddr)
		if err != nil {
			tcpErr = err
			if !s.cfg.UDPEnabled() {
				return fmt.Errorf("listen tcp %s: %w", listenAddr, err)
			}
		} else {
			s.tcpLn = ln
			if s.cfg.UDPListen == "" {
				if host, port, splitErr := net.SplitHostPort(listenAddr); splitErr == nil && (port == "0" || port == "") {
					_, boundPort, _ := net.SplitHostPort(ln.Addr().String())
					quicAddr = net.JoinHostPort(host, boundPort)
				}
			}
		}
	}

	if s.cfg.UDPEnabled() {
		qTLS := &tls.Config{
			MinVersion:   tls.VersionTLS13,
			Certificates: []tls.Certificate{s.tlsCert},
			NextProtos:   []string{"h3"},
		}
		rawPC, err := net.ListenPacket("udp", quicAddr)
		if err != nil {
			if host, port, splitErr := net.SplitHostPort(quicAddr); splitErr == nil && (host == "" || host == "::") {
				rawPC, err = net.ListenPacket("udp4", "0.0.0.0:"+port)
			}
		}
		if err == nil {
			if uc, ok := rawPC.(*net.UDPConn); ok {
				_ = uc.SetReadBuffer(transport.SockBufBytes())
				_ = uc.SetWriteBuffer(transport.SockBufBytes())
			}
			tr := &quic.Transport{
				Conn:                             rawPC,
				ConnectionIDGenerator:            proto.NewYNet2CIDGenerator(),
				StatelessResetKey:                nil, // 0-byte silent drop on unknown 1-RTT DCIDs!
				DisableVersionNegotiationPackets: true,
				PacketCodec:                      proto.NewStealthUDPCodec(s.cfg.Token, true),
			}
			qln, qerr := tr.Listen(qTLS, transport.DefaultQUICConfig())
			if qerr != nil {
				_ = tr.Close()
				_ = rawPC.Close()
				err = qerr
			} else {
				s.udpPC = rawPC
				s.quicTr = tr
				s.quicLn = qln
			}
		}
		if err != nil {
			udpErr = err
			if s.tcpLn == nil {
				return fmt.Errorf("both TCP and UDP listeners failed (tcp=%v, udp=%v)", tcpErr, udpErr)
			}
		}
	}

	if s.tcpLn != nil {
		go s.acceptRawTCPLoop()
	}
	if s.quicLn != nil {
		go s.acceptQUICLoop()
	}
	s.logger.Printf("[ynet2-server] v1.0 Zero-Work Engine listening TCP=%q UDP=%q mode=%s", s.TCPAddr(), s.UDPAddr(), s.cfg.Mode)
	return nil
}

func (s *Server) Close() error {
	s.cancel()
	if s.tcpLn != nil {
		_ = s.tcpLn.Close()
	}
	if s.quicLn != nil {
		_ = s.quicLn.Close()
	}
	if s.quicTr != nil {
		_ = s.quicTr.Close()
	}
	if s.udpPC != nil {
		_ = s.udpPC.Close()
	}
	return nil
}

func (s *Server) optionalMasqueradeTarget() string {
	m := strings.TrimSpace(s.cfg.Masquerade)
	if m == "" {
		return ""
	}
	if strings.Contains(m, "://") {
		if u, err := url.Parse(m); err == nil && u.Host != "" {
			if _, _, err := net.SplitHostPort(u.Host); err == nil {
				return u.Host
			}
			if u.Scheme == "http" {
				return net.JoinHostPort(u.Host, "80")
			}
			return net.JoinHostPort(u.Host, "443")
		}
		return ""
	}
	if _, _, err := net.SplitHostPort(m); err == nil {
		return m
	}
	return net.JoinHostPort(m, "443")
}

func (s *Server) acceptRawTCPLoop() {
	for {
		conn, err := s.tcpLn.Accept()
		if err != nil {
			if s.ctx.Err() != nil {
				return
			}
			continue
		}
		go s.handleRawTCPConn(conn)
	}
}

func (s *Server) handleRawTCPConn(rawConn net.Conn) {
	_ = rawConn.SetReadDeadline(time.Now().Add(6 * time.Second))
	clientHelloRaw, sid, hasSID, err := proto.ReadTLSClientHelloRecord(rawConn)
	_ = rawConn.SetReadDeadline(time.Time{})
	if err != nil {
		_ = rawConn.Close()
		return
	}

	// 86x Zero-Alloc Ghost Gate: 0-byte blackhole or masquerade on unauthorized/replayed probes.
	if !hasSID || !s.gate.VerifySessionID(sid, s.clock.Now(), s.clock.IsCalibrated(), s.tcpReplay) {
		if target := s.optionalMasqueradeTarget(); target != "" {
			s.spliceToMasquerade(rawConn, clientHelloRaw, target)
			return
		}
		s.ghostBlackhole(rawConn)
		return
	}

	rbc := proto.NewRecordBoundedConn(rawConn, clientHelloRaw)
	tlsConn := tls.Server(rbc, s.tcpTLS)
	hsCtx, cancel := context.WithTimeout(s.ctx, 10*time.Second)
	err = tlsConn.HandshakeContext(hsCtx)
	cancel()
	if err != nil {
		_ = tlsConn.Close()
		return
	}

	s.serveVisionKeepAlive(tlsConn, rawConn, rbc)
}

func (s *Server) ghostBlackhole(conn net.Conn) {
	defer conn.Close()
	select {
	case s.ghostSem <- struct{}{}:
		defer func() { <-s.ghostSem }()
	default:
		return
	}
	hold := time.Duration(1500+proto.FastRandIntn(4000)) * time.Millisecond
	_ = conn.SetReadDeadline(time.Now().Add(hold))
	var sink [1024]byte
	for drained := 0; drained < 4096; {
		if s.ctx.Err() != nil {
			return
		}
		n, err := conn.Read(sink[:])
		drained += n
		if err != nil {
			return
		}
	}
}

func (s *Server) spliceToMasquerade(clientConn net.Conn, initialBytes []byte, target string) {
	defer clientConn.Close()
	upstream, err := net.DialTimeout("tcp", target, 5*time.Second)
	if err != nil {
		return
	}
	defer upstream.Close()
	if len(initialBytes) > 0 {
		_, _ = upstream.Write(initialBytes)
	}
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		_, _ = io.Copy(upstream, clientConn)
		if tc, ok := upstream.(*net.TCPConn); ok {
			_ = tc.CloseWrite()
		}
	}()
	go func() {
		defer wg.Done()
		_, _ = io.Copy(clientConn, upstream)
		if tc, ok := clientConn.(*net.TCPConn); ok {
			_ = tc.CloseWrite()
		}
	}()
	wg.Wait()
}

// serveVisionKeepAlive serves 1..N sequential Gear 1 short streams on ONE warm TLS 1.3
// connection (zero 128 KiB bufio.Reader, zero TCP/TLS re-handshake!) or upgrades immediately
// to Gear 2 Linux kernel splice(2) direct cut-through for inner TLS 1.3 bulk streams!
func (s *Server) serveVisionKeepAlive(tlsConn, rawConn net.Conn, rbc *proto.RecordBoundedConn) {
	defer tlsConn.Close()

	for {
		_ = tlsConn.SetReadDeadline(time.Now().Add(70 * time.Second))
		targetAddr, err := proto.ReadVisionOpenHeader(tlsConn)
		_ = tlsConn.SetReadDeadline(time.Time{})
		if err != nil {
			return
		}

		vc := proto.NewServerVisionConn(tlsConn, rawConn, rbc)
		if s.streamHandler != nil {
			s.streamHandler(s.ctx, vc, targetAddr)
			if !vc.CanRecycle() {
				return
			}
			continue
		}

		remote, err := s.dialOutboundTCP(targetAddr)
		if err != nil {
			_ = vc.CloseWrite()
			return
		}

		s.relayVisionStream(vc, remote)
		_ = remote.Close()

		// Gear 1 Clean Recycle: loop immediately for next 0-RTT stream on this warm TLS conn!
		if !vc.CanRecycle() {
			return
		}
	}
}

func (s *Server) dialOutboundTCP(targetAddr string) (net.Conn, error) {
	dctx, cancel := context.WithTimeout(s.ctx, 10*time.Second)
	defer cancel()
	if s.dialTCPFn != nil {
		return s.dialTCPFn(dctx, targetAddr)
	}
	return s.dnsCache.DialTCP(dctx, targetAddr)
}

func (s *Server) relayVisionStream(vc *proto.VisionConn, remote net.Conn) {
	var wg sync.WaitGroup
	wg.Add(2)

	// Client -> Remote
	go func() {
		defer wg.Done()
		bp := relayCopyPool.Get().(*[]byte)
		buf := *bp
		for {
			if vc.IsDirectSplice() {
				relayCopyPool.Put(bp)
				// Linux kernel splice(2) zero-copy when both are *net.TCPConn!
				_, _ = io.Copy(remote, vc.RawConn())
				break
			}
			n, rerr := vc.Read(buf)
			if n > 0 {
				if _, werr := remote.Write(buf[:n]); werr != nil {
					relayCopyPool.Put(bp)
					break
				}
			}
			if rerr != nil {
				relayCopyPool.Put(bp)
				break
			}
		}
		if tc, ok := remote.(*net.TCPConn); ok {
			_ = tc.CloseWrite()
		}
	}()

	// Remote -> Client
	go func() {
		defer wg.Done()
		bp := relayCopyPool.Get().(*[]byte)
		buf := *bp
		for {
			if vc.IsDirectSplice() {
				relayCopyPool.Put(bp)
				// Linux kernel splice(2) zero-copy when both are *net.TCPConn!
				_, _ = io.Copy(vc.RawConn(), remote)
				break
			}
			n, rerr := remote.Read(buf)
			if n > 0 {
				if _, werr := vc.Write(buf[:n]); werr != nil {
					relayCopyPool.Put(bp)
					break
				}
			}
			if rerr != nil {
				relayCopyPool.Put(bp)
				break
			}
		}
		_ = vc.CloseWrite()
	}()

	wg.Wait()
}

// --- WhyUDP (Zero-Header AES-NI Native QUIC Streams + RFC 9221 Datagrams) ---

func (s *Server) acceptQUICLoop() {
	for {
		qconn, err := s.quicLn.Accept(s.ctx)
		if err != nil {
			if s.ctx.Err() != nil {
				return
			}
			continue
		}
		go s.handleQUICConn(qconn)
	}
}

func (s *Server) handleQUICConn(qconn *quic.Conn) {
	defer func() {
		_ = qconn.CloseWithError(0, "")
	}()
	transport.ApplyCongestion(qconn, s.cfg.UpMbps)

	// Background RFC 9221 UDP Datagram relay with 2 KiB pooled buffers & 5s DNS timeout.
	go s.handleQUICDatagrams(qconn)

	for {
		stream, err := qconn.AcceptStream(s.ctx)
		if err != nil {
			return
		}
		go s.handleNativeQUICStream(stream)
	}
}

func (s *Server) handleNativeQUICStream(stream *quic.Stream) {
	defer func() {
		stream.CancelRead(0)
		_ = stream.Close()
	}()

	_ = stream.SetReadDeadline(time.Now().Add(10 * time.Second))
	targetAddr, err := proto.ReadNativeOpenTCP(stream)
	_ = stream.SetReadDeadline(time.Time{})
	if err != nil {
		return
	}

	if s.streamHandler != nil {
		if err := proto.WriteNativeOpenAckWithData(stream, nil, 24+proto.FastRandIntn(49), nil); err != nil {
			return
		}
		s.streamHandler(s.ctx, &quicStreamConn{stream: stream}, targetAddr)
		return
	}

	remote, err := s.dialOutboundTCP(targetAddr)
	if err != nil {
		_ = proto.WriteNativeOpenAckWithData(stream, err, 0, nil)
		return
	}
	defer remote.Close()

	ackWriter := &earlyAckWriter{stream: stream, padLen: 24 + proto.FastRandIntn(49)}
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		bp := relayCopyPool.Get().(*[]byte)
		_, _ = io.CopyBuffer(remote, stream, *bp)
		relayCopyPool.Put(bp)
		if tc, ok := remote.(*net.TCPConn); ok {
			_ = tc.CloseWrite()
		}
	}()
	go func() {
		defer wg.Done()
		bp := relayCopyPool.Get().(*[]byte)
		_, _ = io.CopyBuffer(ackWriter, remote, *bp)
		relayCopyPool.Put(bp)
		_ = ackWriter.flushIfNeeded()
		_ = stream.Close()
	}()
	wg.Wait()
}

func (s *Server) handleQUICDatagrams(qconn *quic.Conn) {
	var mu sync.Mutex
	assocs := make(map[uint32]*net.UDPConn, 16)
	var addrMu sync.RWMutex
	addrCache := make(map[string]*net.UDPAddr, 64)

	defer func() {
		mu.Lock()
		for id, c := range assocs {
			_ = c.Close()
			delete(assocs, id)
		}
		mu.Unlock()
	}()

	resolveUDP := func(target string) *net.UDPAddr {
		addrMu.RLock()
		a := addrCache[target]
		addrMu.RUnlock()
		if a != nil {
			return a
		}
		resolved, err := net.ResolveUDPAddr("udp", target)
		if err != nil {
			return nil
		}
		addrMu.Lock()
		if len(addrCache) > 2048 {
			addrCache = make(map[string]*net.UDPAddr, 64)
		}
		addrCache[target] = resolved
		addrMu.Unlock()
		return resolved
	}

	for {
		raw, err := qconn.ReceiveDatagram(s.ctx)
		if err != nil {
			return
		}
		assocID, targetAddr, payload, err := proto.DecodeUDPPacket(raw)
		if err != nil {
			continue
		}
		dst := resolveUDP(targetAddr)
		if dst == nil {
			continue
		}
		idleTTL := 45 * time.Second
		if dst.Port == 53 {
			idleTTL = 5 * time.Second // 12x faster DNS UDP association reclamation!
		}

		mu.Lock()
		uconn, exists := assocs[assocID]
		if !exists {
			uconn, err = net.ListenUDP("udp", nil)
			if err != nil {
				mu.Unlock()
				continue
			}
			assocs[assocID] = uconn
			mu.Unlock()

			go func(id uint32, c *net.UDPConn, ttl time.Duration) {
				defer func() {
					_ = c.Close()
					mu.Lock()
					delete(assocs, id)
					mu.Unlock()
				}()
				bp := udpRelayBufPool.Get().(*[]byte)
				defer udpRelayBufPool.Put(bp)
				buf := *bp
				var outStack [2048]byte
				for {
					_ = c.SetReadDeadline(time.Now().Add(ttl))
					n, raddr, rerr := c.ReadFromUDPAddrPort(buf)
					if rerr != nil {
						return
					}
					pkt, perr := proto.AppendUDPPacket(outStack[:0], id, raddr.String(), buf[:n])
					if perr == nil {
						_ = qconn.SendDatagram(pkt)
					}
				}
			}(assocID, uconn, idleTTL)
		} else {
			mu.Unlock()
		}
		_, _ = uconn.WriteToUDP(payload, dst)
	}
}

type earlyAckWriter struct {
	stream  *quic.Stream
	padLen  int
	ackSent bool
}

func (w *earlyAckWriter) Write(p []byte) (int, error) {
	if !w.ackSent {
		w.ackSent = true
		if err := proto.WriteNativeOpenAckWithData(w.stream, nil, w.padLen, p); err != nil {
			return 0, err
		}
		return len(p), nil
	}
	return w.stream.Write(p)
}

func (w *earlyAckWriter) flushIfNeeded() error {
	if w.ackSent {
		return nil
	}
	w.ackSent = true
	return proto.WriteNativeOpenAckWithData(w.stream, nil, w.padLen, nil)
}

type quicStreamConn struct {
	stream *quic.Stream
}

func (c *quicStreamConn) Read(p []byte) (int, error)         { return c.stream.Read(p) }
func (c *quicStreamConn) Write(p []byte) (int, error)        { return c.stream.Write(p) }
func (c *quicStreamConn) CloseWrite() error                  { return c.stream.Close() }
func (c *quicStreamConn) Close() error                       { c.stream.CancelRead(0); return c.stream.Close() }
func (c *quicStreamConn) LocalAddr() net.Addr                { return &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)} }
func (c *quicStreamConn) RemoteAddr() net.Addr               { return &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)} }
func (c *quicStreamConn) SetDeadline(t time.Time) error      { return c.stream.SetDeadline(t) }
func (c *quicStreamConn) SetReadDeadline(t time.Time) error  { return c.stream.SetReadDeadline(t) }
func (c *quicStreamConn) SetWriteDeadline(t time.Time) error { return c.stream.SetWriteDeadline(t) }

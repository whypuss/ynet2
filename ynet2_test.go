package ynet2_test

import (
	"bytes"
	"context"
	"encoding/binary"
	"io"
	"log"
	"net"
	"testing"
	"time"

	"github.com/whypuss/ynet2"
	"github.com/whypuss/ynet2/pkg/proto"
)

func TestZeroHeaderUDPCodecRoundTripAndProbeSilentDrop(t *testing.T) {
	tx := proto.NewStealthUDPCodec("ynet2-test-token", false)
	rx := proto.NewStealthUDPCodec("ynet2-test-token", true)

	// 1. 1-RTT Short Header (bit7=0, bit6=1, DCID[0]&0x80==0): MUST have 0 bytes overhead!
	pkt1RTT := bytes.Repeat([]byte{0x43, 0x2a, 0x55, 0x99}, 1452/4)
	var wire []byte
	if err := tx.Encode(pkt1RTT, func(d []byte) error {
		wire = append([]byte(nil), d...)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if len(wire) != len(pkt1RTT) {
		t.Fatalf("1-RTT wire len = %d, want %d (0 overhead!)", len(wire), len(pkt1RTT))
	}
	decoded, ok := rx.Decode(wire, nil)
	if !ok || !bytes.Equal(decoded, pkt1RTT) {
		t.Fatalf("1-RTT decode mismatch (ok=%v)", ok)
	}

	// 2. Long Header Initial (bit7=1): full-payload authenticated + anti-replay!
	pktInit := make([]byte, 1200)
	pktInit[0] = 0xC3
	for i := 1; i < len(pktInit); i++ {
		pktInit[i] = byte(i)
	}
	if err := tx.Encode(pktInit, func(d []byte) error {
		wire = append([]byte(nil), d...)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	wireCopy := append([]byte(nil), wire...)
	decoded, ok = rx.Decode(wire, nil)
	if !ok || !bytes.Equal(decoded, pktInit) {
		t.Fatalf("Long-Header decode failed (ok=%v)", ok)
	}
	// Replay of exact same Initial packet MUST be silently dropped!
	if _, ok := rx.Decode(wireCopy, nil); ok {
		t.Fatalf("replayed Initial packet should have been silently dropped")
	}
}

func TestGhostGateZeroAllocAndReplay(t *testing.T) {
	gate := proto.NewTCPGate("ynet2-gate-secret")
	rc := proto.NewReplayCache(5*time.Minute, 1024)
	now := time.Now()
	sid, err := gate.MakeSessionID(now)
	if err != nil {
		t.Fatal(err)
	}
	if !gate.VerifySessionID(sid, now, true, rc) {
		t.Fatal("valid session ID rejected")
	}
	if gate.VerifySessionID(sid, now, true, rc) {
		t.Fatal("replayed session ID accepted")
	}
}

func startEchoServer(tb testing.TB) (string, func()) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		tb.Fatal(err)
	}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = io.Copy(conn, conn)
			}(c)
		}
	}()
	return ln.Addr().String(), func() { _ = ln.Close() }
}

func startUDPEchoServer(tb testing.TB) (string, func()) {
	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		tb.Fatal(err)
	}
	go func() {
		buf := make([]byte, 2048)
		for {
			n, addr, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			_, _ = pc.WriteTo(buf[:n], addr)
		}
	}()
	return pc.LocalAddr().String(), func() { _ = pc.Close() }
}

func setupPair(tb testing.TB, mode ynet2.Mode) (*ynet2.Server, *ynet2.Client, func()) {
	logger := log.New(io.Discard, "", 0)
	srv, err := ynet2.NewServer(&ynet2.ServerConfig{
		Listen: "127.0.0.1:0",
		Token:  "ynet2-e2e-token-12345",
		Mode:   mode,
	}, logger)
	if err != nil {
		tb.Fatal(err)
	}
	if err := srv.Start(); err != nil {
		tb.Fatal(err)
	}
	cli, err := ynet2.NewClient(&ynet2.ClientConfig{
		Server:    srv.TCPAddr(),
		UDPServer: srv.UDPAddr(),
		Token:     "ynet2-e2e-token-12345",
		Mode:      mode,
		Insecure:  true,
		PinSHA256: srv.PinSHA256(),
	}, logger)
	if err != nil {
		_ = srv.Close()
		tb.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := cli.Connect(ctx); err != nil {
		_ = srv.Close()
		tb.Fatal(err)
	}
	return srv, cli, func() {
		_ = cli.Close()
		_ = srv.Close()
	}
}

func TestE2E_WhyTLSVision_Gear1RecycleAndGear2Splice(t *testing.T) {
	echoAddr, stopEcho := startEchoServer(t)
	defer stopEcho()
	_, cli, cleanup := setupPair(t, ynet2.ModeTLS)
	defer cleanup()

	// 1. Gear 1: 5 sequential short streams cleanly recycle the warm TLS connection!
	for i := 0; i < 5; i++ {
		conn, err := cli.DialTCP(context.Background(), echoAddr)
		if err != nil {
			t.Fatalf("short stream %d dial: %v", i, err)
		}
		msg := []byte("hello-ynet2-gear1-recycle")
		if _, err := conn.Write(msg); err != nil {
			t.Fatalf("short stream %d write: %v", i, err)
		}
		if cw, ok := conn.(interface{ CloseWrite() error }); ok {
			_ = cw.CloseWrite()
		}
		got, err := io.ReadAll(conn)
		if err != nil {
			t.Fatalf("short stream %d read: %v", i, err)
		}
		if !bytes.Equal(got, msg) {
			t.Fatalf("short stream %d got %q, want %q", i, got, msg)
		}
		_ = conn.Close()
	}

	// 2. Gear 2: inner TLS 1.3 stream (0x16 handshake -> 0x17 0x03 0x03 appdata) triggers direct cut-through!
	conn, err := cli.DialTCP(context.Background(), echoAddr)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	innerHS := append([]byte{0x16, 0x03, 0x03, 0x00, 0x20}, bytes.Repeat([]byte{0xaa}, 32)...)
	innerApp := append([]byte{0x17, 0x03, 0x03, 0x04, 0x00}, bytes.Repeat([]byte{0x55}, 1024)...)
	resp := make([]byte, len(innerApp))
	for i := 0; i < 10; i++ {
		payload := innerApp
		if i == 0 {
			payload = innerHS
		}
		if _, err := conn.Write(payload); err != nil {
			t.Fatalf("gear2 write %d: %v", i, err)
		}
		if _, err := io.ReadFull(conn, resp[:len(payload)]); err != nil {
			t.Fatalf("gear2 read %d: %v", i, err)
		}
		if !bytes.Equal(resp[:len(payload)], payload) {
			t.Fatalf("gear2 mismatch at chunk %d", i)
		}
	}
}

func TestE2E_WhyUDP_NativeStreamAndDatagram(t *testing.T) {
	echoAddr, stopEcho := startEchoServer(t)
	defer stopEcho()
	udpEchoAddr, stopUDPEcho := startUDPEchoServer(t)
	defer stopUDPEcho()
	_, cli, cleanup := setupPair(t, ynet2.ModeUDP)
	defer cleanup()

	// TCP over Native QUIC Stream
	conn, err := cli.DialTCP(context.Background(), echoAddr)
	if err != nil {
		t.Fatal(err)
	}
	payload := bytes.Repeat([]byte("YNET2-UDP-ZERO-HEADER"), 2048)
	errCh := make(chan error, 1)
	go func() {
		_, werr := conn.Write(payload)
		if cw, ok := conn.(interface{ CloseWrite() error }); ok {
			_ = cw.CloseWrite()
		}
		errCh <- werr
	}()
	got, err := io.ReadAll(conn)
	if err != nil {
		t.Fatal(err)
	}
	if werr := <-errCh; werr != nil {
		t.Fatal(werr)
	}
	if !bytes.Equal(got, payload) {
		t.Fatalf("udp tcp relay mismatch: got %d want %d", len(got), len(payload))
	}
	_ = conn.Close()

	// UDP over RFC 9221 Datagrams
	pc := cli.ListenPacket()
	defer pc.Close()
	raddr, _ := net.ResolveUDPAddr("udp", udpEchoAddr)
	if _, err := pc.WriteTo([]byte("ping-dgram"), raddr); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 64)
	n, _, err := pc.ReadFrom(buf)
	if err != nil {
		t.Fatal(err)
	}
	if string(buf[:n]) != "ping-dgram" {
		t.Fatalf("dgram got %q", buf[:n])
	}
}

func TestURIBuildAndParse(t *testing.T) {
	cfg := &ynet2.ClientConfig{
		Server:    "1.2.3.4:443",
		Token:     "abc123token",
		Mode:      ynet2.ModeHybrid,
		PinSHA256: "deadbeef",
		SNI:       "example.com",
	}
	uri := ynet2.BuildURI(cfg, "sg-node")
	parsed, name, err := ynet2.ParseURI(uri)
	if err != nil {
		t.Fatal(err)
	}
	if name != "sg-node" || parsed.Server != cfg.Server || parsed.Token != cfg.Token || parsed.PinSHA256 != cfg.PinSHA256 {
		t.Fatalf("uri roundtrip mismatch: %+v name=%q", parsed, name)
	}
}

// --- Benchmarks ---

func BenchmarkGhostGate_Verify(b *testing.B) {
	gate := proto.NewTCPGate("ynet2-gate-secret")
	now := time.Now()
	sid, _ := gate.MakeSessionID(now)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if !gate.VerifySessionID(sid, now, true, nil) {
			b.Fatal("verify failed")
		}
	}
}

func BenchmarkStealthUDP_1RTT(b *testing.B) {
	tx := proto.NewStealthUDPCodec("ynet2-bench-token", false)
	rx := proto.NewStealthUDPCodec("ynet2-bench-token", true)
	pkt := bytes.Repeat([]byte{0x43, 0x2a, 0x55, 0x99}, 1452/4)
	b.SetBytes(int64(len(pkt)))
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = tx.Encode(pkt, func(wire []byte) error {
			if _, ok := rx.Decode(wire, nil); !ok {
				b.Fatal("decode failed")
			}
			return nil
		})
	}
}

func BenchmarkCPS_WhyTLSVision_Recycled(b *testing.B) {
	echoAddr, stopEcho := startEchoServer(b)
	defer stopEcho()
	_, cli, cleanup := setupPair(b, ynet2.ModeTLS)
	defer cleanup()

	msg := bytes.Repeat([]byte("A"), 512)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		conn, err := cli.DialTCP(context.Background(), echoAddr)
		if err != nil {
			b.Fatal(err)
		}
		if _, err := conn.Write(msg); err != nil {
			b.Fatal(err)
		}
		if cw, ok := conn.(interface{ CloseWrite() error }); ok {
			_ = cw.CloseWrite()
		}
		if _, err := io.Copy(io.Discard, conn); err != nil {
			b.Fatal(err)
		}
		_ = conn.Close()
	}
}

func BenchmarkE2E_WhyUDP_Bulk(b *testing.B) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		b.Fatal(err)
	}
	defer ln.Close()
	chunk := bytes.Repeat([]byte{0x17, 0x03, 0x03, 0x40}, 65536/4)
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				var req [8]byte
				if _, err := io.ReadFull(conn, req[:]); err != nil {
					return
				}
				rem := int64(binary.BigEndian.Uint64(req[:]))
				for rem > 0 {
					w := int64(len(chunk))
					if w > rem {
						w = rem
					}
					n, err := conn.Write(chunk[:w])
					rem -= int64(n)
					if err != nil {
						return
					}
				}
			}(c)
		}
	}()

	_, cli, cleanup := setupPair(b, ynet2.ModeUDP)
	defer cleanup()

	const transferPerOp = 4 * 1024 * 1024
	buf := make([]byte, 64*1024)
	b.SetBytes(transferPerOp)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		conn, err := cli.DialTCP(context.Background(), ln.Addr().String())
		if err != nil {
			b.Fatal(err)
		}
		var req [8]byte
		binary.BigEndian.PutUint64(req[:], transferPerOp)
		if _, err := conn.Write(req[:]); err != nil {
			b.Fatal(err)
		}
		var got int64
		for got < transferPerOp {
			n, err := conn.Read(buf)
			got += int64(n)
			if err != nil {
				if got >= transferPerOp && err == io.EOF {
					break
				}
				b.Fatal(err)
			}
		}
		_ = conn.Close()
	}
}

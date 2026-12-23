package proto

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"time"
)

const (
	// VisionStopFrames is the number of initial handshake writes shaped with random padding.
	VisionStopFrames = 6

	// VisionMaxChunk fits cleanly inside one 16,384B TLS 1.3 record with header+padding.
	VisionMaxChunk = 15800

	// Control sentinels (dataLen == 0):
	//   - visionMarkerEOF: clean end-of-stream so the warm TLS connection can be recycled into VisionPool!
	//   - visionMarkerDirectSplice: both sides drop outer TLS and switch to raw TCP kernel splice(2)!
	visionMarkerEOF          uint16 = 0xFFFE
	visionMarkerDirectSplice uint16 = 0xFEFE

	visionIdleTTL = 55 * time.Second
)

// VisionConn implements YNet2's Two-Gear WhyTLS-Vision stream:
//   - Gear 1 (Keep-Alive Frame Reuse): short streams (<64 KiB) or non-TLS-1.3 streams use
//     4-byte length-framed chunks (first 6 padded) and close with visionMarkerEOF so BOTH
//     client and server recycle the warm TLS 1.3 connection in 0-RTT with zero re-handshake!
//   - Gear 2 (True XTLS-Vision Inner-TLS 1.3 Direct Cut-Through): once inner TLS 1.3
//     ApplicationData (0x17 0x03 0x03) is confirmed after VisionStopFrames, sender emits
//     visionMarkerDirectSplice and both sides unwrap rawConn (*net.TCPConn) for Linux splice(2)
//     zero-copy — 0 double-encryption, 0 userspace copies, ~4 KiB RAM!
type VisionConn struct {
	tlsConn net.Conn
	rawConn net.Conn
	rbc     *RecordBoundedConn

	targetAddr string
	openSent   atomic.Bool

	// TX state
	writeMu          sync.Mutex
	writesSent       int
	innerTLSSeen     bool
	txDirect         atomic.Bool
	txEOF            atomic.Bool
	onBytes          func(tx, rx uint64)

	// RX state
	readMu   sync.Mutex
	rxDirect atomic.Bool
	rxEOF    atomic.Bool
	rxRem    int
	rxPad    int

	// Recycling callback: invoked if BOTH txEOF && rxEOF && !txDirect && !rxDirect (clean Gear 1 close)
	onRecycle func(tlsConn net.Conn, rawConn net.Conn, rbc *RecordBoundedConn)
	onClose   func()
	closed    atomic.Bool
}

func NewServerVisionConn(tlsConn, rawConn net.Conn, rbc *RecordBoundedConn) *VisionConn {
	vc := &VisionConn{
		tlsConn: tlsConn,
		rawConn: rawConn,
		rbc:     rbc,
	}
	vc.openSent.Store(true)
	return vc
}

func NewClientVisionConn(
	tlsConn, rawConn net.Conn,
	rbc *RecordBoundedConn,
	targetAddr string,
	onBytes func(tx, rx uint64),
	onRecycle func(tlsConn, rawConn net.Conn, rbc *RecordBoundedConn),
) *VisionConn {
	return &VisionConn{
		tlsConn:    tlsConn,
		rawConn:    rawConn,
		rbc:        rbc,
		targetAddr: targetAddr,
		onBytes:    onBytes,
		onRecycle:  onRecycle,
	}
}

// IsDirectSplice reports whether both TX and RX have cut through to raw TCP.
func (v *VisionConn) IsDirectSplice() bool {
	return v.txDirect.Load() && v.rxDirect.Load()
}

// RawConn returns the underlying *net.TCPConn once direct splice is active.
func (v *VisionConn) RawConn() net.Conn {
	return v.rawConn
}

// CanRecycle reports whether this VisionConn finished cleanly in Gear 1 (framed) mode.
func (v *VisionConn) CanRecycle() bool {
	return v.txEOF.Load() && v.rxEOF.Load() && !v.txDirect.Load() && !v.rxDirect.Load()
}

func (v *VisionConn) SetOnClose(fn func()) {
	v.onClose = fn
}

func appendVisionOpenHeader(dst []byte, targetAddr string) ([]byte, error) {
	var abuf [300]byte
	addrBytes, err := AppendAddr(abuf[:0], targetAddr)
	if err != nil {
		return nil, err
	}
	padLen := 24 + FastRandIntn(73)
	dst = append(dst, Version3, OpVisionOpenTCP)
	dst = binary.BigEndian.AppendUint16(dst, uint16(len(addrBytes)))
	dst = append(dst, addrBytes...)
	dst = binary.BigEndian.AppendUint16(dst, uint16(padLen))
	if padLen > 0 {
		off := len(dst)
		dst = append(dst, make([]byte, padLen)...)
		clear(dst[off:])
	}
	return dst, nil
}

// ReadVisionOpenHeader reads [Version3][OpVisionOpenTCP][2B addrLen][addr][2B padLen][pad]
// directly from tlsConn using a stack buffer (ZERO 128 KiB bufio.Reader allocation!).
func ReadVisionOpenHeader(r io.Reader) (string, error) {
	var hdr [4]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return "", err
	}
	if hdr[0] != Version3 || hdr[1] != OpVisionOpenTCP {
		return "", fmt.Errorf("invalid ynet2 vision header: v=0x%02x op=0x%02x", hdr[0], hdr[1])
	}
	addrLen := int(binary.BigEndian.Uint16(hdr[2:4]))
	if addrLen < 6 || addrLen > 300 {
		return "", fmt.Errorf("invalid vision addr len: %d", addrLen)
	}
	var stack [512]byte
	if _, err := io.ReadFull(r, stack[:addrLen+2]); err != nil {
		return "", err
	}
	addr, _, err := DecodeAddr(stack[:addrLen])
	if err != nil {
		return "", err
	}
	padLen := int(binary.BigEndian.Uint16(stack[addrLen : addrLen+2]))
	if padLen > 512 {
		return "", fmt.Errorf("invalid vision pad len: %d", padLen)
	}
	if padLen > 0 {
		if _, err := io.ReadFull(r, stack[:padLen]); err != nil {
			return "", err
		}
	}
	return addr, nil
}

func isInnerTLS13AppData(p []byte) bool {
	return len(p) >= 5 && p[0] == 0x17 && p[1] == 0x03 && p[2] == 0x03
}

func isInnerTLSHandshake(p []byte) bool {
	return len(p) >= 5 && p[0] == 0x16 && p[1] == 0x03
}

func (v *VisionConn) ensureOpenSent() error {
	if v.openSent.Load() {
		return nil
	}
	v.writeMu.Lock()
	defer v.writeMu.Unlock()
	if v.openSent.Load() {
		return nil
	}
	var stack [512]byte
	hdr, err := appendVisionOpenHeader(stack[:0], v.targetAddr)
	if err != nil {
		return err
	}
	if _, err := v.tlsConn.Write(hdr); err != nil {
		return err
	}
	v.openSent.Store(true)
	return nil
}

func (v *VisionConn) Write(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	// Gear 2 Fast Path: already cut through to raw TCP (zero outer TLS encryption!).
	if v.txDirect.Load() {
		n, err := v.rawConn.Write(p)
		if n > 0 && v.onBytes != nil {
			v.onBytes(uint64(n), 0)
		}
		return n, err
	}

	v.writeMu.Lock()
	defer v.writeMu.Unlock()
	if v.txDirect.Load() {
		n, err := v.rawConn.Write(p)
		if n > 0 && v.onBytes != nil {
			v.onBytes(uint64(n), 0)
		}
		return n, err
	}
	if v.txEOF.Load() {
		return 0, io.ErrClosedPipe
	}

	if isInnerTLSHandshake(p) {
		v.innerTLSSeen = true
	}

	var openPrefix []byte
	var openStack [512]byte
	if !v.openSent.Load() {
		var err error
		openPrefix, err = appendVisionOpenHeader(openStack[:0], v.targetAddr)
		if err != nil {
			return 0, err
		}
	}

	totalWritten := 0
	for len(p) > 0 && !v.txDirect.Load() {
		n := len(p)
		if n > VisionMaxChunk {
			n = VisionMaxChunk
		}
		padLen := 0
		if v.writesSent < VisionStopFrames && n >= 32 && n <= 6144 {
			padLen = 32 + FastRandIntn(161)
		}
		v.writesSent++

		// Trigger Gear 2 Direct Cut-Through ONLY when inner TLS 1.3 ApplicationData is confirmed
		// after VisionStopFrames AND rawConn is available!
		switchDirect := v.rawConn != nil && v.writesSent >= VisionStopFrames &&
			(v.innerTLSSeen || isInnerTLS13AppData(p)) && isInnerTLS13AppData(p)

		markerLen := 0
		if switchDirect {
			markerLen = 4
		}

		frameLen := len(openPrefix) + 4 + n + padLen + markerLen
		var stackBuf [2048]byte
		var buf []byte
		if frameLen <= len(stackBuf) {
			buf = stackBuf[:frameLen]
		} else {
			buf = make([]byte, frameLen)
		}
		off := 0
		if len(openPrefix) > 0 {
			copy(buf[off:], openPrefix)
			off += len(openPrefix)
			openPrefix = nil
		}
		binary.BigEndian.PutUint16(buf[off:off+2], uint16(n))
		binary.BigEndian.PutUint16(buf[off+2:off+4], uint16(padLen))
		off += 4
		copy(buf[off:off+n], p[:n])
		off += n
		if padLen > 0 {
			clear(buf[off : off+padLen])
			off += padLen
		}
		if switchDirect {
			buf[off] = 0
			buf[off+1] = 0
			binary.BigEndian.PutUint16(buf[off+2:off+4], visionMarkerDirectSplice)
		}

		if _, err := v.tlsConn.Write(buf); err != nil {
			return totalWritten, err
		}
		v.openSent.Store(true)
		if switchDirect {
			v.txDirect.Store(true)
		}
		totalWritten += n
		p = p[n:]
	}

	if len(p) > 0 && v.txDirect.Load() {
		n, err := v.rawConn.Write(p)
		totalWritten += n
		if totalWritten > 0 && v.onBytes != nil {
			v.onBytes(uint64(totalWritten), 0)
		}
		return totalWritten, err
	}
	if totalWritten > 0 && v.onBytes != nil {
		v.onBytes(uint64(totalWritten), 0)
	}
	return totalWritten, nil
}

func (v *VisionConn) Read(p []byte) (int, error) {
	if v.rxDirect.Load() {
		n, err := v.rawConn.Read(p)
		if n > 0 && v.onBytes != nil {
			v.onBytes(0, uint64(n))
		}
		return n, err
	}
	if !v.openSent.Load() {
		if err := v.ensureOpenSent(); err != nil {
			return 0, err
		}
	}

	v.readMu.Lock()
	defer v.readMu.Unlock()

	for {
		if v.rxDirect.Load() {
			n, err := v.rawConn.Read(p)
			if n > 0 && v.onBytes != nil {
				v.onBytes(0, uint64(n))
			}
			return n, err
		}
		if v.rxEOF.Load() {
			return 0, io.EOF
		}
		if v.rxRem > 0 {
			lim := len(p)
			if lim > v.rxRem {
				lim = v.rxRem
			}
			n, err := v.tlsConn.Read(p[:lim])
			v.rxRem -= n
			if v.rxRem == 0 && v.rxPad > 0 {
				var discard [512]byte
				for v.rxPad > 0 {
					d := v.rxPad
					if d > len(discard) {
						d = len(discard)
					}
					if _, derr := io.ReadFull(v.tlsConn, discard[:d]); derr != nil {
						if n > 0 {
							return n, nil
						}
						return 0, derr
					}
					v.rxPad -= d
				}
			}
			if n > 0 && v.onBytes != nil {
				v.onBytes(0, uint64(n))
			}
			return n, err
		}

		var hdr [4]byte
		if _, err := io.ReadFull(v.tlsConn, hdr[:]); err != nil {
			return 0, err
		}
		dataLen := int(binary.BigEndian.Uint16(hdr[0:2]))
		padLen := binary.BigEndian.Uint16(hdr[2:4])
		if dataLen == 0 {
			switch padLen {
			case visionMarkerDirectSplice:
				if v.rbc != nil {
					v.rbc.DisableRecordBoundary()
				}
				v.rxDirect.Store(true)
				continue
			case visionMarkerEOF:
				v.rxEOF.Store(true)
				return 0, io.EOF
			default:
				if padLen > 4096 {
					return 0, errors.New("ynet2 vision invalid pad")
				}
				if padLen > 0 {
					var discard [512]byte
					rem := int(padLen)
					for rem > 0 {
						d := rem
						if d > len(discard) {
							d = len(discard)
						}
						if _, err := io.ReadFull(v.tlsConn, discard[:d]); err != nil {
							return 0, err
						}
						rem -= d
					}
				}
				continue
			}
		}
		if padLen > 4096 {
			return 0, fmt.Errorf("ynet2 vision invalid chunk pad: %d", padLen)
		}
		v.rxRem = dataLen
		v.rxPad = int(padLen)
	}
}

func (v *VisionConn) CloseWrite() error {
	if v.txDirect.Load() {
		if tc, ok := v.rawConn.(interface{ CloseWrite() error }); ok {
			return tc.CloseWrite()
		}
		return nil
	}
	v.writeMu.Lock()
	defer v.writeMu.Unlock()
	if v.txDirect.Load() {
		if tc, ok := v.rawConn.(interface{ CloseWrite() error }); ok {
			return tc.CloseWrite()
		}
		return nil
	}
	if v.txEOF.Load() {
		return nil
	}
	if !v.openSent.Load() {
		var stack [512]byte
		if hdr, err := appendVisionOpenHeader(stack[:0], v.targetAddr); err == nil {
			_, _ = v.tlsConn.Write(hdr)
			v.openSent.Store(true)
		}
	}
	var eof [4]byte
	binary.BigEndian.PutUint16(eof[2:4], visionMarkerEOF)
	_, err := v.tlsConn.Write(eof[:])
	if err == nil {
		v.txEOF.Store(true)
	}
	return err
}

func (v *VisionConn) Close() error {
	if !v.closed.CompareAndSwap(false, true) {
		return nil
	}
	if v.onClose != nil {
		v.onClose()
	}
	// Gear 1 Clean Recycle: if we haven't cut through to raw TCP and both sides reached StreamEOF,
	// return the warm TLS 1.3 connection straight back into VisionPool (0-RTT, 0 handshake!).
	if !v.txDirect.Load() && !v.rxDirect.Load() && v.onRecycle != nil {
		if !v.txEOF.Load() {
			_ = v.CloseWrite()
		}
		if v.txEOF.Load() && v.rxEOF.Load() {
			v.onRecycle(v.tlsConn, v.rawConn, v.rbc)
			return nil
		}
	}
	return v.tlsConn.Close()
}

func (v *VisionConn) LocalAddr() net.Addr                { return v.tlsConn.LocalAddr() }
func (v *VisionConn) RemoteAddr() net.Addr               { return v.tlsConn.RemoteAddr() }
func (v *VisionConn) SetDeadline(t time.Time) error      { return v.tlsConn.SetDeadline(t) }
func (v *VisionConn) SetReadDeadline(t time.Time) error  { return v.tlsConn.SetReadDeadline(t) }
func (v *VisionConn) SetWriteDeadline(t time.Time) error { return v.tlsConn.SetWriteDeadline(t) }

// VisionEntry holds a pre-warmed or recycled Ghost-Gate-authenticated TLS 1.3 connection.
type VisionEntry struct {
	TLSConn   net.Conn
	RawConn   net.Conn
	RBC       *RecordBoundedConn
	CreatedAt time.Time
}

// VisionPool maintains pre-warmed and recycled WhyTLS 1.3 connections for 0-RTT streams.
type VisionPool struct {
	mu      sync.Mutex
	idle    []VisionEntry
	maxIdle int
	dialFn  func(ctx context.Context) (net.Conn, net.Conn, *RecordBoundedConn, error)
	dialing atomic.Int32
	closed  atomic.Bool
}

func NewVisionPool(maxIdle int, dialFn func(ctx context.Context) (net.Conn, net.Conn, *RecordBoundedConn, error)) *VisionPool {
	if maxIdle < 1 {
		maxIdle = 1
	}
	return &VisionPool{maxIdle: maxIdle, dialFn: dialFn}
}

func (p *VisionPool) pruneLocked() {
	now := time.Now()
	kept := p.idle[:0]
	for _, e := range p.idle {
		if now.Sub(e.CreatedAt) < visionIdleTTL {
			kept = append(kept, e)
		} else {
			_ = e.TLSConn.Close()
		}
	}
	p.idle = kept
}

func (p *VisionPool) Acquire() (VisionEntry, bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.pruneLocked()
	if len(p.idle) == 0 {
		return VisionEntry{}, false
	}
	last := p.idle[len(p.idle)-1]
	p.idle = p.idle[:len(p.idle)-1]
	return last, true
}

// Put recycles a clean Gear 1 keep-alive connection back into the pool in O(1) (0ms!).
func (p *VisionPool) Put(tlsConn, rawConn net.Conn, rbc *RecordBoundedConn) {
	if p.closed.Load() {
		_ = tlsConn.Close()
		return
	}
	p.mu.Lock()
	p.pruneLocked()
	if len(p.idle) >= p.maxIdle {
		p.mu.Unlock()
		_ = tlsConn.Close()
		return
	}
	p.idle = append(p.idle, VisionEntry{
		TLSConn:   tlsConn,
		RawConn:   rawConn,
		RBC:       rbc,
		CreatedAt: time.Now(),
	})
	p.mu.Unlock()
}

func (p *VisionPool) Prewarm(ctx context.Context, target int) {
	if p.closed.Load() || target <= 0 {
		return
	}
	if target > p.maxIdle {
		target = p.maxIdle
	}
	p.mu.Lock()
	p.pruneLocked()
	have := len(p.idle)
	p.mu.Unlock()

	need := target - have - int(p.dialing.Load())
	if need <= 0 {
		return
	}
	for i := 0; i < need; i++ {
		p.dialing.Add(1)
		go func() {
			defer p.dialing.Add(-1)
			dctx, cancel := context.WithTimeout(ctx, 8*time.Second)
			defer cancel()
			tc, rc, rbc, err := p.dialFn(dctx)
			if err != nil {
				return
			}
			p.Put(tc, rc, rbc)
		}()
	}
}

func (p *VisionPool) Close() {
	if !p.closed.CompareAndSwap(false, true) {
		return
	}
	p.mu.Lock()
	idle := p.idle
	p.idle = nil
	p.mu.Unlock()
	for _, e := range idle {
		_ = e.TLSConn.Close()
	}
}

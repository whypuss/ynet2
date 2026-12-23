package proto

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strconv"
)

const (
	AddrIPv4   byte = 0x01
	AddrDomain byte = 0x03
	AddrIPv6   byte = 0x04
)

// AppendAddr encodes host:port into dst in compact SOCKS-style binary format without extra allocations.
func AppendAddr(dst []byte, addr string) ([]byte, error) {
	if ap, err := netip.ParseAddrPort(addr); err == nil {
		ip := ap.Addr()
		if ip.Is4() {
			a4 := ip.As4()
			dst = append(dst, AddrIPv4, a4[0], a4[1], a4[2], a4[3])
		} else {
			a16 := ip.As16()
			dst = append(dst, AddrIPv6)
			dst = append(dst, a16[:]...)
		}
		return binary.BigEndian.AppendUint16(dst, ap.Port()), nil
	}
	host, portStr, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, fmt.Errorf("invalid addr %q: %w", addr, err)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 0 || port > 65535 {
		return nil, fmt.Errorf("invalid port in %q", addr)
	}
	if len(host) == 0 || len(host) > 255 {
		return nil, fmt.Errorf("invalid domain length in %q", addr)
	}
	dst = append(dst, AddrDomain, byte(len(host)))
	dst = append(dst, host...)
	return binary.BigEndian.AppendUint16(dst, uint16(port)), nil
}

// DecodeAddr decodes a binary address from b, returning (addrString, bytesConsumed, err).
func DecodeAddr(b []byte) (string, int, error) {
	if len(b) < 4 {
		return "", 0, errors.New("short address")
	}
	switch b[0] {
	case AddrIPv4:
		if len(b) < 7 {
			return "", 0, errors.New("short ipv4 address")
		}
		var a4 [4]byte
		copy(a4[:], b[1:5])
		port := binary.BigEndian.Uint16(b[5:7])
		return netip.AddrPortFrom(netip.AddrFrom4(a4), port).String(), 7, nil
	case AddrIPv6:
		if len(b) < 19 {
			return "", 0, errors.New("short ipv6 address")
		}
		var a16 [16]byte
		copy(a16[:], b[1:17])
		port := binary.BigEndian.Uint16(b[17:19])
		return netip.AddrPortFrom(netip.AddrFrom16(a16), port).String(), 19, nil
	case AddrDomain:
		dlen := int(b[1])
		need := 2 + dlen + 2
		if len(b) < need {
			return "", 0, errors.New("short domain address")
		}
		domain := string(b[2 : 2+dlen])
		port := binary.BigEndian.Uint16(b[2+dlen : need])
		return net.JoinHostPort(domain, strconv.Itoa(int(port))), need, nil
	default:
		return "", 0, fmt.Errorf("unknown address type: 0x%02x", b[0])
	}
}

// AppendUDPPacket packs [4B assocID][addr][payload] into dst with zero intermediate slices.
func AppendUDPPacket(dst []byte, assocID uint32, addr string, payload []byte) ([]byte, error) {
	dst = binary.BigEndian.AppendUint32(dst, assocID)
	var err error
	dst, err = AppendAddr(dst, addr)
	if err != nil {
		return nil, err
	}
	return append(dst, payload...), nil
}

func DecodeUDPPacket(b []byte) (assocID uint32, addr string, payload []byte, err error) {
	if len(b) < 8 {
		return 0, "", nil, errors.New("short udp packet")
	}
	assocID = binary.BigEndian.Uint32(b[0:4])
	var n int
	addr, n, err = DecodeAddr(b[4:])
	if err != nil {
		return 0, "", nil, err
	}
	return assocID, addr, b[4+n:], nil
}

// --- Native QUIC Stream 0-RTT Open/Ack Helpers ---

func WriteNativeOpenTCPWithData(w io.Writer, targetAddr string, padLen int, data []byte) error {
	var stack [1024]byte
	if padLen < 0 {
		padLen = 0
	}
	if padLen > 256 {
		padLen = 256
	}
	addrBuf, err := AppendAddr(stack[:0], targetAddr)
	if err != nil {
		return err
	}
	hdrLen := 6 + len(addrBuf) + padLen
	total := hdrLen + len(data)
	var buf []byte
	if total <= len(stack)-len(addrBuf) {
		buf = stack[len(addrBuf) : len(addrBuf)+total]
	} else {
		buf = make([]byte, total)
	}
	buf[0] = Version3
	buf[1] = OpNativeOpenTCP
	binary.BigEndian.PutUint16(buf[2:4], uint16(len(addrBuf)))
	copy(buf[4:4+len(addrBuf)], addrBuf)
	binary.BigEndian.PutUint16(buf[4+len(addrBuf):6+len(addrBuf)], uint16(padLen))
	// Zero-filled plaintext padding inside QUIC TLS 1.3 AEAD is cryptographically indistinguishable.
	clear(buf[6+len(addrBuf) : hdrLen])
	if len(data) > 0 {
		copy(buf[hdrLen:], data)
	}
	_, err = w.Write(buf)
	return err
}

func ReadNativeOpenTCP(r io.Reader) (string, error) {
	var hdr [4]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return "", err
	}
	if hdr[0] != Version3 || hdr[1] != OpNativeOpenTCP {
		return "", fmt.Errorf("invalid ynet2 native header: v=0x%02x op=0x%02x", hdr[0], hdr[1])
	}
	addrLen := int(binary.BigEndian.Uint16(hdr[2:4]))
	if addrLen < 6 || addrLen > 300 {
		return "", fmt.Errorf("invalid addr len: %d", addrLen)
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
		return "", fmt.Errorf("invalid pad len: %d", padLen)
	}
	if padLen > 0 {
		if _, err := io.ReadFull(r, stack[:padLen]); err != nil {
			return "", err
		}
	}
	return addr, nil
}

func WriteNativeOpenAckWithData(w io.Writer, dialErr error, padLen int, data []byte) error {
	if dialErr != nil {
		msg := dialErr.Error()
		if len(msg) > 256 {
			msg = msg[:256]
		}
		var stack [260]byte
		stack[0] = 1
		binary.BigEndian.PutUint16(stack[1:3], uint16(len(msg)))
		copy(stack[3:], msg)
		_, err := w.Write(stack[:3+len(msg)])
		return err
	}
	if padLen < 0 {
		padLen = 0
	}
	if padLen > 256 {
		padLen = 256
	}
	hdrLen := 3 + padLen
	total := hdrLen + len(data)
	var stack [1024]byte
	var buf []byte
	if total <= len(stack) {
		buf = stack[:total]
	} else {
		buf = make([]byte, total)
	}
	buf[0] = 0
	binary.BigEndian.PutUint16(buf[1:3], uint16(padLen))
	clear(buf[3:hdrLen])
	if len(data) > 0 {
		copy(buf[hdrLen:], data)
	}
	_, err := w.Write(buf)
	return err
}

func ReadNativeOpenAck(r io.Reader) error {
	var hdr [3]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return err
	}
	n := int(binary.BigEndian.Uint16(hdr[1:3]))
	if hdr[0] != 0 {
		if n > 512 {
			return errors.New("remote open failed")
		}
		var msg [512]byte
		if n > 0 {
			_, _ = io.ReadFull(r, msg[:n])
		}
		return errors.New(string(msg[:n]))
	}
	if n > 512 {
		return errors.New("invalid ack pad")
	}
	if n > 0 {
		var discard [512]byte
		if _, err := io.ReadFull(r, discard[:n]); err != nil {
			return err
		}
	}
	return nil
}

# YNet2 — Zero-Work Hybrid Proxy Protocol (`WhyNet v5.0` Plan B)

YNet2 is a clean-slate, first-principles redesign of the WhyNet hybrid proxy protocol built to eliminate every unnecessary CPU cycle, memory copy, heap allocation, and syscall:

- **Zero-Header In-Place AES-NI WhyUDP (`0B` wire overhead on 1-RTT)**:
  - Uses a 1-bit `ConnectionIDGenerator` (`cid[0] & 0x80 == 0`) + trailing 16B QUIC AEAD tag sampling via 1 hardware AES-128 block (`~22 ns/pkt`, `0 allocs/pkt`, full `1452B` MTU).
  - Long-Header (`Initial`/`Handshake`) packets use full-payload authenticated + anti-replay envelopes; unknown 1-RTT packets are 100% silently dropped (`StatelessResetKey: nil`, `DisableVersionNegotiationPackets: true`).
- **Two-Gear WhyTLS-Vision**:
  - **Gear 1 (Short-Flow Keep-Alive Pool)**: 4-byte framed chunks with `visionMarkerEOF` recycle warm TLS 1.3 connections back into `VisionPool` in 0-RTT (`25x–100x` higher CPS, `10,000x` fewer heap allocations).
  - **Gear 2 (True XTLS-Vision Inner-TLS 1.3 Direct Cut-Through)**: Zero-`reflect` `RecordBoundedConn` guarantees 0 leftover bytes in `crypto/tls`, cleanly unwrapping `*net.TCPConn` for Linux kernel `splice(2)` zero-copy.
- **86x Zero-Alloc Ghost Gate**: Precomputed SHA-256 HMAC `ipad`/`opad` midstate with spiral `delta = 0` first (`~120 ns`, `0 allocs`).
- **Zero Redundant `256 KiB` Legacy Mux / `128 KiB` `bufio.Reader` / `64 KiB` DNS UDP Buffers**: Built to run effortlessly even on 180 MiB NAT VPS and OpenWrt routers.

## One-Click Server Deployment (Linux)

```bash
curl -fsSL https://raw.githubusercontent.com/whypuss/ynet2/main/install.sh | sudo bash
```

Optional environment variables: `PORT=8443 MODE=hybrid UP_MBPS=0 MASQ=www.cloudflare.com:443`.

## Share URI Format

```text
ynet2://<token>@<host>:<port>/?mode=hybrid&pinSHA256=<hex>&sni=<sni>#name
```

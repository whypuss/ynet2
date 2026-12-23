package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"flag"
	"fmt"
	"log"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/whypuss/ynet2"
	"github.com/whypuss/ynet2/pkg/proto"
)

func main() {
	if len(os.Args) < 2 {
		usage()
		os.Exit(1)
	}
	switch os.Args[1] {
	case "server":
		runServer(os.Args[2:])
	case "client":
		runClient(os.Args[2:])
	case "keygen":
		b := make([]byte, 16)
		_, _ = rand.Read(b)
		fmt.Println(hex.EncodeToString(b))
	case "version":
		fmt.Printf("ynet2 v%s (Zero-Work Engine)\n", ynet2.Version)
	default:
		usage()
		os.Exit(1)
	}
}

func usage() {
	fmt.Println("YNet2 — Zero-Work Hybrid Proxy Engine")
	fmt.Println("Usage:")
	fmt.Println("  ynet2 server -listen :443 -token <secret> [-udp-listen :443] [-cert cert.pem -key key.pem] [-mode hybrid]")
	fmt.Println("  ynet2 client -uri 'ynet2://...' [-socks5 127.0.0.1:1080] [-http 127.0.0.1:8080]")
	fmt.Println("  ynet2 keygen")
	fmt.Println("  ynet2 version")
}

func runServer(args []string) {
	fs := flag.NewFlagSet("server", flag.ExitOnError)
	listen := fs.String("listen", ":443", "TCP/UDP listen address")
	udpListen := fs.String("udp-listen", "", "Optional separate UDP listen address")
	token := fs.String("token", "", "Shared auth token")
	cert := fs.String("cert", "", "TLS cert PEM path (optional; auto-generates ephemeral self-signed)")
	key := fs.String("key", "", "TLS key PEM path")
	sni := fs.String("sni", "", "Optional SNI")
	masq := fs.String("masquerade", "", "Optional TCP masquerade fallback target (e.g. www.cloudflare.com:443)")
	mode := fs.String("mode", "hybrid", "Default mode: hybrid|udp|tls")
	upMbps := fs.Uint("up-mbps", 0, "Optional Brutal pacing Mbps (0 = BBRv2)")
	_ = fs.Parse(args)

	if *token == "" {
		log.Fatal("server requires -token")
	}
	srv, err := ynet2.NewServer(&proto.ServerConfig{
		Listen:     *listen,
		UDPListen:  *udpListen,
		Token:      *token,
		Cert:       *cert,
		Key:        *key,
		SNI:        *sni,
		Masquerade: *masq,
		Mode:       proto.Mode(*mode),
		UpMbps:     uint32(*upMbps),
	}, log.Default())
	if err != nil {
		log.Fatalf("init server: %v", err)
	}
	if err := srv.Start(); err != nil {
		log.Fatalf("start server: %v", err)
	}
	log.Printf("[ynet2-server] pinSHA256=%s", srv.PinSHA256())

	sig := make(chan os.Signal, 1)
	signal.Notify(sig, syscall.SIGINT, syscall.SIGTERM)
	<-sig
	_ = srv.Close()
}

func runClient(args []string) {
	fs := flag.NewFlagSet("client", flag.ExitOnError)
	uri := fs.String("uri", "", "ynet2:// share URI")
	socks5 := fs.String("socks5", "127.0.0.1:1080", "Local SOCKS5 listen addr")
	httpAddr := fs.String("http", "", "Optional local HTTP proxy listen addr")
	_ = fs.Parse(args)

	if *uri == "" {
		log.Fatal("client requires -uri")
	}
	cfg, _, err := ynet2.ParseURI(*uri)
	if err != nil {
		log.Fatalf("parse uri: %v", err)
	}
	cfg.Socks5Addr = *socks5
	cfg.HTTPAddr = *httpAddr

	cli, err := ynet2.NewClient(cfg, log.Default())
	if err != nil {
		log.Fatalf("init client: %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := cli.Connect(ctx); err != nil {
		log.Fatalf("connect: %v", err)
	}
	if err := cli.StartProxies(); err != nil {
		log.Fatalf("start proxies: %v", err)
	}

	sig := make(chan os.Signal, 1)
	signal.Notify(sig, syscall.SIGINT, syscall.SIGTERM)
	<-sig
	_ = cli.Close()
}

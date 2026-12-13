package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"os/signal"
	"strings"
	"sync"
	"syscall"
	"time"

	lab "bebes.local/labtransport"
	"bebes.local/protocol/internal/gateway"
	"bebes.local/protocol/profile"
	"bebes.local/protocol/wire"
)

const handshakeTimeout = 12 * time.Second

var settings = wire.Settings{Address: [4]byte{10, 77, 0, 2}, Prefix: 30, MTU: 1400}
var serverAddress = [4]byte{10, 77, 0, 1}

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := run(ctx, os.Args[1:]); err != nil && !errors.Is(err, context.Canceled) && !errors.Is(err, flag.ErrHelp) {
		fmt.Fprintln(os.Stderr, "bebes:", err)
		os.Exit(1)
	}
}

func run(ctx context.Context, args []string) error {
	if len(args) == 0 {
		return errors.New("usage: bebes issue|revoke|probe|provision|server|client (use -h for options)")
	}
	fs := flag.NewFlagSet("bebes "+args[0], flag.ContinueOnError)
	path := fs.String("profile", "", "private profile file (required)")
	switch args[0] {
	case "issue", "revoke":
		directory := fs.String("users", "", "private gateway registry directory")
		proto := fs.String("transport", "tcp", "tcp or quic-pq")
		user := fs.String("user", "", "numeric user ID")
		endpoint := fs.String("endpoint", "", "public host:port for Android")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		if fs.NArg() != 0 {
			return errors.New("unexpected argument")
		}
		if *proto != "tcp" && *proto != "quic-pq" {
			return errors.New("unknown account transport")
		}
		return changeAccountMode(*directory, *user, *endpoint, *path, args[0] == "revoke", *proto == "quic-pq")
	case "provision":
		proto := fs.String("transport", "tcp", "tcp, h2-pq or quic-pq")
		endpoint := fs.String("endpoint", "", "public host:port (required)")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		if *endpoint == "" || *path == "" || fs.NArg() != 0 {
			return errors.New("provision requires -endpoint host:port and -profile NEW_FILE")
		}
		p, err := profile.New(*endpoint)
		if err != nil {
			return err
		}
		if *proto != "tcp" && *proto != "h2-pq" && *proto != "quic-pq" {
			return errors.New("unknown profile transport")
		}
		p.QUIC = *proto == "quic-pq"
		return saveProfile(*path, p)
	case "server":
		directory := fs.String("users", "", "private directory of independently issued accounts (TCP or QUIC)")
		pool := fs.String("pool", "10.77.0.0/24", "private IPv4 /24 for registered accounts")
		listen := fs.String("listen", ":8443", "listen address (UDP with quic-pq)")
		cert := fs.String("cert", "", "server certificate chain PEM")
		key := fs.String("key", "", "server private key PEM")
		transport := fs.String("transport", "", "tcp, h2-pq or quic-pq (default from profile)")
		tun := fs.String("tun", "bb0", "preconfigured Linux TUN")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		if *cert == "" || *key == "" || (*path == "") == (*directory == "") || fs.NArg() != 0 {
			return errors.New("server requires -cert, -key and exactly one of -profile or -users")
		}
		if *directory != "" && *transport != "" && *transport != "tcp" && *transport != "quic-pq" {
			return errors.New("registered accounts require tcp or quic-pq")
		}
		var p profile.Profile
		if *path != "" {
			var err error
			p, err = loadProfile(*path)
			if err != nil {
				return err
			}
		}
		if err := selectTransport(transport, p); err != nil {
			return err
		}
		pair, err := tls.LoadX509KeyPair(*cert, *key)
		if err != nil {
			return err
		}
		cfg := &tls.Config{Certificates: []tls.Certificate{pair}, MinVersion: tls.VersionTLS13}
		if *transport == "quic-pq" {
			pc, err := net.ListenPacket("udp", *listen)
			if err != nil {
				return err
			}
			ep, err := lab.NewEndpoint(pc, cfg)
			if err != nil {
				pc.Close()
				return err
			}
			defer ep.Close()
			if *directory != "" {
				return serveSharedQUIC(ctx, ep, *directory, *tun, *pool)
			}
			udpSettings := wire.Settings{Address: [4]byte{10, 203, 77, 2}, Prefix: 30, MTU: 1400}
			return ep.Serve(ctx, p.Token[:], func(ctx context.Context, c net.Conn) {
				servePacketsAt(ctx, c, *tun, [4]byte{10, 203, 77, 1}, udpSettings)
			})
		}
		if *transport != "tcp" && *transport != "h2-pq" {
			return errors.New("unknown server transport")
		}
		ln, err := net.Listen("tcp", *listen)
		if err != nil {
			return err
		}
		if *directory != "" {
			return serveShared(ctx, ln, cfg, *directory, *tun, *pool)
		}
		if *transport == "h2-pq" {
			return serveH2(ctx, ln, cfg, p.Token, func(ctx context.Context, conn net.Conn) { servePackets(ctx, conn, *tun) })
		}
		return serve(ctx, ln, cfg, p.Token, *tun)
	case "client", "probe":
		transport := fs.String("transport", "", "tcp, h2-pq or quic-pq (default from profile)")
		tun := fs.String("tun", "bb0", "preconfigured Linux TUN")
		ca := fs.String("ca", "", "optional private root certificate PEM")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		if *path == "" || fs.NArg() != 0 {
			return errors.New("client requires -profile")
		}
		p, err := loadProfile(*path)
		if err != nil {
			return err
		}
		if err := selectTransport(transport, p); err != nil {
			return err
		}
		host, _, err := net.SplitHostPort(p.Endpoint)
		if err != nil {
			return err
		}
		cfg := &tls.Config{ServerName: host, MinVersion: tls.VersionTLS13}
		if *ca != "" {
			b, err := os.ReadFile(*ca)
			if err != nil {
				return err
			}
			cfg.RootCAs = x509.NewCertPool()
			if !cfg.RootCAs.AppendCertsFromPEM(b) {
				return errors.New("invalid CA certificate file")
			}
		}
		if *transport == "quic-pq" {
			pc, err := net.ListenPacket("udp", ":0")
			if err != nil {
				return err
			}
			ep, err := lab.NewEndpoint(pc, nil)
			if err != nil {
				pc.Close()
				return err
			}
			defer ep.Close()
			conn, err := ep.Dial(ctx, p.Endpoint, cfg, p.Token[:])
			if err != nil {
				return err
			}
			defer conn.Close()
			conn.SetDeadline(time.Now().Add(handshakeTimeout))
			st, err := wire.ReadReady(conn)
			if err != nil {
				return err
			}
			log.Print("quic-pq admitted: QUIC v1, TLS 1.3, X25519MLKEM768, READY")
			if args[0] == "probe" {
				return checkLabEcho(conn)
			}
			return clientPackets(ctx, conn, st, *tun)
		}
		if args[0] == "probe" {
			if *transport != "tcp" {
				return errors.New("probe supports the Android TCP transport")
			}
			return probe(ctx, p, cfg)
		}
		switch *transport {
		case "tcp":
			return connect(ctx, p, cfg, *tun)
		case "h2-pq":
			return connectH2(ctx, p, cfg, func(conn net.Conn) error {
				_ = conn.SetDeadline(time.Now().Add(handshakeTimeout))
				s, err := wire.ReadReady(conn)
				if err != nil {
					return err
				}
				return clientPackets(ctx, conn, s, *tun)
			})
		default:
			return errors.New("unknown client transport")
		}
	default:
		return errors.New("usage: bebes issue|revoke|probe|provision|server|client")
	}
}

func saveProfile(path string, p profile.Profile) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return err
	}
	_, writeErr := io.WriteString(f, p.Link()+"\n")
	closeErr := f.Close()
	if err := errors.Join(writeErr, closeErr); err != nil {
		_ = os.Remove(path)
		return err
	}
	return nil
}

func loadProfile(path string) (profile.Profile, error) {
	var empty profile.Profile
	f, err := os.Open(path)
	if err != nil {
		return empty, err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return empty, err
	}
	if !st.Mode().IsRegular() || st.Mode().Perm()&0077 != 0 {
		return empty, errors.New("profile must be a private regular file (chmod 600)")
	}
	content, err := io.ReadAll(io.LimitReader(f, 4097))
	if err != nil {
		return empty, err
	}
	if len(content) > 4096 {
		return empty, errors.New("profile is too long")
	}
	p, err := profile.Parse(strings.TrimSpace(string(content)))
	if err != nil {
		return empty, errors.New("invalid profile link")
	}
	return p, nil
}

func serve(ctx context.Context, ln net.Listener, cfg *tls.Config, token [32]byte, name string) error {
	ctx, cancel := context.WithCancel(ctx)
	stopListener := context.AfterFunc(ctx, func() { _ = ln.Close() })
	pending := make(chan struct{}, 8)
	active := make(chan struct{}, 1)
	var workers sync.WaitGroup
	defer func() {
		cancel()
		_ = ln.Close()
		stopListener()
		workers.Wait()
	}()
	for {
		raw, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			return err
		}
		select {
		case pending <- struct{}{}:
		default:
			_ = raw.Close()
			continue
		}
		workers.Add(1)
		go func(raw net.Conn) {
			defer workers.Done()
			defer func() { <-pending }()
			defer raw.Close()
			stopPeer := context.AfterFunc(ctx, func() { _ = raw.Close() })
			defer stopPeer()
			_ = raw.SetDeadline(time.Now().Add(handshakeTimeout))
			conn := tls.Server(raw, cfg)
			if conn.HandshakeContext(ctx) != nil || wire.ReadHello(conn, token) != nil {
				return
			}
			select {
			case active <- struct{}{}:
				defer func() { <-active }()
			default:
				return
			}
			servePackets(ctx, conn, name)
		}(raw)
	}
}

func servePackets(ctx context.Context, conn net.Conn, name string) {
	servePacketsAt(ctx, conn, name, serverAddress, settings)
}
func servePacketsAt(ctx context.Context, conn net.Conn, name string, address [4]byte, settings wire.Settings) {
	tun, err := gateway.OpenTUN(name, address, int(settings.MTU))
	if err != nil {
		log.Print("gateway TUN: ", err)
		return
	}
	defer tun.Close()
	if err := wire.WriteReady(conn, settings); err != nil {
		return
	}
	_ = conn.SetDeadline(time.Time{})
	_ = gateway.Pump(ctx, conn, tun, settings, true)
}

func connect(ctx context.Context, p profile.Profile, cfg *tls.Config, name string) error {
	dial := tls.Dialer{Config: cfg, NetDialer: &net.Dialer{Timeout: handshakeTimeout}}
	raw, err := dial.DialContext(ctx, "tcp4", p.Endpoint)
	if err != nil {
		return err
	}
	defer raw.Close()
	stop := context.AfterFunc(ctx, func() { _ = raw.Close() })
	defer stop()
	_ = raw.SetDeadline(time.Now().Add(handshakeTimeout))
	s, err := wire.ClientHandshake(raw, p.Token)
	if err != nil {
		return err
	}
	return clientPackets(ctx, raw, s, name)
}

func clientPackets(ctx context.Context, raw net.Conn, s wire.Settings, name string) error {
	tun, err := gateway.OpenTUN(name, s.Address, int(s.MTU))
	if err != nil {
		return err
	}
	_ = raw.SetDeadline(time.Time{})
	return gateway.Pump(ctx, raw, tun, s, false)
}

func selectTransport(mode *string, p profile.Profile) error {
	if p.QUIC {
		if *mode != "" && *mode != "quic-pq" {
			return errors.New("QUIC profile cannot use another transport")
		}
		*mode = "quic-pq"
	} else if *mode == "" {
		*mode = "tcp"
	}
	return nil
}

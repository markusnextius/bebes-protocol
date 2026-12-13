// Package labtransport carries the Bebes record stream over authenticated QUIC v1.
package labtransport

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/tls"
	"errors"
	"golang.org/x/net/quic"
	"io"
	"net"
	"sync"
	"time"
)

const alpn = "bebes-lab/1"
const maxPayload = 2046
const block = 128
const timeout = 8 * time.Second

var denied = errors.New("lab session was not authenticated")

func config(base *tls.Config, server bool) *quic.Config {
	t := base.Clone()
	t.MinVersion = tls.VersionTLS13
	t.MaxVersion = tls.VersionTLS13
	t.CurvePreferences = []tls.CurveID{tls.X25519MLKEM768}
	t.NextProtos = []string{alpn}
	t.SessionTicketsDisabled = true
	return &quic.Config{TLSConfig: t, MaxBidiRemoteStreams: 1, MaxUniRemoteStreams: -1, RequireAddressValidation: server, MaxIdleTimeout: 30 * time.Second}
}

func proof(state tls.ConnectionState, token []byte) ([]byte, error) {
	if len(token) != 32 || state.CurveID != tls.X25519MLKEM768 || state.Version != tls.VersionTLS13 || state.NegotiatedProtocol != alpn {
		return nil, denied
	}
	key, err := state.ExportKeyingMaterial("EXPORTER-Bebes-lab-quic-v1", nil, 32)
	if err != nil {
		return nil, err
	}
	h := hmac.New(sha256.New, token)
	h.Write(key)
	return h.Sum(nil), nil
}

type Conn struct {
	stream                *quic.Stream
	conn                  *quic.Conn
	local, remote         net.Addr
	input                 []byte
	read, write           sync.Mutex
	limitMu               sync.Mutex
	readLimit, writeLimit time.Time
}

func (c *Conn) LocalAddr() net.Addr  { return c.local }
func (c *Conn) RemoteAddr() net.Addr { return c.remote }
func (c *Conn) Close() error         { c.conn.Abort(nil); return nil }
func (c *Conn) SetReadDeadline(t time.Time) error {
	c.limitMu.Lock()
	c.readLimit = t
	c.limitMu.Unlock()
	return nil
}
func (c *Conn) SetWriteDeadline(t time.Time) error {
	c.limitMu.Lock()
	c.writeLimit = t
	c.limitMu.Unlock()
	return nil
}
func (c *Conn) SetDeadline(t time.Time) error { c.SetReadDeadline(t); return c.SetWriteDeadline(t) }
func (c *Conn) limit(read bool) (context.Context, context.CancelFunc) {
	c.limitMu.Lock()
	t := c.writeLimit
	if read {
		t = c.readLimit
	}
	c.limitMu.Unlock()
	if t.IsZero() {
		return context.Background(), func() {}
	}
	return context.WithDeadline(context.Background(), t)
}
func padded(n int) int { return ((2 + n + block - 1) / block) * block }

func (c *Conn) Read(p []byte) (int, error) {
	c.read.Lock()
	defer c.read.Unlock()
	if len(p) == 0 {
		return 0, nil
	}
	if len(c.input) == 0 {
		ctx, cancel := c.limit(true)
		defer cancel()
		c.stream.SetReadContext(ctx)
		record, err := readRecord(c.stream)
		if err != nil {
			return 0, err
		}
		c.input = record
	}
	n := copy(p, c.input)
	c.input = c.input[n:]
	return n, nil
}
func (c *Conn) Write(p []byte) (int, error) {
	c.write.Lock()
	defer c.write.Unlock()
	ctx, cancel := c.limit(false)
	defer cancel()
	c.stream.SetWriteContext(ctx)
	var written int
	for len(p) > 0 {
		n := min(len(p), maxPayload)
		if err := writeRecord(c.stream, p[:n]); err != nil {
			return written, err
		}
		if err := c.stream.Flush(); err != nil {
			return written, err
		}
		written += n
		p = p[n:]
	}
	return written, nil
}

type Endpoint struct{ ep *quic.Endpoint }

func NewEndpoint(pc net.PacketConn, serverTLS *tls.Config) (*Endpoint, error) {
	var cfg *quic.Config
	if serverTLS != nil {
		cfg = config(serverTLS, true)
	}
	e, err := quic.NewEndpoint(pc, cfg)
	if err != nil {
		return nil, err
	}
	return &Endpoint{e}, nil
}
func (e *Endpoint) Close() {
	ctx, stop := context.WithCancel(context.Background())
	stop()
	e.ep.Close(ctx)
}
func (e *Endpoint) Dial(ctx context.Context, dst string, tlsConfig *tls.Config, token []byte) (*Conn, error) {
	return e.dial(ctx, dst, config(tlsConfig, false), token)
}

// DialMobile negotiates a shorter idle lifetime for the Android client, which
// sends CHECK every five seconds. A lost network cannot deliver a QUIC close,
// so the single-session gateway must release the old connection on its own.
func (e *Endpoint) DialMobile(ctx context.Context, dst string, tlsConfig *tls.Config, token []byte) (*Conn, error) {
	cfg := config(tlsConfig, false)
	cfg.MaxIdleTimeout = 10 * time.Second
	return e.dial(ctx, dst, cfg, token)
}

func (e *Endpoint) dial(ctx context.Context, dst string, cfg *quic.Config, token []byte) (*Conn, error) {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	c, err := e.ep.Dial(ctx, "udp", dst, cfg)
	if err != nil {
		return nil, err
	}
	success := false
	defer func() {
		if !success {
			c.Abort(nil)
		}
	}()
	state := c.ConnectionState()
	if len(state.VerifiedChains) == 0 {
		return nil, denied
	}
	mac, err := proof(state, token)
	if err != nil {
		return nil, err
	}
	s, err := c.NewStream(ctx)
	if err != nil {
		return nil, err
	}
	s.SetWriteContext(ctx)
	s.SetReadContext(ctx)
	if _, err = s.Write(mac); err != nil {
		return nil, err
	}
	if err = s.Flush(); err != nil {
		return nil, err
	}
	var ok [1]byte
	if _, err = io.ReadFull(s, ok[:]); err != nil || ok[0] != 1 {
		return nil, denied
	}
	r, _ := net.ResolveUDPAddr("udp", dst)
	success = true
	return &Conn{stream: s, conn: c, local: net.UDPAddrFromAddrPort(e.ep.LocalAddr()), remote: r}, nil
}

func (e *Endpoint) Serve(ctx context.Context, token []byte, run func(context.Context, net.Conn)) error {
	if len(token) != 32 {
		return denied
	}
	key := [32]byte(token)
	active := make(chan struct{}, 1)
	return e.ServeAccounts(ctx, func() [][32]byte { return [][32]byte{key} }, func(_ [32]byte) (func(context.Context, net.Conn), func()) {
		select {
		case active <- struct{}{}:
			return run, func() { <-active }
		default:
			return nil, nil
		}
	})
}

// ServeAccounts uses the same wire format as single-profile clients. The
// registry is bounded to one /24. Reserve a slot before acknowledging a proof.
// A successful reservation is released even when writing the ACK fails.
func (e *Endpoint) ServeAccounts(ctx context.Context, keys func() [][32]byte, reserve func([32]byte) (func(context.Context, net.Conn), func())) error {
	ctx, cancelAll := context.WithCancel(ctx)
	var group sync.WaitGroup
	workers := make(chan struct{}, 16)
	defer group.Wait()
	defer cancelAll()
	for {
		c, err := e.ep.Accept(ctx)
		if err != nil {
			return err
		}
		select {
		case workers <- struct{}{}:
		default:
			c.Abort(nil)
			continue
		}
		group.Add(1)
		go func() {
			defer group.Done()
			pending := true
			defer func() {
				if pending {
					<-workers
				}
			}()
			defer c.Abort(nil)
			stop := context.AfterFunc(ctx, func() { c.Abort(nil) })
			defer stop()
			h, cancel := context.WithTimeout(ctx, timeout)
			defer cancel()
			s, err := c.AcceptStream(h)
			if err != nil {
				return
			}
			s.SetReadContext(h)
			s.SetWriteContext(h)
			var received [32]byte
			if _, err = io.ReadFull(s, received[:]); err != nil {
				return
			}
			candidates := keys()
			if len(candidates) == 0 || len(candidates) > 253 {
				return
			}
			var id [32]byte
			matches := 0
			for _, token := range candidates {
				mac, err := proof(c.ConnectionState(), token[:])
				if err != nil {
					return
				}
				if hmac.Equal(mac, received[:]) {
					id = sha256.Sum256(token[:])
					matches++
				}
			}
			if matches != 1 {
				return
			}
			run, release := reserve(id)
			if run == nil {
				return
			}
			defer release()
			<-workers
			pending = false
			if _, err = s.Write([]byte{1}); err != nil {
				return
			}
			if s.Flush() != nil {
				return
			}
			run(ctx, &Conn{conn: c, stream: s, local: net.UDPAddrFromAddrPort(e.ep.LocalAddr()), remote: net.UDPAddrFromAddrPort(c.RemoteAddr())})
		}()
	}
}

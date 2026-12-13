package labtransport

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"io"
	"net"
	"testing"
	"time"
)

func TestLocalRoundTrip(t *testing.T) {
	if err := SelfCheck(); err != nil {
		t.Fatal(err)
	}
}
func TestPaddingBounds(t *testing.T) {
	for n := 1; n <= maxPayload; n++ {
		v := padded(n)
		if v%block != 0 || v < n+2 || v >= n+2+block {
			t.Fatal(n, v)
		}
	}
}
func TestRejectCredentialsAndIdentity(t *testing.T) {
	s, c, err := fixture()
	if err != nil {
		t.Fatal(err)
	}
	u, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	server, err := NewEndpoint(u, s)
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	var token [32]byte
	rand.Read(token[:])
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	go server.Serve(ctx, token[:], func(context.Context, net.Conn) { t.Error("invalid client authenticated") })
	for _, tc := range []string{"token", "hostname", "roots"} {
		t.Run(tc, func(t *testing.T) {
			cfg := c.Clone()
			key := token
			switch tc {
			case "token":
				key[0] ^= 1
			case "hostname":
				cfg.ServerName = "wrong.invalid"
			case "roots":
				cfg.RootCAs = x509.NewCertPool()
			}
			sock, e := net.ListenPacket("udp4", "127.0.0.1:0")
			if e != nil {
				t.Fatal(e)
			}
			client, e := NewEndpoint(sock, nil)
			if e != nil {
				t.Fatal(e)
			}
			defer client.Close()
			if _, e = client.Dial(ctx, u.LocalAddr().String(), cfg, key[:]); e == nil {
				t.Error("invalid session was accepted")
			}
		})
	}
	if _, err := proof(tls.ConnectionState{Version: tls.VersionTLS13, CurveID: tls.X25519, NegotiatedProtocol: alpn}, token[:]); err == nil {
		t.Fatal("classical result accepted")
	}
}

func TestProofReplayOnFreshConnection(t *testing.T) {
	serverTLS, clientTLS, err := fixture()
	if err != nil {
		t.Fatal(err)
	}
	sock, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	server, err := NewEndpoint(sock, serverTLS)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	var key [32]byte
	rand.Read(key[:])
	done := make(chan struct{})
	go func() {
		defer close(done)
		server.Serve(ctx, key[:], func(_ context.Context, c net.Conn) { io.Copy(c, c) })
	}()
	defer func() { cancel(); server.Close(); <-done }()
	var old []byte
	for _, mode := range []string{"valid", "replay", "fresh", "classical"} {
		func() {
			ps, e := net.ListenPacket("udp4", "127.0.0.1:0")
			if e != nil {
				t.Fatal(e)
			}
			ep, e := NewEndpoint(ps, nil)
			if e != nil {
				t.Fatal(e)
			}
			defer ep.Close()
			conf := config(clientTLS, false)
			if mode == "classical" {
				conf.TLSConfig.CurvePreferences = []tls.CurveID{tls.X25519}
			}
			c, e := ep.ep.Dial(ctx, "udp", sock.LocalAddr().String(), conf)
			if mode == "classical" {
				if e == nil {
					c.Abort(nil)
					t.Fatal("classical-only handshake succeeded")
				}
				return
			}
			if e != nil {
				t.Fatal(e)
			}
			defer c.Abort(nil)
			mac, e := proof(c.ConnectionState(), key[:])
			if e != nil {
				t.Fatal(e)
			}
			if mode == "valid" {
				old = mac
			}
			if mode == "replay" {
				if bytes.Equal(old, mac) {
					t.Fatal("binding did not change")
				}
				mac = old
			}
			st, e := c.NewStream(ctx)
			if e != nil {
				t.Fatal(e)
			}
			st.SetReadContext(ctx)
			st.SetWriteContext(ctx)
			if _, e = st.Write(mac); e != nil {
				t.Fatal(e)
			}
			if e = st.Flush(); e != nil {
				t.Fatal(e)
			}
			var b [1]byte
			_, e = io.ReadFull(st, b[:])
			if mode == "replay" {
				if e == nil && b[0] == 1 {
					t.Fatal("replayed binder accepted")
				}
				return
			}
			if e != nil || b[0] != 1 {
				t.Fatalf("%s: expected admission, got %v", mode, e)
			}
		}()
	}
}

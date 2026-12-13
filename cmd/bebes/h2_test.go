package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"bebes.local/protocol/profile"
)

func TestH2PQ(t *testing.T) {
	keys := httptest.NewTLSServer(nil)
	cert := keys.TLS.Certificates[0]
	ca := x509.NewCertPool()
	ca.AddCert(keys.Certificate())
	keys.Close()
	listen, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	p, err := profile.New(listen.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	cfg := &tls.Config{MinVersion: tls.VersionTLS13, RootCAs: ca, ServerName: "example.com"}
	server := &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{cert}}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	done := make(chan error, 1)
	go func() {
		done <- serveH2(ctx, listen, server, p.Token, func(_ context.Context, c net.Conn) { io.Copy(c, c) })
	}()
	defer func() { cancel(); <-done }()
	payload := bytes.Repeat([]byte("duplex tunnel"), 1024)
	err = connectH2(ctx, p, cfg, func(c net.Conn) error {
		c.SetDeadline(time.Now().Add(3 * time.Second))
		if _, err := c.Write(payload); err != nil {
			return err
		}
		got := make([]byte, len(payload))
		if _, err := io.ReadFull(c, got); err != nil {
			return err
		}
		if !bytes.Equal(got, payload) {
			return errors.New("HTTP/2 payload mismatch")
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	unexpected := func(net.Conn) error { t.Error("unauthorized session opened"); return nil }
	wrong := p
	wrong.Token[0] ^= 1
	if err := connectH2(ctx, wrong, cfg, unexpected); err == nil {
		t.Fatal("incorrect invitation accepted")
	}
	bad := cfg.Clone()
	bad.ServerName = "mismatch.invalid"
	var nameError x509.HostnameError
	if err := connectH2(ctx, p, bad, unexpected); !errors.As(err, &nameError) {
		t.Fatalf("expected certificate rejection, got %v", err)
	}
	// Use an independent HTTP client and three separate TLS sessions.
	var previous string
	for _, mode := range []string{"fresh", "replay", "classical"} {
		check := cfg.Clone()
		check.CurvePreferences = []tls.CurveID{tls.X25519MLKEM768}
		if mode == "classical" {
			check.CurvePreferences = []tls.CurveID{tls.X25519}
		}
		check.NextProtos = []string{"h2"}
		conn, err := tls.Dial("tcp4", p.Endpoint, check)
		if err != nil {
			t.Fatal(err)
		}
		state := conn.ConnectionState()
		token := previous
		if mode == "fresh" {
			token, err = h2Authorization(state, p.Token)
			if err != nil {
				t.Fatal(err)
			}
			previous = token
		}
		tr := &http.Transport{Protocols: h2Protocols(), DialTLSContext: func(context.Context, string, string) (net.Conn, error) { return conn, nil }}
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, "https://"+p.Endpoint+h2Path, nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Authorization", token)
		resp, err := tr.RoundTrip(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		tr.CloseIdleConnections()
		conn.Close()
		want := http.StatusNotFound
		if mode == "fresh" {
			want = http.StatusOK
		}
		if resp.StatusCode != want {
			t.Fatalf("%s got %d, want %d", mode, resp.StatusCode, want)
		}
		if mode == "classical" {
			if state.CurveID != tls.X25519 {
				t.Fatal("expected classical exchange")
			}
			if _, err := h2Authorization(state, p.Token); err == nil {
				t.Fatal("classical exchange accepted")
			}
		}
	}
}

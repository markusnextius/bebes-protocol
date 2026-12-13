package labtransport

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"io"
	"net"
	"sync"
	"testing"
	"time"
)

// Exercise the actual TLS 1.3 QUIC handshake, including rejection of a second
// session on the same credential, while other accounts remain operational.
func TestConcurrentAccounts(t *testing.T) {
	srv, cli, err := fixture()
	if err != nil {
		t.Fatal(err)
	}
	endpoint := func(server bool) (*Endpoint, string) {
		pc, e := net.ListenPacket("udp4", "127.0.0.1:0")
		if e != nil {
			t.Fatal(e)
		}
		conf := srv
		if !server {
			conf = nil
		}
		ep, e := NewEndpoint(pc, conf)
		if e != nil {
			t.Fatal(e)
		}
		t.Cleanup(func() { ep.Close() })
		return ep, pc.LocalAddr().String()
	}
	server, addr := endpoint(true)
	ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
	defer cancel()
	keys := make([][32]byte, 12)
	for i := range keys {
		rand.Read(keys[i][:])
	}
	var live sync.Map
	done := make(chan error, 1)
	go func() {
		done <- server.ServeAccounts(ctx, func() [][32]byte { return keys }, func(key [32]byte) (func(context.Context, net.Conn), func()) {
			if _, taken := live.LoadOrStore(key, true); taken {
				return nil, nil
			}
			return func(ctx context.Context, c net.Conn) { io.Copy(c, c) }, func() { live.Delete(key) }
		})
	}()
	dial := func(key [32]byte) (net.Conn, error) {
		c, _ := endpoint(false)
		return c.Dial(ctx, addr, cli, key[:])
	}
	var sessions []net.Conn
	for i, k := range keys {
		c, e := dial(k)
		if e != nil {
			t.Fatalf("session %d: %v", i, e)
		}
		sessions = append(sessions, c)
		defer c.Close()
	}
	if c, e := dial(keys[0]); e == nil {
		c.Close()
		t.Fatal("duplicate accepted")
	}
	if c, e := dial(sha256.Sum256(keys[1][:])); e == nil {
		c.Close()
		t.Fatal("unknown credential accepted")
	}
	for i, c := range sessions {
		c.SetDeadline(time.Now().Add(2 * time.Second))
		if _, e := c.Write([]byte{byte(i)}); e != nil {
			t.Fatal(e)
		}
		var b [1]byte
		if _, e := io.ReadFull(c, b[:]); e != nil || int(b[0]) != i {
			t.Fatalf("misrouted packet %d: %v", i, e)
		}
	}
	cancel()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("server did not stop")
	}
}

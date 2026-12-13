package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"bebes.local/protocol/profile"
	"bebes.local/protocol/wire"
)

func TestIssuerRetriesAndRevokes(t *testing.T) {
	dir := t.TempDir()
	registry := filepath.Join(dir, "registry")
	output := filepath.Join(dir, "a.txt")
	const endpoint = "vpn.example:8443"
	issue := func(id, out string) error {
		return run(context.Background(), []string{"issue", "-users", registry, "-user", id, "-endpoint", endpoint, "-profile", out})
	}
	errs := make(chan error, 6)
	for i := 0; i < 6; i++ {
		go func() { errs <- issue("1001", output) }()
	}
	for i := 0; i < 6; i++ {
		if err := <-errs; err != nil {
			t.Fatal(err)
		}
	}
	if err := issue("1002", output); err == nil {
		t.Fatal("another user's output was accepted")
	}
	b := filepath.Join(dir, "b.txt")
	if err := issue("1002", b); err != nil {
		t.Fatal(err)
	}
	a, _ := loadProfile(output)
	p, _ := loadProfile(b)
	if a.Token == p.Token {
		t.Fatal("duplicate credentials")
	}
	if err := run(context.Background(), []string{"revoke", "-users", registry, "-user", "1001"}); err != nil {
		t.Fatal(err)
	}
	r, err := loadAccounts(registry)
	if err != nil || len(r.credentials()) != 1 || r[0].Link != "" {
		t.Fatal("revocation failed", err)
	}
	if err := issue("1001", output); err == nil {
		t.Fatal("stale export was replaced")
	}
	fresh := filepath.Join(dir, "new.txt")
	if err := issue("1001", fresh); err != nil {
		t.Fatal(err)
	}
	renewed, _ := loadProfile(fresh)
	if renewed.Token == a.Token {
		t.Fatal("revoked key was reactivated")
	}
	if err := os.Chmod(filepath.Join(registry, "users.json"), 0644); err != nil {
		t.Fatal(err)
	}
	if _, err = loadAccounts(registry); err == nil {
		t.Fatal("insecure registry accepted")
	}
}

func TestSharedGatewayTwoUsers(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	publicKey, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	spec := &x509.Certificate{SerialNumber: big.NewInt(5), DNSNames: []string{"vpn.example"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, KeyUsage: x509.KeyUsageDigitalSignature}
	der, err := x509.CreateCertificate(rand.Reader, spec, spec, publicKey, privateKey)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(leaf)
	cfg := &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: privateKey}}}
	device, host := net.Pipe()
	defer host.Close()
	defer device.Close()
	_ = host.SetDeadline(time.Now().Add(6 * time.Second))
	h := newShared(device, [4]byte{10, 77, 0, 0})
	go h.readPackets()
	a, _ := profile.New("vpn.example:8443")
	b, _ := profile.New("vpn.example:8443")
	rows := roster{{User: "1001", Slot: 2, Link: a.Link()}, {User: "1002", Slot: 3, Link: b.Link()}}
	h.apply(rows.credentials())
	dial := func(p profile.Profile) (net.Conn, wire.Settings, error) {
		cli, srv := net.Pipe()
		go h.session(ctx, srv, cfg, func() {})
		_ = cli.SetDeadline(time.Now().Add(4 * time.Second))
		client := tls.Client(cli, &tls.Config{RootCAs: roots, ServerName: "vpn.example", MinVersion: tls.VersionTLS13})
		s, err := wire.ClientHandshake(client, p.Token)
		if err != nil {
			cli.Close()
		}
		t.Cleanup(func() { cli.Close() })
		return client, s, err
	}
	ac, as, err := dial(a)
	if err != nil {
		t.Fatal(err)
	}
	bc, bs, err := dial(b)
	if err != nil {
		t.Fatal(err)
	}
	if as.Address == bs.Address || as.Address[3] != 2 || bs.Address[3] != 3 {
		t.Fatal("address assignment")
	}
	if _, _, err := dial(a); err == nil {
		t.Fatal("duplicate session admitted")
	}
	packet := func(src, dst [4]byte, tag byte) []byte {
		data := make([]byte, 24)
		data[0] = 0x45
		data[3] = 24
		data[8] = 64
		data[9] = 17
		copy(data[12:16], src[:])
		copy(data[16:20], dst[:])
		data[20] = tag
		return data
	}
	internet := [4]byte{203, 0, 113, 7}
	// A packet for the other VPN user cannot enter the shared Linux interface.
	if err := wire.WriteFrame(ac, wire.IP, packet(as.Address, bs.Address, 1)); err != nil {
		t.Fatal(err)
	}
	up := packet(as.Address, internet, 2)
	if err := wire.WriteFrame(ac, wire.IP, up); err != nil {
		t.Fatal(err)
	}
	raw := make([]byte, 1500)
	n, err := host.Read(raw)
	if err != nil || !bytes.Equal(raw[:n], up) {
		t.Fatal("outbound isolation", err)
	}
	receive := func(c net.Conn, expected byte, payload []byte) {
		t.Helper()
		k, data, err := wire.ReadFrame(c)
		if err != nil || k != expected || !bytes.Equal(data, payload) {
			t.Fatal("unexpected client frame", err)
		}
	}
	for _, v := range []struct {
		c    net.Conn
		addr [4]byte
	}{{bc, bs.Address}, {ac, as.Address}} {
		down := packet(internet, v.addr, 3)
		if _, err := host.Write(down); err != nil {
			t.Fatal(err)
		}
		receive(v.c, wire.IP, down)
	}
	rows[0].Link = ""
	h.apply(rows.credentials())
	_, _, err = wire.ReadFrame(ac)
	if err == nil {
		t.Fatal("revoked active session retained")
	}
	if _, _, err := dial(a); err == nil {
		t.Fatal("revoked account reconnected")
	}
	nonce := make([]byte, 16)
	if err := wire.WriteFrame(bc, wire.Check, nonce); err != nil {
		t.Fatal(err)
	}
	receive(bc, wire.Ack, nonce)
}

func TestQUICRegistrySeparation(t *testing.T) {
	dir := t.TempDir()
	users := dir + "/issued"
	for i, id := range []string{"1001", "1002", "1003"} {
		if err := changeAccountMode(users, id, "gateway.example:443", dir+"/"+id, false, i != 2); err != nil {
			t.Fatal(err)
		}
	}
	a, err := loadAccounts(users)
	if err != nil {
		t.Fatal(err)
	}
	if len(a.credentials()) != 1 {
		t.Fatal("cross-transport credentials")
	}
	q := &quicRegistry{hub: newShared(nil, [4]byte{10, 77, 0, 0})}
	q.reload(a)
	keys := q.keys()
	if len(keys) != 2 {
		t.Fatal("unexpected grants")
	}
	first, p, ok := q.hub.attach(context.Background(), sha256.Sum256(keys[0][:]))
	if !ok {
		t.Fatal("missing first")
	}
	defer p.Close()
	second, r, ok := q.hub.attach(context.Background(), sha256.Sum256(keys[1][:]))
	if !ok {
		t.Fatal("missing second")
	}
	defer r.Close()
	if err := changeAccountMode(users, a[0].User, "", "", true, true); err != nil {
		t.Fatal(err)
	}
	a, err = loadAccounts(users)
	if err != nil {
		t.Fatal(err)
	}
	q.reload(a)
	if first.Err() == nil || second.Err() != nil || len(q.keys()) != 1 {
		t.Fatal("revocation not isolated")
	}
	q.reload(nil)
	if second.Err() == nil {
		t.Fatal("stale authorization")
	}
}

package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"time"

	"bebes.local/protocol/profile"
	"bebes.local/protocol/wire"
)

// Verify the same TLS/HELLO/READY exchange used by Android, without needing a local TUN.
func probe(ctx context.Context, p profile.Profile, cfg *tls.Config) error {
	ctx, cancel := context.WithTimeout(ctx, handshakeTimeout)
	defer cancel()
	dial := tls.Dialer{Config: cfg}
	conn, err := dial.DialContext(ctx, "tcp4", p.Endpoint)
	if err != nil {
		return err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(handshakeTimeout))
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	defer stop()
	s, err := wire.ClientHandshake(conn, p.Token)
	if err != nil {
		return err
	}
	var nonce [16]byte
	if _, err = rand.Read(nonce[:]); err != nil {
		return err
	}
	if err = wire.WriteFrame(conn, wire.Check, nonce[:]); err != nil {
		return err
	}
	kind, body, err := wire.ReadFrame(conn)
	if err != nil {
		return err
	}
	if kind != wire.Ack || !bytes.Equal(body, nonce[:]) {
		return errors.New("invalid gateway acknowledgement")
	}
	fmt.Printf("Bebes/1 TLS, user authentication and CHECK/ACK verified; client address %s/%d\n", net.IP(s.Address[:]), s.Prefix)
	return wire.WriteFrame(conn, wire.Close, nil)
}

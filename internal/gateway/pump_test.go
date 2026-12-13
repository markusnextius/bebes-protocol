package gateway

import (
	"bytes"
	"context"
	"encoding/binary"
	"io"
	"net"
	"testing"
	"time"

	"bebes.local/protocol/wire"
)

func ipPacket(src, dst [4]byte) []byte {
	b := make([]byte, 24)
	b[0], b[8], b[9] = 0x45, 64, 17
	binary.BigEndian.PutUint16(b[2:4], uint16(len(b)))
	copy(b[12:16], src[:])
	copy(b[16:20], dst[:])
	copy(b[20:], "test")
	return b
}

func TestPump(t *testing.T) {
	client := [4]byte{10, 77, 0, 2}
	server := [4]byte{10, 77, 0, 1}
	for _, tc := range []struct {
		name     string
		server   bool
		up, down []byte
	}{
		{"server", true, ipPacket(client, server), ipPacket(server, client)},
		{"client", false, ipPacket(server, client), ipPacket(client, server)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := wire.Settings{Address: client, Prefix: 30, MTU: 1400}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			netSide, conn := net.Pipe()
			devSide, tun := net.Pipe()
			defer netSide.Close()
			defer devSide.Close()
			until := time.Now().Add(3 * time.Second)
			_ = netSide.SetDeadline(until)
			_ = devSide.SetDeadline(until)
			done := make(chan error, 1)
			go func() { done <- Pump(ctx, conn, tun, s, tc.server) }()
			if err := wire.WriteFrame(netSide, wire.IP, tc.up); err != nil {
				t.Fatal(err)
			}
			got := make([]byte, len(tc.up))
			if _, err := io.ReadFull(devSide, got); err != nil || !bytes.Equal(got, tc.up) {
				t.Fatalf("network → TUN: %x, %v", got, err)
			}
			if _, err := devSide.Write(tc.down); err != nil {
				t.Fatal(err)
			}
			kind, got, err := wire.ReadFrame(netSide)
			if err != nil || kind != wire.IP || !bytes.Equal(got, tc.down) {
				t.Fatalf("TUN → network: %x, %v", got, err)
			}
			challenge := []byte("0123456789abcdef")
			if err := wire.WriteFrame(netSide, wire.Check, challenge); err != nil {
				t.Fatal(err)
			}
			kind, got, err = wire.ReadFrame(netSide)
			if kind != wire.Ack || err != nil || !bytes.Equal(challenge, got) {
				t.Fatalf("check reply: %x, %v", got, err)
			}
			unassigned := [4]byte{10, 77, 0, 99}
			if err := wire.WriteFrame(netSide, wire.IP, ipPacket(unassigned, unassigned)); err != nil {
				t.Fatal(err)
			}
			select {
			case err := <-done:
				if err == nil {
					t.Fatal("accepted unassigned peer address")
				}
			case <-time.After(3 * time.Second):
				t.Fatal("TUN read did not stop after peer rejection")
			}
		})
	}
}

func TestPumpCancellation(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	stream, remote := net.Pipe()
	device, stack := net.Pipe()
	defer remote.Close()
	defer stack.Close()
	done := make(chan error, 1)
	go func() { done <- Pump(ctx, stream, device, wire.Settings{MTU: 1400}, true) }()
	cancel()
	select {
	case err := <-done:
		if err != context.Canceled {
			t.Fatalf("expected cancellation, got %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("packet pumps remained blocked on cancellation")
	}
}

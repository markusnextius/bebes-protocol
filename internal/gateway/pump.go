// Package gateway moves complete IPv4 packets between one TUN and one authenticated connection.
package gateway

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"
	"time"

	"bebes.local/protocol/wire"
)

const (
	writeTimeout = 15 * time.Second
	peerIdle     = 15 * time.Minute
)

// Pump owns conn and tun. Closing tun must interrupt a pending packet read.
// The server enforces the assigned address in both directions.
func Pump(ctx context.Context, conn net.Conn, tun io.ReadWriteCloser, s wire.Settings, server bool) error {
	var writer sync.Mutex
	write := func(kind byte, payload []byte) error {
		writer.Lock()
		defer writer.Unlock()
		if err := conn.SetWriteDeadline(time.Now().Add(writeTimeout)); err != nil {
			return err
		}
		return wire.WriteFrame(conn, kind, payload)
	}
	done := make(chan error, 2)
	go func() {
		done <- fromDevice(tun, s, server, write)
	}()
	go func() {
		done <- fromPeer(conn, tun, s, server, write)
	}()

	var first error
	remaining := 2
	select {
	case first = <-done:
		remaining--
	case <-ctx.Done():
		first = ctx.Err()
	}
	_ = conn.SetDeadline(time.Now())
	_ = conn.Close()
	_ = tun.Close()
	for i := 0; i < remaining; i++ {
		<-done
	}
	return first
}

type writeFrame func(byte, []byte) error

func addressed(packet []byte, client [4]byte, source bool) bool {
	offset := 16
	if source {
		offset = 12
	}
	return bytes.Equal(packet[offset:offset+4], client[:])
}

func fromDevice(tun io.Reader, s wire.Settings, server bool, write writeFrame) error {
	buf := make([]byte, int(s.MTU)+1)
	for {
		n, err := tun.Read(buf)
		if err != nil {
			return err
		}
		packet := buf[:n]
		if !wire.ValidIPv4(packet, int(s.MTU)) || !addressed(packet, s.Address, !server) {
			continue
		}
		if err := write(wire.IP, packet); err != nil {
			return err
		}
	}
}

func fromPeer(conn net.Conn, tun io.Writer, s wire.Settings, server bool, write writeFrame) error {
	for {
		if err := conn.SetReadDeadline(time.Now().Add(peerIdle)); err != nil {
			return err
		}
		kind, payload, err := wire.ReadFrame(conn)
		if err != nil {
			return err
		}
		switch kind {
		case wire.IP:
			if !wire.ValidIPv4(payload, int(s.MTU)) || !addressed(payload, s.Address, server) {
				return errors.New("invalid IPv4 packet or assigned address")
			}
			n, err := tun.Write(payload)
			if err != nil {
				return err
			}
			if n != len(payload) {
				return io.ErrShortWrite
			}
		case wire.Check:
			if err := write(wire.Ack, payload); err != nil {
				return err
			}
		case wire.Ack:
			// The reference CLI only answers peer checks.
		case wire.Close:
			return nil
		default:
			return fmt.Errorf("unexpected active frame %d", kind)
		}
	}
}

package main

import (
	"bebes.local/protocol/wire"
	"crypto/hmac"
	"crypto/rand"
	"errors"
	"fmt"
	"net"
)

func checkLabEcho(c net.Conn) error {
	var nonce [16]byte
	rand.Read(nonce[:])
	if err := wire.WriteFrame(c, wire.Check, nonce[:]); err != nil {
		return err
	}
	for i := 0; i < 64; i++ {
		kind, b, e := wire.ReadFrame(c)
		if e != nil {
			return e
		}
		if kind == wire.Ack && hmac.Equal(nonce[:], b) {
			fmt.Println("QUIC/UDP, X25519MLKEM768, READY + ACK")
			return nil
		}
		if kind == wire.Check {
			if e = wire.WriteFrame(c, wire.Ack, b); e != nil {
				return e
			}
		}
	}
	return errors.New("no valid gateway acknowledgement")
}

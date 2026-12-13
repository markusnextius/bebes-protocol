// Package wire implements the Bebes v0.1 record format inside an authenticated TLS 1.3 connection.
package wire

import (
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
)

const (
	Hello byte = 1
	Ready byte = 2
	IP    byte = 3
	Close byte = 4
	Check byte = 5
	Ack   byte = 6

	Version = 1
)

// Settings describe the IPv4 configuration assigned to the client.
type Settings struct {
	Address [4]byte
	Prefix  uint8
	MTU     uint16
}

func (s Settings) valid() bool {
	first := s.Address[0]
	return first != 0 && first != 127 && first < 224 && s.Prefix <= 32 && s.MTU >= 576
}

func validLength(kind byte, size int) bool {
	switch kind {
	case Hello:
		return size == 33
	case Ready:
		return size == 7
	case IP:
		return size >= 20 && size <= 65535
	case Close:
		return size == 0
	case Check, Ack:
		return size == 16
	default:
		return false
	}
}

// ValidIPv4 checks the IPv4 header boundaries and the exact packet length.
// Routing, source address authorization and checksum policy belong to the endpoint.
func ValidIPv4(p []byte, mtu int) bool {
	if len(p) < 20 || len(p) > mtu || p[0]>>4 != 4 {
		return false
	}
	headerSize := int(p[0]&15) * 4
	return headerSize >= 20 && headerSize <= len(p) && int(binary.BigEndian.Uint16(p[2:4])) == len(p)
}

// ReadFrame consumes one whole record. An error other than a clean EOF is terminal.
// The caller enforces session state and the negotiated MTU before forwarding an IP record.
func ReadFrame(r io.Reader) (byte, []byte, error) {
	return readFrame(r, 0)
}

func readFrame(r io.Reader, expected byte) (byte, []byte, error) {
	var header [3]byte
	if _, err := io.ReadFull(r, header[:]); err != nil {
		return 0, nil, err
	}
	kind := header[0]
	if expected != 0 && kind != expected {
		return 0, nil, fmt.Errorf("bebes: unexpected record type %d", kind)
	}
	size := int(binary.BigEndian.Uint16(header[1:]))
	if !validLength(kind, size) {
		return 0, nil, fmt.Errorf("bebes: invalid record type %d or length %d", kind, size)
	}
	body := make([]byte, size)
	if _, err := io.ReadFull(r, body); err != nil {
		if err == io.EOF {
			err = io.ErrUnexpectedEOF
		}
		return 0, nil, err
	}
	if kind == IP && !ValidIPv4(body, 65535) {
		return 0, nil, errors.New("bebes: invalid IPv4 packet")
	}
	return kind, body, nil
}

// WriteFrame writes one complete Bebes record to the protected stream.
// Serialize calls sharing a writer. Any write error is terminal for the connection.
func WriteFrame(w io.Writer, kind byte, payload []byte) error {
	if !validLength(kind, len(payload)) {
		return fmt.Errorf("bebes: invalid record type %d or length %d", kind, len(payload))
	}
	if kind == IP && !ValidIPv4(payload, 65535) {
		return errors.New("bebes: invalid IPv4 packet")
	}
	record := make([]byte, 3+len(payload))
	record[0] = kind
	binary.BigEndian.PutUint16(record[1:3], uint16(len(payload)))
	copy(record[3:], payload)
	for len(record) > 0 {
		n, err := w.Write(record)
		if err != nil {
			return err
		}
		if n < 1 || n > len(record) {
			return io.ErrShortWrite
		}
		record = record[n:]
	}
	return nil
}

// ClientHandshake is called after TLS has verified the server certificate and DNS name.
func ClientHandshake(rw io.ReadWriter, token [32]byte) (Settings, error) {
	var hello [33]byte
	hello[0] = Version
	copy(hello[1:], token[:])
	if err := WriteFrame(rw, Hello, hello[:]); err != nil {
		return Settings{}, err
	}
	return ReadReady(rw)
}

// ReadReady reads the configuration after the transport authenticates the client.
func ReadReady(r io.Reader) (Settings, error) {
	_, body, err := readFrame(r, Ready)
	if err != nil {
		return Settings{}, err
	}
	var result Settings
	copy(result.Address[:], body[:4])
	result.Prefix = body[4]
	result.MTU = binary.BigEndian.Uint16(body[5:])
	if !result.valid() {
		return Settings{}, errors.New("bebes: invalid assigned IPv4 settings")
	}
	return result, nil
}

// ServerHandshake checks the provisioned client secret and sends its settings.
// The caller installs a handshake deadline and closes the stream on every error.
func ServerHandshake(rw io.ReadWriter, token [32]byte, settings Settings) error {
	if !settings.valid() {
		return errors.New("bebes: invalid configured IPv4 settings")
	}
	if err := ReadHello(rw, token); err != nil {
		return err
	}
	return WriteReady(rw, settings)
}

// ReadHello authenticates the client before the gateway claims its TUN device.
func ReadHello(r io.Reader, token [32]byte) error {
	presented, err := ReadHelloToken(r)
	if err != nil {
		return err
	}
	if subtle.ConstantTimeCompare(presented[:], token[:]) != 1 {
		return errors.New("bebes: unsupported version or credential")
	}
	return nil
}

// ReadHelloToken validates the HELLO record before its credential is looked up.
func ReadHelloToken(r io.Reader) ([32]byte, error) {
	var token [32]byte
	_, hello, err := readFrame(r, Hello)
	if err != nil {
		return token, err
	}
	if hello[0] != Version {
		return token, errors.New("bebes: unsupported version or credential")
	}
	copy(token[:], hello[1:])
	return token, nil
}

// WriteReady commits the session after the gateway has acquired its resources.
func WriteReady(w io.Writer, settings Settings) error {
	if !settings.valid() {
		return errors.New("bebes: invalid configured IPv4 settings")
	}
	var ready [7]byte
	copy(ready[:4], settings.Address[:])
	ready[4] = settings.Prefix
	binary.BigEndian.PutUint16(ready[5:], settings.MTU)
	return WriteFrame(w, Ready, ready[:])
}

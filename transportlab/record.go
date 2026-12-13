package labtransport

import (
	"encoding/binary"
	"errors"
	"io"
	"net"
	"sync"
)

func readRecord(r io.Reader) ([]byte, error) {
	var header [2]byte
	if _, err := io.ReadFull(r, header[:]); err != nil {
		return nil, err
	}
	n := int(binary.BigEndian.Uint16(header[:]))
	if n == 0 || n > maxPayload {
		return nil, errors.New("invalid padded block")
	}
	body := make([]byte, padded(n)-len(header))
	if _, err := io.ReadFull(r, body); err != nil {
		return nil, err
	}
	return body[:n], nil
}

// Callers split their writes at maxPayload and never emit empty records.
func writeRecord(w io.Writer, payload []byte) error {
	record := make([]byte, padded(len(payload)))
	binary.BigEndian.PutUint16(record, uint16(len(payload)))
	copy(record[2:], payload)
	n, err := w.Write(record)
	if err == nil && n != len(record) {
		return io.ErrShortWrite
	}
	return err
}

type paddedConn struct {
	net.Conn
	read, write sync.Mutex
	pending     []byte
}

// WithPadding frames a byte stream inside the outer encrypted HTTPS connection.
func WithPadding(conn net.Conn) net.Conn { return &paddedConn{Conn: conn} }

func (c *paddedConn) Read(p []byte) (int, error) {
	c.read.Lock()
	defer c.read.Unlock()
	if len(p) == 0 {
		return 0, nil
	}
	if len(c.pending) == 0 {
		data, err := readRecord(c.Conn)
		if err != nil {
			return 0, err
		}
		c.pending = data
	}
	n := copy(p, c.pending)
	c.pending = c.pending[n:]
	return n, nil
}

func (c *paddedConn) Write(p []byte) (int, error) {
	c.write.Lock()
	defer c.write.Unlock()
	written := 0
	for len(p) > 0 {
		n := min(len(p), maxPayload)
		if err := writeRecord(c.Conn, p[:n]); err != nil {
			return written, err
		}
		written += n
		p = p[n:]
	}
	return written, nil
}

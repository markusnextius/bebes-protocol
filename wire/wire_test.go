package wire

import (
	"bytes"
	"encoding/hex"
	"errors"
	"io"
	"strings"
	"testing"
	"testing/iotest"
)

type exchange struct {
	io.Reader
	io.Writer
}

var sampleSettings = Settings{Address: [4]byte{10, 77, 0, 2}, Prefix: 30, MTU: 1280}

func decode(t *testing.T, s string) []byte {
	t.Helper()
	data, err := hex.DecodeString(strings.ReplaceAll(s, " ", ""))
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func sampleToken() (token [32]byte) {
	for i := range token {
		token[i] = byte(i)
	}
	return token
}

const helloVector = "01 0021 01 000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"
const readyVector = "02 0007 0a4d0002 1e 0500"
const ipVector = "03 001c 4500001c00014000401126340a4d00020a4d00011f901f9100080000"

func TestIndependentVectors(t *testing.T) {
	vectors := []string{
		helloVector, readyVector, ipVector, "04 0000",
		"05 0010 00112233445566778899aabbccddeeff",
		"06 0010 00112233445566778899aabbccddeeff",
	}
	var stream bytes.Buffer
	for _, vector := range vectors {
		record := decode(t, vector)
		var encoded bytes.Buffer
		if err := WriteFrame(&encoded, record[0], record[3:]); err != nil || !bytes.Equal(encoded.Bytes(), record) {
			t.Fatalf("encoding %s: %x, %v", vector, encoded.Bytes(), err)
		}
		stream.Write(record)
	}
	fragmented := iotest.OneByteReader(&stream)
	for _, vector := range vectors {
		record := decode(t, vector)
		kind, body, err := ReadFrame(fragmented)
		if err != nil || kind != record[0] || !bytes.Equal(body, record[3:]) {
			t.Fatalf("decoding %s: %d %x, %v", vector, kind, body, err)
		}
	}
	if _, _, err := ReadFrame(fragmented); err != io.EOF {
		t.Fatalf("end of stream: %v", err)
	}
}

func TestHandshakeVectors(t *testing.T) {
	hello, ready := decode(t, helloVector), decode(t, readyVector)
	var sent bytes.Buffer
	settings, err := ClientHandshake(exchange{bytes.NewReader(ready), &sent}, sampleToken())
	if err != nil || settings != sampleSettings || !bytes.Equal(sent.Bytes(), hello) {
		t.Fatalf("client handshake: %v, %v, bytes match %t", settings, err, bytes.Equal(sent.Bytes(), hello))
	}
	sent.Reset()
	err = ServerHandshake(exchange{bytes.NewReader(hello), &sent}, sampleToken(), sampleSettings)
	if err != nil || !bytes.Equal(sent.Bytes(), ready) {
		t.Fatalf("server handshake: %v, bytes match %t", err, bytes.Equal(sent.Bytes(), ready))
	}
}

func TestRejectHandshake(t *testing.T) {
	badSecret := decode(t, helloVector)
	badSecret[35] ^= 1
	badVersion := decode(t, helloVector)
	badVersion[3] = 2
	for _, data := range [][]byte{badSecret, badVersion, decode(t, readyVector), {IP, 255, 255}} {
		sent := new(bytes.Buffer)
		if err := ServerHandshake(exchange{bytes.NewReader(data), sent}, sampleToken(), sampleSettings); err == nil || sent.Len() != 0 {
			t.Fatal("server accepted invalid first record or replied")
		}
	}
	for _, vector := range []string{
		"02 0007 0a4d0002 21 0500", // invalid prefix
		"02 0007 0a4d0002 1e 023f", // IPv4 MTU below 576
		"02 0007 ff000001 1e 0500", // reserved client address
		"04 0000",
	} {
		_, err := ClientHandshake(exchange{bytes.NewReader(decode(t, vector)), io.Discard}, sampleToken())
		if err == nil {
			t.Fatalf("client accepted %s", vector)
		}
	}
}

func TestBoundaries(t *testing.T) {
	for _, s := range []string{"01", "01 00", "01 0021", "01 0021 01", "06 0010 ff"} {
		if _, _, err := ReadFrame(bytes.NewReader(decode(t, s))); !errors.Is(err, io.ErrUnexpectedEOF) {
			t.Errorf("truncated %s: %v", s, err)
		}
	}
	for _, s := range []string{"ff 0000", "01 ffff", "03 0013", "04 0001", "05 000f", "06 0011"} {
		_, _, err := ReadFrame(bytes.NewReader(decode(t, s)))
		if err == nil || errors.Is(err, io.ErrUnexpectedEOF) {
			t.Errorf("did not reject malformed header immediately %s: %v", s, err)
		}
	}
	packet := decode(t, ipVector)[3:]
	if !ValidIPv4(packet, 28) || ValidIPv4(packet, 27) || ValidIPv4(packet[:19], 1280) {
		t.Fatal("wrong negotiated MTU or base header check")
	}
	for _, first := range []byte{0x65, 0x44, 0x4f} {
		bad := bytes.Clone(packet)
		bad[0] = first
		if ValidIPv4(bad, 1280) || WriteFrame(io.Discard, IP, bad) == nil {
			t.Fatal("invalid version or IHL accepted")
		}
	}
	badLength := bytes.Clone(packet)
	badLength[3]--
	if ValidIPv4(badLength, 1280) {
		t.Fatal("invalid total length accepted")
	}
	max := make([]byte, 65535)
	max[0], max[2], max[3] = 0x45, 255, 255
	var stream bytes.Buffer
	if err := WriteFrame(&stream, IP, max); err != nil {
		t.Fatal(err)
	}
	if _, got, err := ReadFrame(&stream); err != nil || !bytes.Equal(got, max) {
		t.Fatal("maximum IP frame did not round trip")
	}
	if WriteFrame(io.Discard, IP, append(max, 0)) == nil {
		t.Fatal("oversize frame accepted")
	}
}

type writeFunc func([]byte) (int, error)

func (f writeFunc) Write(p []byte) (int, error) { return f(p) }

func TestShortWrites(t *testing.T) {
	var captured bytes.Buffer
	chunked := writeFunc(func(p []byte) (int, error) { return captured.Write(p[:1]) })
	if err := WriteFrame(chunked, Close, nil); err != nil || !bytes.Equal(captured.Bytes(), []byte{4, 0, 0}) {
		t.Fatalf("short write: %v %x", err, captured.Bytes())
	}
	if err := WriteFrame(writeFunc(func([]byte) (int, error) { return 0, nil }), Close, nil); !errors.Is(err, io.ErrShortWrite) {
		t.Fatalf("zero-length write: %v", err)
	}
	err := WriteFrame(writeFunc(func([]byte) (int, error) { return 1, io.ErrClosedPipe }), Close, nil)
	if !errors.Is(err, io.ErrClosedPipe) {
		t.Fatalf("write failure: %v", err)
	}
}

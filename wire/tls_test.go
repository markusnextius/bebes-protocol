package wire

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"math/big"
	"net"
	"testing"
	"time"
)

// Use a private test CA and an independently issued server leaf so that the
// normal client verifier covers both the trust anchor and the expected name.
func tlsPair(t *testing.T) (*tls.Config, *tls.Config) {
	t.Helper()
	now := time.Now()
	root := &x509.Certificate{
		SerialNumber: big.NewInt(1), IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageCertSign, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour),
	}
	leaf := &x509.Certificate{
		SerialNumber: big.NewInt(2), DNSNames: []string{"gateway.test"},
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, KeyUsage: x509.KeyUsageDigitalSignature,
		NotBefore: root.NotBefore, NotAfter: root.NotAfter,
	}
	rootPub, rootKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	leafPub, leafKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	rootDER, err := x509.CreateCertificate(rand.Reader, root, root, rootPub, rootKey)
	if err != nil {
		t.Fatal(err)
	}
	root, err = x509.ParseCertificate(rootDER)
	if err != nil {
		t.Fatal(err)
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leaf, root, leafPub, rootKey)
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(root)
	server := &tls.Config{
		MinVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{{Certificate: [][]byte{leafDER}, PrivateKey: leafKey}},
	}
	return server, &tls.Config{MinVersion: tls.VersionTLS13, ServerName: "gateway.test", RootCAs: roots}
}

func TestVerifiedTLS13Channel(t *testing.T) {
	serverConfig, clientConfig := tlsPair(t)
	packet := decode(t, ipVector)[3:]
	var challenge [16]byte
	if _, err := rand.Read(challenge[:]); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"gateway.test", "wrong.test"} {
		t.Run(name, func(t *testing.T) {
			left, right := net.Pipe()
			defer left.Close()
			defer right.Close()
			deadline := time.Now().Add(3 * time.Second)
			if err := left.SetDeadline(deadline); err != nil {
				t.Fatal(err)
			}
			if err := right.SetDeadline(deadline); err != nil {
				t.Fatal(err)
			}
			serverDone := make(chan error, 1)
			go func() {
				s := tls.Server(left, serverConfig)
				err := ServerHandshake(s, sampleToken(), sampleSettings)
				if err == nil {
					var kind byte
					var received []byte
					kind, received, err = ReadFrame(s)
					if err == nil && (kind != IP || !bytes.Equal(received, packet)) {
						err = errors.New("server received unexpected IP packet")
					}
				}
				if err == nil {
					kind, body, readErr := ReadFrame(s)
					switch {
					case readErr != nil:
						err = readErr
					case kind != Check || !bytes.Equal(body, challenge[:]):
						err = errors.New("server received unexpected check")
					default:
						err = WriteFrame(s, Ack, body)
					}
				}
				serverDone <- err
			}()

			cfg := clientConfig.Clone()
			cfg.ServerName = name
			client := tls.Client(right, cfg)
			settings, err := ClientHandshake(client, sampleToken())
			if name != "gateway.test" {
				var mismatch x509.HostnameError
				if !errors.As(err, &mismatch) || <-serverDone == nil {
					t.Fatalf("untrusted hostname accepted or unexpected error: %v", err)
				}
				return
			}
			if err != nil || settings != sampleSettings || client.ConnectionState().Version != tls.VersionTLS13 {
				t.Fatalf("failed TLS or protocol negotiation: %v", err)
			}
			if err := WriteFrame(client, IP, packet); err != nil {
				t.Fatal(err)
			}
			if err := WriteFrame(client, Check, challenge[:]); err != nil {
				t.Fatal(err)
			}
			kind, body, err := ReadFrame(client)
			if err != nil || kind != Ack || !bytes.Equal(body, challenge[:]) {
				t.Fatalf("wrong peer confirmation: %v", err)
			}
			if err := <-serverDone; err != nil {
				t.Fatal(err)
			}
		})
	}
}

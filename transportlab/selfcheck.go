package labtransport

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"io"
	"math/big"
	"net"
	"time"
)

// The handset's local diagnostic creates a fresh test identity for every run.
func fixture() (*tls.Config, *tls.Config, error) {
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	now := time.Now()
	cert := &x509.Certificate{SerialNumber: big.NewInt(1), DNSNames: []string{"loopback.invalid"}, NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, cert, cert, k.Public(), k)
	if err != nil {
		return nil, nil, err
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, nil, err
	}
	pool := x509.NewCertPool()
	pool.AddCert(leaf)
	return &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: k}}}, &tls.Config{ServerName: "loopback.invalid", RootCAs: pool}, nil
}

func SelfCheck() error {
	udp, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		return err
	}
	return CheckSocket(udp)
}

// CheckSocket consumes the caller's packet socket, including when startup fails.
func CheckSocket(udp net.PacketConn) error {
	defer udp.Close()
	serverTLS, clientTLS, err := fixture()
	if err != nil {
		return err
	}
	var token [32]byte
	rand.Read(token[:])
	serverSock, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		return err
	}
	server, err := NewEndpoint(serverSock, serverTLS)
	if err != nil {
		serverSock.Close()
		return err
	}
	defer server.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
	done := make(chan struct{})
	go func() {
		defer close(done)
		server.Serve(ctx, token[:], func(ctx context.Context, c net.Conn) { io.Copy(c, c) })
	}()
	defer func() { cancel(); <-done }()
	client, err := NewEndpoint(udp, nil)
	if err != nil {
		udp.Close()
		return err
	}
	defer client.Close()
	c, err := client.Dial(ctx, serverSock.LocalAddr().String(), clientTLS, token[:])
	if err != nil {
		return err
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(3 * time.Second))
	for _, size := range []int{19, 128, 1403, 4096} {
		data := make([]byte, size)
		rand.Read(data)
		binary.BigEndian.PutUint16(data, uint16(size))
		if _, err = c.Write(data); err != nil {
			return err
		}
		reply := make([]byte, size)
		if _, err = io.ReadFull(c, reply); err != nil {
			return err
		}
		if !bytes.Equal(data, reply) {
			return errors.New("corrupt QUIC echo")
		}
	}
	return nil
}

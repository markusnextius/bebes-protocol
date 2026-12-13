package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/netip"
	"sync"
	"time"

	"bebes.local/protocol/internal/gateway"
	"bebes.local/protocol/wire"
)

// One Linux interface for the whole pool. Each authenticated client sees only its own queue.
type sharedGateway struct {
	mu      sync.Mutex
	device  io.ReadWriteCloser
	base    [4]byte
	grants  map[[32]byte]byte
	clients map[byte]*peerPort
}
type peerPort struct {
	hub     *sharedGateway
	key     [32]byte
	slot    byte
	packets chan []byte
	done    chan struct{}
	cancel  context.CancelFunc
}

func newShared(dev io.ReadWriteCloser, base [4]byte) *sharedGateway {
	return &sharedGateway{device: dev, base: base, clients: make(map[byte]*peerPort)}
}
func (h *sharedGateway) apply(grants map[[32]byte]byte) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.grants = grants
	for slot, p := range h.clients {
		if grants[p.key] != slot {
			p.cancel()
		}
	}
}
func (h *sharedGateway) attach(ctx context.Context, key [32]byte) (context.Context, *peerPort, bool) {
	h.mu.Lock()
	defer h.mu.Unlock()
	slot, ok := h.grants[key]
	if !ok || h.clients[slot] != nil {
		return nil, nil, false
	}
	child, cancel := context.WithCancel(ctx)
	p := &peerPort{hub: h, key: key, slot: slot, packets: make(chan []byte, 64), done: make(chan struct{}), cancel: cancel}
	h.clients[slot] = p
	return child, p, true
}
func (p *peerPort) Close() error {
	h := p.hub
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.clients[p.slot] == p {
		delete(h.clients, p.slot)
		close(p.done)
		p.cancel()
	}
	return nil
}
func (p *peerPort) Read(buf []byte) (int, error) {
	select {
	case <-p.done:
		return 0, io.EOF
	case packet := <-p.packets:
		return copy(buf, packet), nil
	}
}
func (p *peerPort) Write(packet []byte) (int, error) {
	// Pump already checked both packet length and the assigned source address.
	h := p.hub
	if bytes.Equal(packet[16:19], h.base[:3]) && packet[19] != 1 {
		return len(packet), nil
	}
	h.mu.Lock()
	current := h.clients[p.slot] == p && h.grants[p.key] == p.slot
	h.mu.Unlock()
	if !current {
		return 0, io.ErrClosedPipe
	}
	return h.device.Write(packet)
}
func (h *sharedGateway) readPackets() error {
	buf := make([]byte, int(settings.MTU)+1)
	for {
		n, err := h.device.Read(buf)
		if err != nil {
			return err
		}
		if !wire.ValidIPv4(buf[:n], int(settings.MTU)) || !bytes.Equal(buf[16:19], h.base[:3]) {
			continue
		}
		h.mu.Lock()
		p := h.clients[buf[19]]
		if p != nil && h.grants[p.key] == p.slot {
			select {
			case p.packets <- bytes.Clone(buf[:n]):
			default:
			}
		}
		h.mu.Unlock()
	}
}
func (h *sharedGateway) session(ctx context.Context, raw net.Conn, cfg *tls.Config, handshakeDone func()) {
	defer raw.Close()
	stop := context.AfterFunc(ctx, func() { _ = raw.Close() })
	defer stop()
	deadline := time.Now().Add(handshakeTimeout)
	_ = raw.SetDeadline(deadline)
	secure := tls.Server(raw, cfg)
	if err := secure.HandshakeContext(ctx); err != nil {
		handshakeDone()
		return
	}
	key, err := readCredential(secure)
	if err != nil {
		handshakeDone()
		return
	}
	child, port, ok := h.attach(ctx, key)
	handshakeDone()
	if !ok {
		return
	}
	defer port.Close()
	stopPeer := context.AfterFunc(child, func() { _ = raw.Close() })
	defer stopPeer()
	s := wire.Settings{Address: h.base, Prefix: 24, MTU: settings.MTU}
	s.Address[3] = port.slot
	if wire.WriteReady(secure, s) != nil {
		return
	}
	_ = secure.SetDeadline(time.Time{})
	_ = gateway.Pump(child, secure, port, s, true)
}

func serveShared(ctx context.Context, ln net.Listener, cfg *tls.Config, dir, tun, pool string) error {
	defer ln.Close()
	network, err := netip.ParsePrefix(pool)
	if err != nil || !network.Addr().Is4() || !network.Addr().IsPrivate() || network.Bits() != 24 || network != network.Masked() {
		return errors.New("pool must be a private IPv4 /24 network")
	}
	rows, err := loadAccounts(dir)
	if err != nil {
		return err
	}
	base := network.Addr().As4()
	router := base
	router[3] = 1
	device, err := gateway.OpenTUN(tun, router, int(settings.MTU))
	if err != nil {
		return err
	}
	ctx, cancel := context.WithCancel(ctx)
	var workers sync.WaitGroup
	defer func() { cancel(); ln.Close(); device.Close(); workers.Wait() }()
	hub := newShared(device, base)
	hub.apply(rows.credentials())
	deviceError := make(chan error, 1)
	workers.Add(2)
	go func() { defer workers.Done(); err := hub.readPackets(); deviceError <- err; cancel(); ln.Close() }()
	go func() {
		defer workers.Done()
		ticker := time.NewTicker(time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				ln.Close()
				return
			case <-ticker.C:
				rows, err := loadAccounts(dir)
				if err != nil {
					hub.apply(nil)
					continue
				}
				hub.apply(rows.credentials())
			}
		}
	}()
	pending := make(chan struct{}, 16)
	for {
		raw, err := ln.Accept()
		if err != nil {
			select {
			case failure := <-deviceError:
				if failure != nil {
					return failure
				}
			default:
			}
			if ctx.Err() != nil {
				return ctx.Err()
			}
			return err
		}
		select {
		case pending <- struct{}{}:
		default:
			raw.Close()
			continue
		}
		workers.Add(1)
		go func() { defer workers.Done(); hub.session(ctx, raw, cfg, func() { <-pending }) }()
	}
}

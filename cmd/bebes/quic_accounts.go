package main

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"sync"
	"time"

	lab "bebes.local/labtransport"
	"bebes.local/protocol/internal/gateway"
	"bebes.local/protocol/profile"
	"bebes.local/protocol/wire"
	"crypto/sha256"
)

type quicRegistry struct {
	mu     sync.RWMutex
	hub    *sharedGateway
	tokens [][32]byte
}

func (q *quicRegistry) reload(rows roster) {
	grants := map[[32]byte]byte{}
	var keys [][32]byte
	for _, a := range rows {
		p, err := profile.Parse(a.Link)
		if err == nil && p.QUIC {
			grants[sha256.Sum256(p.Token[:])] = a.Slot
			keys = append(keys, p.Token)
		}
	}
	q.mu.Lock()
	defer q.mu.Unlock()
	q.hub.apply(grants)
	q.tokens = keys
}
func (q *quicRegistry) keys() [][32]byte {
	q.mu.RLock()
	defer q.mu.RUnlock()
	return q.tokens // immutable until the last handshake drops its reference
}
func (q *quicRegistry) serve(ctx context.Context, ep *lab.Endpoint) error {
	return ep.ServeAccounts(ctx, q.keys, func(id [32]byte) (func(context.Context, net.Conn), func()) {
		child, port, ok := q.hub.attach(ctx, id)
		if !ok {
			return nil, nil
		}
		return func(_ context.Context, c net.Conn) {
			stop := context.AfterFunc(child, func() { c.Close() })
			defer stop()
			s := wire.Settings{Address: q.hub.base, Prefix: 24, MTU: settings.MTU}
			s.Address[3] = port.slot
			c.SetDeadline(time.Now().Add(handshakeTimeout))
			if wire.WriteReady(c, s) != nil {
				return
			}
			c.SetDeadline(time.Time{})
			_ = gateway.Pump(child, c, port, s, true)
		}, func() { port.Close() }
	})
}
func serveSharedQUIC(ctx context.Context, ep *lab.Endpoint, dir, tun, pool string) error {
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
	q := &quicRegistry{hub: newShared(device, base)}
	q.reload(rows)
	ctx, cancel := context.WithCancel(ctx)
	var wg sync.WaitGroup
	defer func() { cancel(); device.Close(); wg.Wait() }()
	wg.Add(2)
	failures := make(chan error, 1)
	go func() { defer wg.Done(); failures <- q.hub.readPackets(); cancel() }()
	go func() {
		defer wg.Done()
		clock := time.NewTicker(time.Second)
		defer clock.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-clock.C:
				rows, err := loadAccounts(dir)
				if err != nil {
					q.reload(nil)
				} else {
					q.reload(rows)
				}
			}
		}
	}()
	err = q.serve(ctx, ep)
	select {
	case e := <-failures:
		if e != nil {
			return e
		}
	default:
	}
	return err
}

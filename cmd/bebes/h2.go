// Experimental Bebes/1 transport over a dedicated HTTP/2 request.
package main

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"time"

	"bebes.local/protocol/profile"
)

const h2Path = "/bebes/v1/tunnel"

func h2Protocols() *http.Protocols {
	p := new(http.Protocols)
	p.SetHTTP2(true)
	return p
}

func h2Authorization(state tls.ConnectionState, token [32]byte) (string, error) {
	if state.Version != tls.VersionTLS13 || state.CurveID != tls.X25519MLKEM768 || state.NegotiatedProtocol != "h2" {
		return "", errors.New("h2-pq requires HTTP/2, TLS 1.3 and X25519MLKEM768")
	}
	binding, err := state.ExportKeyingMaterial("EXPORTER-Bebes-h2-pq-v1", nil, 32)
	if err != nil {
		return "", err
	}
	mac := hmac.New(sha256.New, token[:])
	mac.Write(binding)
	return "Bebes " + base64.RawURLEncoding.EncodeToString(mac.Sum(nil)), nil
}

func serveH2(ctx context.Context, ln net.Listener, cfg *tls.Config, token [32]byte, session func(context.Context, net.Conn)) error {
	cfg = cfg.Clone()
	cfg.SessionTicketsDisabled = true
	active := make(chan struct{}, 1)
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.ProtoMajor != 2 || r.Method != http.MethodPost || r.URL.Path != h2Path || r.TLS == nil {
			http.NotFound(w, r)
			return
		}
		want, err := h2Authorization(*r.TLS, token)
		if err != nil || !hmac.Equal([]byte(r.Header.Get("Authorization")), []byte(want)) {
			http.NotFound(w, r)
			return
		}
		select {
		case active <- struct{}{}:
			defer func() { <-active }()
		default:
			http.Error(w, "busy", http.StatusServiceUnavailable)
			return
		}
		w.Header().Set("Content-Type", "application/octet-stream")
		w.Header().Set("Cache-Control", "no-store")
		control := http.NewResponseController(w)
		if control.Flush() != nil {
			return
		}
		local, bridge := net.Pipe()
		sessionCtx, cancel := context.WithCancel(r.Context())
		stop := context.AfterFunc(sessionCtx, func() { bridge.Close() })
		received := make(chan struct{})
		go func() {
			defer close(received)
			io.Copy(bridge, r.Body)
			bridge.Close()
		}()
		finished := make(chan struct{})
		go func() {
			defer close(finished)
			defer local.Close()
			session(sessionCtx, local)
		}()
		io.Copy(h2Response{w, control}, bridge)
		cancel()
		stop()
		bridge.Close()
		r.Body.Close()
		<-received
		<-finished
	})
	server := &http.Server{
		Handler: handler, TLSConfig: cfg, Protocols: h2Protocols(),
		ReadHeaderTimeout: handshakeTimeout, IdleTimeout: time.Minute, MaxHeaderBytes: 16384,
		BaseContext: func(net.Listener) context.Context { return ctx },
	}
	stop := context.AfterFunc(ctx, func() { server.Close() })
	defer stop()
	defer ln.Close()
	err := server.ServeTLS(ln, "", "")
	if ctx.Err() != nil {
		return ctx.Err()
	}
	return err
}

type h2Response struct {
	http.ResponseWriter
	ctl *http.ResponseController
}

func (w h2Response) Write(p []byte) (int, error) {
	if err := w.ctl.SetWriteDeadline(time.Now().Add(15 * time.Second)); err != nil {
		return 0, err
	}
	n, err := w.ResponseWriter.Write(p)
	if err == nil {
		err = w.ctl.Flush()
	}
	if err == nil {
		err = w.ctl.SetWriteDeadline(time.Time{})
	}
	return n, err
}

func connectH2(ctx context.Context, p profile.Profile, base *tls.Config, session func(net.Conn) error) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	cfg := base.Clone()
	cfg.NextProtos = []string{"h2"}
	cfg.CurvePreferences = []tls.CurveID{tls.X25519MLKEM768}
	dial := tls.Dialer{Config: cfg, NetDialer: &net.Dialer{Timeout: handshakeTimeout}}
	var socket *tls.Conn
	tr := &http.Transport{Protocols: h2Protocols(), DisableCompression: true,
		DialTLSContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			c, err := dial.DialContext(ctx, "tcp4", addr)
			if err == nil {
				socket = c.(*tls.Conn)
			}
			return c, err
		},
	}
	dialCtx, dialCancel := context.WithTimeout(ctx, handshakeTimeout)
	cc, err := tr.NewClientConn(dialCtx, "https", p.Endpoint)
	dialCancel()
	if err != nil {
		return err
	}
	defer cc.Close()
	state := socket.ConnectionState()
	auth, err := h2Authorization(state, p.Token)
	if err != nil {
		return err
	}
	local, bridge := net.Pipe()
	defer local.Close()
	defer bridge.Close()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "https://"+p.Endpoint+h2Path, bridge)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", auth)
	req.Header.Set("Content-Type", "application/octet-stream")
	timer := time.AfterFunc(handshakeTimeout, cancel)
	res, err := cc.RoundTrip(req)
	timer.Stop()
	if err != nil {
		return err
	}
	defer func() { bridge.Close(); cancel(); res.Body.Close() }()
	if res.StatusCode != http.StatusOK || res.ProtoMajor != 2 {
		return fmt.Errorf("h2-pq admission failed: HTTP %d", res.StatusCode)
	}
	log.Printf("h2-pq admitted: %s, %s, %s, %s", state.NegotiatedProtocol, tls.VersionName(state.Version), state.CurveID, tls.CipherSuiteName(state.CipherSuite))
	finished := make(chan struct{})
	go func() {
		defer close(finished)
		io.Copy(bridge, res.Body)
		bridge.Close()
	}()
	err = session(local)
	bridge.Close()
	cancel()
	res.Body.Close()
	<-finished
	return err
}

// Package profile handles invitations to a self-hosted Bebes gateway.
// The whole link is a credential and must never be logged.
package profile

import (
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"
)

const scheme = "bebes://"

type Profile struct {
	Endpoint string
	QUIC     bool
	Token    [32]byte
}

func New(endpoint string) (Profile, error) {
	hostPort, err := normalizeEndpoint(endpoint)
	if err != nil {
		return Profile{}, err
	}
	p := Profile{Endpoint: hostPort}
	if _, err := rand.Read(p.Token[:]); err != nil {
		return Profile{}, fmt.Errorf("generate invite: %w", err)
	}
	return p, nil
}

// Link is for delivering or privately storing an invitation.
func (p Profile) Link() string {
	route := ""
	if p.QUIC {
		route = "/lab/quic"
	}
	return scheme + p.Endpoint + route + "#" + base64.RawURLEncoding.EncodeToString(p.Token[:])
}

func Parse(text string) (Profile, error) {
	text = strings.TrimSpace(text)
	body, ok := strings.CutPrefix(text, scheme)
	if !ok {
		return Profile{}, errors.New("expected a bebes:// invitation")
	}
	endpoint, secret, ok := strings.Cut(body, "#")
	if !ok || len(secret) != 43 {
		return Profile{}, errors.New("invalid invitation credential")
	}
	endpoint, quic := strings.CutSuffix(endpoint, "/lab/quic")
	endpoint, err := normalizeEndpoint(endpoint)
	if err != nil {
		return Profile{}, err
	}
	token, err := base64.RawURLEncoding.Strict().DecodeString(secret)
	if err != nil || len(token) != 32 {
		return Profile{}, errors.New("invalid invitation credential")
	}
	p := Profile{Endpoint: endpoint, QUIC: quic}
	copy(p.Token[:], token)
	return p, nil
}

func normalizeEndpoint(endpoint string) (string, error) {
	const invalid = "expected DNS name or IPv4 address and an explicit port"
	host, portText, err := net.SplitHostPort(endpoint)
	if err != nil || len(host) == 0 || len(host) > 253 || strings.ContainsAny(endpoint, "[]") {
		return "", errors.New(invalid)
	}
	port, err := strconv.ParseUint(portText, 10, 16)
	if err != nil || port == 0 || strconv.FormatUint(port, 10) != portText {
		return "", errors.New(invalid)
	}
	if ip, err := netip.ParseAddr(host); err == nil {
		if !ip.Is4() {
			return "", errors.New(invalid)
		}
		return net.JoinHostPort(ip.String(), portText), nil
	}
	if strings.Trim(host, "0123456789.") == "" {
		return "", errors.New(invalid)
	}
	for _, label := range strings.Split(host, ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return "", errors.New(invalid)
		}
		for _, ch := range []byte(label) {
			if !(ch >= 'a' && ch <= 'z' || ch >= 'A' && ch <= 'Z' || ch >= '0' && ch <= '9' || ch == '-') {
				return "", errors.New(invalid)
			}
		}
	}
	return net.JoinHostPort(strings.ToLower(host), portText), nil
}

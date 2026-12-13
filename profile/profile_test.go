package profile

import (
	"strings"
	"testing"
)

func TestPrivateInvitationRoundTrip(t *testing.T) {
	a, err := New("MY-gateway.example:8443")
	if err != nil {
		t.Fatal(err)
	}
	b, err := New("my-gateway.example:8443")
	if err != nil || a.Token == b.Token {
		t.Fatal("expected independent credentials")
	}
	got, err := Parse(a.Link() + "\n")
	if err != nil || got != a || got.Endpoint != "my-gateway.example:8443" {
		t.Fatal("profile did not round trip")
	}
}

func TestSharedInvitationVector(t *testing.T) {
	got, err := Parse("bebes://192.0.2.1:443#AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8")
	if err != nil {
		t.Fatal(err)
	}
	for n, b := range got.Token {
		if b != byte(n) {
			t.Fatal("secret decoded incorrectly")
		}
	}
}

func TestRejectMalformedInvitations(t *testing.T) {
	token := strings.Repeat("A", 43)
	for _, endpoint := range []string{"user@vpn.example:443", "bad..host:443", "-bad:443", "VPN:0", "host:65536", "host:0443", "127.000.0.1:80", "host:443/path", "host:443?auth=1", "[::1]:443", "[vpn.example]:443", "a%2eb:443", "host"} {
		if _, err := Parse(scheme + endpoint + "#" + token); err == nil {
			t.Errorf("accepted malformed endpoint %q", endpoint)
		}
	}
	for _, secret := range []string{"", token + "=", token[:42] + "B", strings.Repeat("/", 43)} {
		if _, err := Parse(scheme + "host:8443#" + secret); err == nil {
			t.Fatal("accepted malformed credential")
		}
	}
}

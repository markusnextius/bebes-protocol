# Bebes Protocol

**[Linux amd64 & arm64 · 0.4.0 beta 1](https://github.com/markusnextius/bebes-protocol/releases/download/v0.4.0-beta.1/Bebes-Protocol-Linux-0.4.0.tar.gz)** · [Release notes and checksums](https://github.com/markusnextius/bebes-protocol/releases/tag/v0.4.0-beta.1) · [Android client](https://github.com/markusnextius/bebes-client-android/releases/tag/v0.4.0-beta.1)

For testing on an isolated Linux host. The 12-session QUIC check was a local test. Production capacity is unverified.

Bebes/1 transports IPv4 packets over a TLS channel. This developer preview includes a Linux gateway and a command-line client. There is no public relay or shared access key in this release.

## Build and verification

Use Go 1.26.12 or a later patched version of Go. The gateway needs Linux with TUN support.

```sh
go mod verify
go test -race ./...
(cd transportlab && go test -race ./...)
go build -trimpath -o bebes ./cmd/bebes
```

See [the wire format](SPEC.md), [QUIC accounts](QUIC.md), [the Linux setup](docs/linux.md) and [credential management](docs/user-access.md). Test on an isolated network before exposing a service. This release has no independent security audit or production load certification.

The client uses a separate configuration for each transport. A connection to a QUIC profile does not automatically switch to TCP. The legacy single-profile option remains available and does not create a multi-user gateway.

Original code is available under Apache-2.0. Commercial reuse is permitted under the license. A license to the code does not provide VPN service or authorize use of the Bebes brand.

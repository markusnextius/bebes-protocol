# Bebes Protocol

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

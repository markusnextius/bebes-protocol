# QUIC account mode

A gateway can load an access registry for QUIC. Each device has a unique random 32-byte credential and one IPv4 lease. Server mode uses a private /24 network and one TUN interface. Do not overlap that pool with a network in use. The single-profile configuration and its /30 route are separate.

A QUIC invitation uses the existing /lab/quic path for compatibility. The path is part of the invitation format. TLS 1.3, the X25519MLKEM768 group and a certificate matching the endpoint are required. The endpoint accepts a single bidirectional stream. The client sends an HMAC-SHA256 over 32 bytes of TLS exporter material with the label EXPORTER-Bebes-lab-quic-v1. The gateway validates the proof for this session against the active registry. It reserves one slot per credential before replying with byte 1, then sends READY and exchanges padded records. See transportlab/record.go for the record codec.

For a new isolated gateway, use the account procedure in docs/user-access.md with the additional flag `-transport quic-pq` on both `issue` and `server`. Keep the credentials, exported invitations and certificate key private. Reserve a separate registry from the TCP service. A QUIC listener requires UDP. Follow the network administrator’s change procedure for the service address, forwarding, DNS and access policy.

The registry refreshes once per second. A failed read suspends all grants. Revocation cancels the device session. To rotate a key, revoke the existing invitation and issue another one. Repeated issue with an unchanged endpoint and transport returns the existing invitation.

## Validation scope

Local tests cover 12 simultaneous sessions, unknown and duplicate keys, revocation isolation, identity checks and replay of a proof on a different session. These tests are separate from sustained throughput and multi-tenant load testing. The address pool size does not describe the supported client load. No public credentials are included.

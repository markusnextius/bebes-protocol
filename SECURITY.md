# Security reports

Do not post subscription links, QR codes, credentials, private keys, traffic captures or real customer data in a public issue. Contact the repository owner privately. Include the version and a minimal test using disposable data.

# Trust model

A server operator can observe destinations and unencrypted application traffic. Require end-to-end TLS for sensitive applications. Issue one invitation per device, revoke lost credentials and protect the private registry. Never embed a working invitation or a signing secret in a public build.

The current release is intended for testing. Automated checks and loopback tests do not establish resistance to traffic analysis or replace independent review.

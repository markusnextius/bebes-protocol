module bebes.local/protocol

go 1.26.0

require bebes.local/labtransport v0.0.0

require (
	golang.org/x/crypto v0.60.0 // indirect
	golang.org/x/net v0.64.0 // indirect
	golang.org/x/sys v0.50.0 // indirect
)

replace bebes.local/labtransport => ./transportlab

module github.com/o3co/protobuf.interceptors/connectrpc

go 1.26.0

replace github.com/o3co/protobuf.interceptors => ../

require (
	connectrpc.com/connect v1.21.1
	github.com/o3co/protobuf.interceptors v0.7.1-rc.1
	google.golang.org/protobuf v1.36.12
)

require (
	golang.org/x/net v0.62.0 // indirect
	golang.org/x/sys v0.49.0 // indirect
	golang.org/x/text v0.43.0 // indirect
	google.golang.org/genproto/googleapis/rpc v0.0.0-20260921155816-b14227669459 // indirect
	google.golang.org/grpc v1.86.0 // indirect
)

retract (
	// Requires the core module at v0.0.0-00010101000000-000000000000, a
	// version that does not exist, so it cannot be built or required.
	v0.2.0
	// Requires the core module at v0.0.0-00010101000000-000000000000, a
	// version that does not exist, so it cannot be built or required.
	v0.1.0
)

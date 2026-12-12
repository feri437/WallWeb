module wallweb/amneziawg-core

go 1.26.0

require github.com/amnezia-vpn/amneziawg-go/v3 v3.1.20261116

require (
	github.com/google/btree v1.1.3 // indirect
	golang.org/x/crypto v0.61.0 // indirect
	golang.org/x/net v0.65.0 // indirect
	golang.org/x/sys v0.51.0 // indirect
	golang.org/x/time v0.16.0 // indirect
	golang.zx2c4.com/wintun v0.0.0-20230126152724-0fa3db229ce2 // indirect
	gvisor.dev/gvisor v0.0.0-20231202080848-1f7806d17489 // indirect
)

// Built against the pinned checkout staged by
// tools-build-amneziawg.sh (third_party/ is gitignored,
// same pattern as the Aether core).
replace github.com/amnezia-vpn/amneziawg-go/v3 => ../../third_party/amneziawg-go

package wallcore

// Location catalog: many countries, honest tiers. A country is only
// selectable in the picker when its exit was PROVEN through a real
// WallCore tunnel (trace loc == claimed country). Hosts we merely
// have accounts on are "deployable" until deployed + proven.
// Countries reachable through other app methods (configs, VPN Gate,
// VPNBook, WARP NAT64) are listed separately and never presented
// as WallCore exits.

type Tier int

const (
	TierProven     Tier = iota // deployed + exit proven through tunnel
	TierDeployable             // free host account exists, not yet proven
	TierViaOther               // reachable via another method, not WallCore
)

type Location struct {
	Country    string // ISO code of the claimed exit
	Provider   string
	Host       string // WallCore endpoint host (proven/deployable)
	Tier       Tier
	ProvenExit string // trace loc observed through the tunnel
	ProvenAt   string // date of last proof
	Note       string
}

// Catalog is the single source of truth for WallCore locations.
// Proven entries must carry ProvenExit == Country (enforced by
// Validate and by tests).
func Catalog() []Location {
	return []Location{
		// Free deployers we already have accounts on.
		{Country: "DE", Provider: "Stackap", Host: "wallweb-0721.stackap.com", Tier: TierDeployable, Note: "sidecar next to xray+presence, /wallcore WS"},
		{Country: "DE", Provider: "Hostly", Tier: TierDeployable, Note: "1 free service/account, Germany"},
		{Country: "CA", Provider: "Ghaymah", Tier: TierDeployable, Note: "1 free app/account, Canada"},
		{Country: "CA", Provider: "AcquaCloud", Tier: TierDeployable, Note: "14-day trials, Canada"},
		{Country: "IN", Provider: "Shipzo", Tier: TierDeployable, Note: "Azure Central India, max 3 projects/account"},
		{Country: "NL", Provider: "CranL", Tier: TierDeployable, Note: "Netherlands; platform redirect loop noted 2026-12-09"},
		// Reachable today through other methods — NOT WallCore exits.
		{Country: "NL", Provider: "WARP NAT64 (Aether gool)", Tier: TierViaOther},
		{Country: "GB", Provider: "WARP NAT64 (Aether gool)", Tier: TierViaOther},
		{Country: "FI", Provider: "WARP NAT64 (Aether gool)", Tier: TierViaOther},
		{Country: "US", Provider: "WARP NAT64 (Aether gool)", Tier: TierViaOther},
		{Country: "US", Provider: "VPNBook", Tier: TierViaOther},
		{Country: "CA", Provider: "VPNBook", Tier: TierViaOther},
		{Country: "GB", Provider: "VPNBook", Tier: TierViaOther},
		{Country: "DE", Provider: "VPNBook", Tier: TierViaOther},
		{Country: "FR", Provider: "VPNBook", Tier: TierViaOther},
		{Country: "PL", Provider: "VPNBook", Tier: TierViaOther},
		{Country: "JP", Provider: "VPN Gate", Tier: TierViaOther, Note: "volunteer servers, many countries, variable"},
		{Country: "KR", Provider: "VPN Gate", Tier: TierViaOther},
		{Country: "FR", Provider: "VPN Gate", Tier: TierViaOther},
		{Country: "US", Provider: "VPN Gate", Tier: TierViaOther},
		{Country: "*", Provider: "V2Ray configs", Tier: TierViaOther, Note: "~56 countries, best 20 each, ranked by real speed"},
	}
}

// PickerLocations returns only proven WallCore exits — the only
// entries a location picker may offer as WallCore locations.
func PickerLocations(cat []Location) []Location {
	var out []Location
	for _, l := range cat {
		if l.Tier == TierProven && l.ProvenExit == l.Country && l.Host != "" {
			out = append(out, l)
		}
	}
	return out
}

// Validate rejects fake locations: proven without matching proof,
// or a WallCore host claimed for a via-other entry.
func Validate(cat []Location) error {
	for _, l := range cat {
		if l.Tier == TierProven && (l.ProvenExit != l.Country || l.Host == "" || l.ProvenAt == "") {
			return errFakeLocation(l)
		}
		if l.Tier == TierViaOther && l.ProvenExit != "" {
			return errFakeLocation(l)
		}
	}
	return nil
}

type fakeLocationError struct{ l Location }

func (e fakeLocationError) Error() string {
	return "wallcore: unproven location claimed: " + e.l.Provider + " " + e.l.Country
}
func errFakeLocation(l Location) error { return fakeLocationError{l} }

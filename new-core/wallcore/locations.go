package wallcore

// Location catalog: WallCore is NOT config-based. Every location is
// our OWN WallCore exit server running on a free host we control.
// No V2Ray configs, no VPN Gate/VPNBook/WARP countries, no borrowed
// exits of any kind belong in this registry (Farham, 2026-12-13).
// A country is selectable in the picker only when its exit was
// PROVEN through a real WallCore tunnel (trace loc == claimed
// country). Free hosts we have accounts on are "deployable" until
// deployed + proven; countries we still need a free host for are
// "planned" targets only and claim nothing.

type Tier int

const (
	TierProven     Tier = iota // own exit server deployed + exit proven
	TierDeployable             // free host account exists, not yet proven
	TierPlanned                // target country, free host still to find
)

type Location struct {
	Country    string // ISO code of the claimed exit
	Provider   string // free host running OUR WallCore exit server
	Host       string // WallCore endpoint host (proven/deployable)
	Tier       Tier
	ProvenExit string // trace loc observed through the tunnel
	ProvenAt   string // date of last proof
	Note       string
}

// OwnProviders is the allowlist of free hosts where we run (or will
// run) our own WallCore exit server. Anything else in the catalog
// is a bug: WallCore locations never come from configs or other
// methods.
var OwnProviders = map[string]bool{
	// Primary route (Farham 2026-12-13): special public permanent
	// server = our WallCore Worker on Cloudflare (anycast, free).
	"Cloudflare Workers": true,
	"Stackap":            true,
	"Hostly":     true,
	"Ghaymah":    true,
	"AcquaCloud": true,
	"Shipzo":     true,
	"CranL":      true,
	// Planned entries name no provider yet.
	"": true,
}

// Catalog is the single source of truth for WallCore locations:
// own exit servers only. Proven entries must carry
// ProvenExit == Country (enforced by Validate and by tests).
func Catalog() []Location {
	return []Location{
		// Primary: public permanent anycast endpoint. Exit country
		// is measured per connection, never claimed; deployed
		// 2026-12-13, WS proof from VM egress blocked (CF edge 403
		// on upgrade from this IP), phone proof still owed.
		{Country: "ANY", Provider: "Cloudflare Workers", Host: "wallcore.wallwebqwvg27.workers.dev", Tier: TierDeployable, Note: "public permanent anycast /wallcore WS; exit country measured, not claimed"},
		// Own exit servers on free deployers (fallback, not the
		// route Farham chose 2026-12-13).
		{Country: "DE", Provider: "Stackap", Host: "wallweb-0721.stackap.com", Tier: TierProven, ProvenExit: "DE", ProvenAt: "2026-12-13", Note: "sidecar next to xray+presence, /wallcore WS; exit proven loc=DE"},
		{Country: "DE", Provider: "Hostly", Tier: TierDeployable, Note: "1 free service/account, Germany"},
		{Country: "CA", Provider: "Ghaymah", Tier: TierDeployable, Note: "1 free app/account, Canada"},
		{Country: "CA", Provider: "AcquaCloud", Tier: TierDeployable, Note: "14-day trials, Canada"},
		{Country: "IN", Provider: "Shipzo", Tier: TierDeployable, Note: "Azure Central India, max 3 projects/account"},
		{Country: "NL", Provider: "CranL", Tier: TierDeployable, Note: "Netherlands; platform redirect loop noted 2026-12-09"},
		// Planned own-server countries: each needs a free host we
		// control in that country first. Targets, not claims —
		// never shown in the picker.
		{Country: "TR", Tier: TierPlanned, Note: "near Iran, low ping; free host to find"},
		{Country: "AE", Tier: TierPlanned, Note: "near Iran, low ping; free host to find"},
		{Country: "QA", Tier: TierPlanned, Note: "near Iran, low ping; free host to find"},
		{Country: "GB", Tier: TierPlanned, Note: "free host to find"},
		{Country: "FR", Tier: TierPlanned, Note: "free host to find"},
		{Country: "SE", Tier: TierPlanned, Note: "free host to find"},
		{Country: "FI", Tier: TierPlanned, Note: "free host to find"},
		{Country: "PL", Tier: TierPlanned, Note: "free host to find"},
		{Country: "US", Tier: TierPlanned, Note: "free host to find"},
		{Country: "SG", Tier: TierPlanned, Note: "free host to find"},
		{Country: "JP", Tier: TierPlanned, Note: "free host to find"},
		{Country: "KR", Tier: TierPlanned, Note: "free host to find"},
		{Country: "AU", Tier: TierPlanned, Note: "free host to find"},
		{Country: "BR", Tier: TierPlanned, Note: "free host to find"},
	}
}

// PickerLocations returns only proven own WallCore exits — the only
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

// Validate rejects fake or borrowed locations: proven without
// matching proof, a planned target claiming a host/proof, or any
// provider that is not one of our own free hosts (configs and
// other methods can never enter this registry).
func Validate(cat []Location) error {
	for _, l := range cat {
		if !OwnProviders[l.Provider] {
			return errFakeLocation(l)
		}
		if l.Tier == TierProven && (l.ProvenExit != l.Country || l.Host == "" || l.ProvenAt == "") {
			return errFakeLocation(l)
		}
		if l.Tier == TierPlanned && (l.Host != "" || l.ProvenExit != "" || l.Provider != "") {
			return errFakeLocation(l)
		}
		if l.Tier == TierDeployable && l.Provider == "" {
			return errFakeLocation(l)
		}
	}
	return nil
}

type fakeLocationError struct{ l Location }

func (e fakeLocationError) Error() string {
	return "wallcore: unproven or borrowed location claimed: " + e.l.Provider + " " + e.l.Country
}
func errFakeLocation(l Location) error { return fakeLocationError{l} }

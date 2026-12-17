package license

import (
	"maps"
	"slices"
)

// defaultEditionFeatures maps each edition to the features it implicitly grants.
// A license's explicit Features list is unioned with these defaults, so an
// issuer can grant extra features on top of the edition baseline.
var defaultEditionFeatures = map[Edition][]string{
	EditionTrial:        {"core"},
	EditionBasic:        {"core", "reports"},
	EditionProfessional: {"core", "reports", "api", "sso"},
	EditionEnterprise:   {"core", "reports", "api", "sso", "audit", "priority_support"},
}

// WithEditionFeatures replaces the implicit features of the listed editions
// for one Manager. Omitted editions retain their current defaults. An explicit
// nil or empty slice removes all implicit features for that edition. Signed
// features are always included, and empty feature names are ignored.
//
// The option snapshots the map and its slices when created. When multiple
// options name the same edition, the last one wins. Configure this policy
// from trusted application settings and use a separate Manager per product.
func WithEditionFeatures(overrides map[Edition][]string) Option {
	snapshot := maps.Clone(overrides)
	for edition, features := range snapshot {
		snapshot[edition] = slices.Clone(features)
	}
	return func(m *Manager) {
		if len(snapshot) == 0 {
			return
		}
		if m.editionFeatures == nil {
			m.editionFeatures = make(map[Edition][]string, len(snapshot))
		}
		maps.Copy(m.editionFeatures, snapshot)
	}
}

// EffectiveFeatures returns the sorted, de-duplicated union of the built-in
// edition defaults and the license's explicit features. For a Manager with
// custom defaults, use ValidationResult.Features after validation.
func EffectiveFeatures(p *Payload) []string {
	return effectiveFeatures(p, nil)
}

func effectiveFeatures(p *Payload, overrides map[Edition][]string) []string {
	baseline, ok := overrides[p.Edition]
	if !ok {
		baseline = defaultEditionFeatures[p.Edition]
	}
	set := make(map[string]struct{})
	for _, group := range [][]string{baseline, p.Features} {
		for _, f := range group {
			if f != "" {
				set[f] = struct{}{}
			}
		}
	}
	out := make([]string, 0, len(set))
	for f := range set {
		out = append(out, f)
	}
	slices.Sort(out)
	return out
}

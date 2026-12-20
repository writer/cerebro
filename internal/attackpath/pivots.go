package attackpath

import (
	"fmt"
	"strings"
	"unicode"

	"github.com/writer/cerebro/internal/ports"
)

// Pivots narrow attack paths to one asset, principal, vulnerability, package,
// region, image repository, or entry type. Attribute pivots are matched
// case-insensitively; URN pivots are matched exactly.
type Pivots struct {
	AssetURN        string `json:"asset_urn,omitempty"`
	PrincipalURN    string `json:"principal_urn,omitempty"`
	VulnerabilityID string `json:"vulnerability_id,omitempty"`
	PackageName     string `json:"package,omitempty"`
	Region          string `json:"region,omitempty"`
	Repository      string `json:"repository,omitempty"`
	EntryEntityType string `json:"entry_entity_type,omitempty"`
	VulnerableOnly  bool   `json:"vulnerable_only,omitempty"`
	ExploitableOnly bool   `json:"exploitable_only,omitempty"`
}

const (
	maxPivotURNLength = 1024
)

// IsZero reports whether no pivot is set.
func (p Pivots) IsZero() bool {
	return p == Pivots{}
}

// NormalizePivots trims every pivot, lowercases attribute pivots, and rejects
// values the graph store cannot match safely.
func NormalizePivots(pivots Pivots) (Pivots, error) {
	normalized := Pivots{
		AssetURN:        strings.TrimSpace(pivots.AssetURN),
		PrincipalURN:    strings.TrimSpace(pivots.PrincipalURN),
		VulnerabilityID: strings.ToLower(strings.TrimSpace(pivots.VulnerabilityID)),
		PackageName:     strings.ToLower(strings.TrimSpace(pivots.PackageName)),
		Region:          strings.ToLower(strings.TrimSpace(pivots.Region)),
		Repository:      strings.ToLower(strings.TrimSpace(pivots.Repository)),
		EntryEntityType: strings.ToLower(strings.TrimSpace(pivots.EntryEntityType)),
		VulnerableOnly:  pivots.VulnerableOnly || pivots.ExploitableOnly,
		ExploitableOnly: pivots.ExploitableOnly,
	}
	for _, check := range []struct {
		name  string
		value string
		limit int
	}{
		{"asset_urn", normalized.AssetURN, maxPivotURNLength},
		{"principal_urn", normalized.PrincipalURN, maxPivotURNLength},
		{"vulnerability_id", normalized.VulnerabilityID, 64},
		{"package", normalized.PackageName, 256},
		{"region", normalized.Region, 64},
		{"repository", normalized.Repository, 256},
		{"entry_entity_type", normalized.EntryEntityType, 128},
	} {
		if err := validatePivot(check.name, check.value, check.limit); err != nil {
			return Pivots{}, err
		}
	}
	return normalized, nil
}

// Attribute pivots are matched against serialized attribute JSON by the graph
// store, so characters JSON would escape cannot match and are rejected.
func validatePivot(name, value string, limit int) error {
	if len(value) > limit {
		return fmt.Errorf("%w: %s exceeds %d characters", ErrInvalidRequest, name, limit)
	}
	for _, character := range value {
		if unicode.IsSpace(character) || unicode.IsControl(character) || character == '"' || character == '\'' || character == '\\' {
			return fmt.Errorf("%w: %s contains an unsupported character", ErrInvalidRequest, name)
		}
	}
	return nil
}

func (p Pivots) typed() ports.CloudAttackPathPivots {
	return ports.CloudAttackPathPivots{
		AssetURN:        p.AssetURN,
		PrincipalURN:    p.PrincipalURN,
		VulnerabilityID: p.VulnerabilityID,
		PackageName:     p.PackageName,
		Region:          p.Region,
		Repository:      p.Repository,
		EntryEntityType: p.EntryEntityType,
		VulnerableOnly:  p.VulnerableOnly,
		ExploitableOnly: p.ExploitableOnly,
	}
}

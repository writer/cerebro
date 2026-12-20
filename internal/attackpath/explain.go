package attackpath

import (
	"context"
	"fmt"
	"strings"
)

const (
	DefaultExplainLimit = 3
	MaxExplainLimit     = 10
	// maxRemediationVulnerabilities bounds per-path patch guidance.
	maxRemediationVulnerabilities = 5
)

// Explanation walks the highest-risk attack paths for a pivot hop by hop,
// with the vulnerabilities that make each workload exploitable and ordered
// remediation options.
type Explanation struct {
	TenantID         string            `json:"tenant_id"`
	Filters          Filters           `json:"filters"`
	RiskModelVersion string            `json:"risk_model_version"`
	TotalPaths       int               `json:"total_paths"`
	Paths            []PathExplanation `json:"paths"`
}

// PathExplanation explains one attack path.
type PathExplanation struct {
	Summary     string        `json:"summary"`
	Risk        Risk          `json:"risk"`
	Steps       []StepNode    `json:"steps"`
	Remediation []Remediation `json:"remediation"`
	Path        Path          `json:"path"`
}

// StepNode is one node the attacker holds along the path, in order, with the
// open vulnerabilities found on it or on the images it runs.
type StepNode struct {
	Node            NodeRef         `json:"node"`
	Role            string          `json:"role"`
	Vulnerabilities []Vulnerability `json:"vulnerabilities,omitempty"`
}

// Remediation is one way to break the path. Kind is patch_vulnerability,
// remove_exposure, or reduce_privilege.
type Remediation struct {
	Kind        string `json:"kind"`
	Description string `json:"description"`
	TargetURN   string `json:"target_urn"`
}

// Step roles in a path explanation.
const (
	StepRoleEntry      = "entry"
	StepRoleExposed    = "exposed_resource"
	StepRoleTraversal  = "traversal"
	StepRolePrincipal  = "principal"
	StepRolePermission = "permission"
)

// NormalizeExplainLimit bounds how many paths an explanation covers.
func NormalizeExplainLimit(limit uint32) int {
	switch {
	case limit == 0:
		return DefaultExplainLimit
	case limit > MaxExplainLimit:
		return MaxExplainLimit
	default:
		return int(limit)
	}
}

// Explain lists paths for the request's pivots, ranks them by risk, and
// explains the top paths. At least one of asset_urn, principal_urn, or
// vulnerability_id is required so explanations stay focused.
func (e *Engine) Explain(ctx context.Context, request Request) (*Explanation, error) {
	pivots, err := NormalizePivots(request.Pivots)
	if err != nil {
		return nil, err
	}
	if pivots.AssetURN == "" && pivots.PrincipalURN == "" && pivots.VulnerabilityID == "" {
		return nil, fmt.Errorf("%w: asset_urn, principal_urn, or vulnerability_id is required", ErrInvalidRequest)
	}
	explainLimit := NormalizeExplainLimit(request.Limit)
	request.Limit = MaxLimit
	result, err := e.Traverse(ctx, request)
	if err != nil {
		return nil, err
	}
	explanation := &Explanation{
		TenantID:         result.TenantID,
		Filters:          result.Filters,
		RiskModelVersion: result.RiskModelVersion,
		TotalPaths:       max(result.Counts.Paths, len(result.Paths)),
		Paths:            []PathExplanation{},
	}
	explanation.Filters.Limit = explainLimit
	for idx, path := range result.Paths {
		if idx >= explainLimit {
			break
		}
		explanation.Paths = append(explanation.Paths, ExplainPath(path))
	}
	return explanation, nil
}

// ExplainPath builds the hop-by-hop explanation for one scored path.
func ExplainPath(path Path) PathExplanation {
	byStep := make(map[string][]Vulnerability, len(path.Vulnerabilities))
	for _, vulnerability := range path.Vulnerabilities {
		byStep[vulnerability.StepURN] = append(byStep[vulnerability.StepURN], vulnerability)
	}
	steps := []StepNode{{Node: path.PublicPrincipal, Role: StepRoleEntry}}
	seen := map[string]struct{}{path.PublicPrincipal.URN: {}}
	appendStep := func(node NodeRef, role string) {
		if _, ok := seen[node.URN]; ok || node.URN == "" {
			return
		}
		seen[node.URN] = struct{}{}
		steps = append(steps, StepNode{Node: node, Role: role, Vulnerabilities: byStep[node.URN]})
	}
	appendStep(path.ExposedResource, StepRoleExposed)
	for _, hop := range path.Risk.Hops {
		role := StepRoleTraversal
		switch hop.To.URN {
		case path.Principal.URN:
			role = StepRolePrincipal
		case path.Permission.URN:
			role = StepRolePermission
		}
		appendStep(hop.To, role)
	}
	appendStep(path.Principal, StepRolePrincipal)
	appendStep(path.Permission, StepRolePermission)
	return PathExplanation{
		Summary:     pathSummary(path),
		Risk:        path.Risk,
		Steps:       steps,
		Remediation: pathRemediation(path),
		Path:        path,
	}
}

func pathSummary(path Path) string {
	var builder strings.Builder
	fmt.Fprintf(&builder, "%s can reach %s", nodeName(path.PublicPrincipal), nodeName(path.ExposedResource))
	if count := path.Risk.VulnerabilityCount; count > 0 {
		fmt.Fprintf(&builder, " (%d open %s, %d exploitable)", count, plural(count, "vulnerability", "vulnerabilities"), path.Risk.ExploitableVulnerabilities)
	}
	if len(path.RelationChain) > 0 {
		fmt.Fprintf(&builder, ", which reaches %s via %s", nodeName(path.Principal), strings.Join(path.RelationChain, " -> "))
	}
	fmt.Fprintf(&builder, "; %s holds %s on %s in %s. Risk %d (%s).",
		nodeName(path.Principal), path.AccessRelation, nodeName(path.Permission), nodeName(path.CloudAccount), path.Risk.Score, path.Risk.Level)
	return builder.String()
}

func pathRemediation(path Path) []Remediation {
	remediation := []Remediation{}
	for _, vulnerability := range uniqueVulnerabilities(path.Vulnerabilities) {
		if len(remediation) >= maxRemediationVulnerabilities {
			break
		}
		if !vulnerability.Exploitable {
			continue
		}
		description := fmt.Sprintf("Remediate %s on %s", vulnerability.ID, nodeName(vulnerability.Carrier))
		if vulnerability.Package != "" && vulnerability.FixedVersion != "" {
			description = fmt.Sprintf("Upgrade %s to %s on %s to fix %s", vulnerability.Package, vulnerability.FixedVersion, nodeName(vulnerability.Carrier), vulnerability.ID)
		} else if vulnerability.Package != "" {
			description = fmt.Sprintf("Remediate %s in %s on %s", vulnerability.ID, vulnerability.Package, nodeName(vulnerability.Carrier))
		}
		remediation = append(remediation, Remediation{Kind: "patch_vulnerability", Description: description, TargetURN: vulnerability.Carrier.URN})
	}
	remediation = append(remediation,
		Remediation{Kind: "remove_exposure", Description: fmt.Sprintf("Remove public reachability of %s", nodeName(path.ExposedResource)), TargetURN: path.ExposedResource.URN},
		Remediation{Kind: "reduce_privilege", Description: fmt.Sprintf("Remove %s from %s on %s", path.AccessRelation, nodeName(path.Principal), nodeName(path.Permission)), TargetURN: path.Principal.URN},
	)
	return remediation
}

func nodeName(node NodeRef) string {
	return firstNonEmpty(node.Label, node.URN)
}

func plural(count int, singular, pluralForm string) string {
	if count == 1 {
		return singular
	}
	return pluralForm
}

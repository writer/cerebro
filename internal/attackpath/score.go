package attackpath

import (
	"strings"

	"github.com/writer/cerebro/internal/assetrisk"
	"github.com/writer/cerebro/internal/graphpaths"
	"github.com/writer/cerebro/internal/ports"
)

// Score bases record where each hop probability came from.
const (
	ScoreBasisModel        = "model"
	ScoreBasisModelExploit = "model_exploit"
	ScoreBasisStructural   = "structural"
)

// Risk scores one attack path with the tenant's asset risk model, the same
// model the asset risk scoring page edits.
//
//	probability = P(reach) x product of P(traversal hop) x P(access)
//	score       = round(100 x probability x value), level from model thresholds
//
// The reach hop uses the model's can_reach relation. When that relation
// requires exploitation (the default), its probability is multiplied by the
// combined exploit probability of the path's open workload vulnerabilities,
// falling back to the model's no-known-vulnerability floor. Traversal and
// access hops use the model's relation probability; relations the model does
// not weight are structural (attached_to, depends_on, ...) and carry 1. Value
// is the higher asset value of the principal and the permission it reaches.
// Countermeasures are not applied because path nodes carry no attributes.
type Risk struct {
	Score                      int      `json:"score"`
	Level                      string   `json:"level"`
	Probability                float64  `json:"probability"`
	Value                      float64  `json:"value"`
	ValueDrivers               []string `json:"value_drivers,omitempty"`
	ExploitProbability         float64  `json:"exploit_probability"`
	VulnerabilityCount         int      `json:"vulnerability_count"`
	ExploitableVulnerabilities int      `json:"exploitable_vulnerabilities"`
	KnownExploited             int      `json:"known_exploited_vulnerabilities"`
	Hops                       []Hop    `json:"hops"`
	ModelVersion               string   `json:"model_version"`
}

// Hop is one scored step of the attacker's movement along the path.
type Hop struct {
	From        NodeRef `json:"from"`
	Relation    string  `json:"relation"`
	To          NodeRef `json:"to"`
	Probability float64 `json:"probability"`
	Basis       string  `json:"basis"`
}

// ScorePath scores one attack path. It is deterministic for a given path and
// model so callers can sort and compare scores.
func ScorePath(model ports.AssetRiskModel, modelVersion string, path Path) Risk {
	risk := Risk{ModelVersion: modelVersion}
	exposed := assetrisk.AssessEntity(model, ports.CatalogEntity{
		URN:        path.ExposedResource.URN,
		EntityType: path.ExposedResource.EntityType,
		Label:      path.ExposedResource.Label,
	}, uniqueVulnerabilityInputs(path.Vulnerabilities), true)
	risk.ExploitProbability = exposed.ExploitProbability
	risk.VulnerabilityCount = exposed.VulnerabilityCount
	for _, vulnerability := range uniqueVulnerabilities(path.Vulnerabilities) {
		if vulnerability.Exploitable {
			risk.ExploitableVulnerabilities++
		}
		if vulnerability.KnownExploited {
			risk.KnownExploited++
		}
	}

	probability := 1.0
	addHop := func(from NodeRef, relation string, to NodeRef, target assetrisk.NodeAssessment) {
		hop := Hop{From: from, Relation: relation, To: to, Probability: 1, Basis: ScoreBasisStructural}
		if weighted, ok := model.Relations[strings.TrimSpace(relation)]; ok {
			hop.Probability = assetrisk.StepProbability(weighted, target)
			hop.Basis = ScoreBasisModel
			if weighted.RequiresExploit {
				hop.Basis = ScoreBasisModelExploit
			}
		}
		probability *= hop.Probability
		risk.Hops = append(risk.Hops, hop)
	}
	unexploited := assetrisk.NodeAssessment{CountermeasureFactor: 1, ExploitProbability: 1}
	exposedTarget := assetrisk.NodeAssessment{CountermeasureFactor: 1, ExploitProbability: exposed.ExploitProbability}
	addHop(path.PublicPrincipal, firstNonEmpty(path.ReachRelation, "can_reach"), path.ExposedResource, exposedTarget)
	for _, edge := range path.TraversalEdges {
		from, to := edge.From, edge.To
		if strings.TrimSpace(edge.Direction) == graphpaths.CloudExposurePrivilegeTraversalDirectionReverse {
			from, to = to, from
		}
		addHop(from, edge.Relation, to, unexploited)
	}
	addHop(path.Principal, path.AccessRelation, path.Permission, unexploited)

	principalValue, principalDrivers := assetrisk.AssetValue(model, ports.CatalogEntity{URN: path.Principal.URN, EntityType: path.Principal.EntityType})
	permissionValue, permissionDrivers := assetrisk.AssetValue(model, ports.CatalogEntity{URN: path.Permission.URN, EntityType: path.Permission.EntityType})
	risk.Value, risk.ValueDrivers = principalValue, prefixDrivers("principal", principalDrivers)
	if permissionValue > principalValue {
		risk.Value, risk.ValueDrivers = permissionValue, prefixDrivers("permission", permissionDrivers)
	}
	risk.Probability = probability
	risk.Score = assetrisk.Score(probability, risk.Value)
	risk.Level = assetrisk.Level(model, risk.Score)
	return risk
}

func uniqueVulnerabilities(vulnerabilities []Vulnerability) []Vulnerability {
	seen := make(map[string]struct{}, len(vulnerabilities))
	unique := make([]Vulnerability, 0, len(vulnerabilities))
	for _, vulnerability := range vulnerabilities {
		if _, ok := seen[vulnerability.URN]; ok {
			continue
		}
		seen[vulnerability.URN] = struct{}{}
		unique = append(unique, vulnerability)
	}
	return unique
}

func prefixDrivers(prefix string, drivers []string) []string {
	prefixed := make([]string, 0, len(drivers))
	for _, driver := range drivers {
		prefixed = append(prefixed, prefix+":"+driver)
	}
	return prefixed
}

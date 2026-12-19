package provenance

import (
	"sort"
	"strings"
	"time"
)

// Attribute names are a shared contract with inventory consumers.
const (
	AttributeClass      = "provenance_class"
	AttributeTool       = "provenance_tool"
	AttributeStack      = "provenance_stack"
	AttributeRepository = "provenance_repository"
	AttributeActor      = "provenance_actor"
	AttributeEvidence   = "provenance_evidence"
)

// Provenance classes.
const (
	ClassGitOps          = "gitops"
	ClassIaCUnattributed = "iac_unattributed"
	ClassManual          = "manual"
	ClassUnknown         = "unknown"
)

// Provenance tools.
const (
	ToolPulumi         = "pulumi"
	ToolTerraform      = "terraform"
	ToolCloudFormation = "cloudformation"
	ToolCDK            = "cdk"
	ToolGitHubActions  = "github_actions"
	ToolConsole        = "console"
	ToolCLI            = "cli"
	ToolUnknown        = "unknown"
)

// Evidence labels.
const (
	EvidenceDeployedFrom       = "link:deployed_from"
	EvidenceCloudFormationRes  = "resource:cloudformation_stack"
	EvidenceGitHubOIDCRole     = "cloudtrail:github_oidc_role"
	EvidenceCIOIDCRole         = "cloudtrail:ci_oidc_role"
	EvidenceGitHubOIDCTrust    = "trust:github_oidc"
	EvidenceHumanWrite         = "cloudtrail:human_write"
	EvidenceDrift              = "drift:human_write_after_iac"
	EvidenceHumanIaCApply      = "cloudtrail:human_iac_apply"
	EvidenceCloudFormationSvc  = "cloudtrail:cloudformation_service"
	EvidenceIaCUserAgent       = "cloudtrail:iac_user_agent"
	EvidenceNoAttributableData = "none"
)

// Change is one attributed CloudTrail write against a resource.
type Change struct {
	At             time.Time `json:"at"`
	ActorClass     string    `json:"actor_class"`
	ActorID        string    `json:"actor_id,omitempty"`
	PrincipalURN   string    `json:"principal_urn,omitempty"`
	EventName      string    `json:"event_name,omitempty"`
	UserAgentClass string    `json:"user_agent_class,omitempty"`
	OIDCProvider   string    `json:"oidc_provider,omitempty"`
	// Repositories are the concrete GitHub repositories the acting role trusts.
	Repositories []string `json:"repositories,omitempty"`
}

// Facts is everything the classifier may consider for one resource.
type Facts struct {
	Tags                  map[string]string
	IsCloudFormationStack bool
	ResourceName          string
	StackRepositories     []string
	Changes               []Change
}

// Result is the computed provenance of one resource.
type Result struct {
	Class      string    `json:"class"`
	Tool       string    `json:"tool"`
	Stack      string    `json:"stack,omitempty"`
	Repository string    `json:"repository,omitempty"`
	Actor      string    `json:"actor,omitempty"`
	Evidence   []string  `json:"evidence"`
	Marker     IaCMarker `json:"-"`
}

// Attributes renders the result with the contract attribute names.
func (r Result) Attributes() map[string]string {
	return map[string]string{
		AttributeClass:      r.Class,
		AttributeTool:       r.Tool,
		AttributeStack:      r.Stack,
		AttributeRepository: r.Repository,
		AttributeActor:      r.Actor,
		AttributeEvidence:   strings.Join(r.Evidence, ","),
	}
}

// ClassifyAttributes is the tag-only fallback for consumers that only hold
// resource attributes (for example inventory rows without relation reads).
func ClassifyAttributes(attributes map[string]string) Result {
	return Classify(Facts{Tags: DecodeTags(attributes["tags"]), ResourceName: attributes["resource_name"]})
}

// Classify derives provenance from IaC markers and attributed writes:
//   - gitops: IaC markers plus a CI/OIDC write or a repository link, with no
//     later direct human write; or a latest write by a CI OIDC role.
//   - iac_unattributed: IaC markers or IaC engine writes without a repository
//     or CI link.
//   - manual: the latest attributable write is a direct human write; with IaC
//     markers this is drift.
//   - unknown: anything else. Unknown is never treated as manual.
func Classify(facts Facts) Result {
	marker := DetectIaC(facts.Tags)
	if facts.IsCloudFormationStack && marker.Tool == "" {
		marker.Tool, marker.StackName = ToolCloudFormation, strings.TrimSpace(facts.ResourceName)
		marker.Evidence = append(marker.Evidence, EvidenceCloudFormationRes)
	}
	result := Result{Class: ClassUnknown, Tool: ToolUnknown, Marker: marker, Evidence: append([]string(nil), marker.Evidence...)}
	repository := marker.Repository
	if repository == "" && len(facts.StackRepositories) == 1 {
		repository = facts.StackRepositories[0]
		result.Evidence = append(result.Evidence, EvidenceDeployedFrom)
	}
	lastHuman, lastAutomated := latestChanges(facts.Changes)
	humanAfterAutomation := lastHuman != nil && (lastAutomated == nil || lastHuman.At.After(lastAutomated.At))
	if marker.Tool != "" {
		result.Tool, result.Stack = marker.Tool, marker.StackLabel()
		switch {
		case humanAfterAutomation:
			result.Class, result.Tool, result.Actor = ClassManual, ManualTool(lastHuman.ActorClass, lastHuman.UserAgentClass), lastHuman.ActorID
			result.Evidence = append(result.Evidence, EvidenceHumanWrite, EvidenceDrift)
		case lastAutomated != nil && lastAutomated.ActorClass == ActorCIOIDC:
			result.Class, result.Actor = ClassGitOps, lastAutomated.ActorID
			result.Evidence = append(result.Evidence, ciEvidence(*lastAutomated)...)
			if repository == "" {
				repository = singleRepository(lastAutomated.Repositories)
			}
		case lastAutomated != nil && lastAutomated.ActorClass == ActorHumanIaC:
			result.Class, result.Actor = ClassIaCUnattributed, lastAutomated.ActorID
			result.Evidence = append(result.Evidence, EvidenceHumanIaCApply)
		case repository != "":
			result.Class = ClassGitOps
		default:
			result.Class = ClassIaCUnattributed
		}
		result.Repository = RepositoryReference(repository)
		return finalize(result)
	}
	switch {
	case humanAfterAutomation:
		result.Class, result.Tool, result.Actor = ClassManual, ManualTool(lastHuman.ActorClass, lastHuman.UserAgentClass), lastHuman.ActorID
		result.Evidence = append(result.Evidence, EvidenceHumanWrite)
	case lastAutomated == nil:
	case lastAutomated.ActorClass == ActorCIOIDC:
		result.Class, result.Actor = ClassGitOps, lastAutomated.ActorID
		result.Tool = ToolGitHubActions
		if lastAutomated.OIDCProvider != "" && lastAutomated.OIDCProvider != OIDCProviderGitHubActions {
			result.Tool = ToolUnknown
		}
		result.Evidence = append(result.Evidence, ciEvidence(*lastAutomated)...)
		repository = firstNonEmpty(repository, singleRepository(lastAutomated.Repositories))
	case lastAutomated.ActorClass == ActorIaCService:
		result.Class, result.Tool, result.Actor = ClassIaCUnattributed, ToolCloudFormation, lastAutomated.ActorID
		result.Evidence = append(result.Evidence, EvidenceCloudFormationSvc)
	default:
		result.Class, result.Tool, result.Actor = ClassIaCUnattributed, toolForUserAgent(lastAutomated.UserAgentClass), lastAutomated.ActorID
		if lastAutomated.ActorClass == ActorHumanIaC {
			result.Evidence = append(result.Evidence, EvidenceHumanIaCApply)
		} else {
			result.Evidence = append(result.Evidence, EvidenceIaCUserAgent)
		}
	}
	result.Repository = RepositoryReference(repository)
	return finalize(result)
}

func ciEvidence(change Change) []string {
	if change.OIDCProvider != "" && change.OIDCProvider != OIDCProviderGitHubActions {
		return []string{EvidenceCIOIDCRole}
	}
	evidence := []string{EvidenceGitHubOIDCRole}
	if len(change.Repositories) > 0 {
		evidence = append(evidence, EvidenceGitHubOIDCTrust)
	}
	return evidence
}

func singleRepository(repositories []string) string {
	if len(repositories) == 1 {
		return repositories[0]
	}
	return ""
}

func toolForUserAgent(class string) string {
	switch class {
	case UserAgentTerraform:
		return ToolTerraform
	case UserAgentPulumi:
		return ToolPulumi
	case UserAgentCDK:
		return ToolCDK
	case UserAgentCloudFormation:
		return ToolCloudFormation
	default:
		return ToolUnknown
	}
}

func latestChanges(changes []Change) (*Change, *Change) {
	sorted := append([]Change(nil), changes...)
	sort.SliceStable(sorted, func(i, j int) bool { return sorted[i].At.Before(sorted[j].At) })
	var lastHuman, lastAutomated *Change
	for index := range sorted {
		change := &sorted[index]
		switch {
		case IsHumanActor(change.ActorClass):
			lastHuman = change
		case IsAutomatedIaCActor(change.ActorClass):
			lastAutomated = change
		}
	}
	return lastHuman, lastAutomated
}

func finalize(result Result) Result {
	result.Evidence = uniqueStable(result.Evidence)
	if len(result.Evidence) == 0 {
		result.Evidence = []string{EvidenceNoAttributableData}
	}
	return result
}

func uniqueStable(values []string) []string {
	seen := make(map[string]struct{}, len(values))
	out := make([]string, 0, len(values))
	for _, value := range values {
		if value = strings.TrimSpace(value); value == "" {
			continue
		}
		if _, ok := seen[value]; ok {
			continue
		}
		seen[value] = struct{}{}
		out = append(out, value)
	}
	return out
}

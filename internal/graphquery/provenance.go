package graphquery

import (
	"context"
	"encoding/json"
	"fmt"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/writer/cerebro/internal/fabriccontract"
	"github.com/writer/cerebro/internal/panicsafe"
	"github.com/writer/cerebro/internal/ports"
	"github.com/writer/cerebro/internal/provenance"
)

const (
	defaultProvenanceResourceLimit = 500
	maxProvenanceResourceLimit     = 2000
	maxProvenanceChangeLookups     = 500
	maxProvenanceChangesPerEntity  = 25
	maxProvenanceTrustLookups      = 100
	maxProvenanceTrustsPerRole     = 50
	maxProvenanceStackLookups      = 200
	maxProvenanceReposPerStack     = 10
	maxProvenanceExplainStacks     = 10
	provenanceLookupConcurrency    = 8
)

var provenanceProviderPattern = regexp.MustCompile(`^[a-z][a-z0-9_]{0,31}$`)

// ProvenanceSummaryRequest bounds a provenance rollup over one provider's
// cloud resources.
type ProvenanceSummaryRequest struct {
	TenantID               string
	ApplicationWorkspaceID string
	Account                string
	Provider               string
	Tool                   string
	Class                  string
	Limit                  int
}

type ProvenanceSummaryFilters struct {
	Account  string `json:"account,omitempty"`
	Provider string `json:"provider"`
	Tool     string `json:"tool,omitempty"`
	Class    string `json:"class,omitempty"`
	Limit    int    `json:"limit"`
}

type ProvenanceCounts struct {
	Resources int            `json:"resources"`
	ByClass   map[string]int `json:"by_class"`
	ByTool    map[string]int `json:"by_tool"`
}

type ProvenanceStackSummary struct {
	StackURN   string           `json:"stack_urn,omitempty"`
	Stack      string           `json:"stack"`
	Tool       string           `json:"tool"`
	Repository string           `json:"repository,omitempty"`
	Counts     ProvenanceCounts `json:"counts"`
}

type ProvenanceAccountSummary struct {
	Account string                   `json:"account"`
	Counts  ProvenanceCounts         `json:"counts"`
	Stacks  []ProvenanceStackSummary `json:"stacks"`
}

// ProvenanceCompleteness reports every bounded read that may hide data.
type ProvenanceCompleteness struct {
	ResourcesTruncated bool `json:"resources_truncated"`
	ChangesTruncated   bool `json:"changes_truncated"`
	TrustsTruncated    bool `json:"trusts_truncated"`
	StacksTruncated    bool `json:"stacks_truncated"`
}

type ProvenanceSummaryResult struct {
	TenantID      string                     `json:"tenant_id"`
	GraphRevision uint64                     `json:"graph_revision"`
	Filters       ProvenanceSummaryFilters   `json:"filters"`
	Totals        ProvenanceCounts           `json:"totals"`
	Accounts      []ProvenanceAccountSummary `json:"accounts"`
	Completeness  ProvenanceCompleteness     `json:"completeness"`
}

type ProvenanceExplainRequest struct {
	TenantID               string
	ApplicationWorkspaceID string
	URN                    string
}

type ProvenanceChange struct {
	PrincipalURN   string   `json:"principal_urn"`
	PrincipalLabel string   `json:"principal_label,omitempty"`
	ActorClass     string   `json:"actor_class"`
	ActorID        string   `json:"actor_id,omitempty"`
	EventName      string   `json:"event_name,omitempty"`
	ChangeType     string   `json:"change_type,omitempty"`
	UserAgentClass string   `json:"user_agent_class,omitempty"`
	OIDCProvider   string   `json:"oidc_provider,omitempty"`
	At             string   `json:"at,omitempty"`
	Repositories   []string `json:"repositories,omitempty"`
}

type ProvenanceStackRef struct {
	URN          string   `json:"urn"`
	Label        string   `json:"label"`
	Tool         string   `json:"tool,omitempty"`
	Relation     string   `json:"relation"`
	Repositories []string `json:"repositories,omitempty"`
}

type ProvenanceExplainResult struct {
	TenantID      string                 `json:"tenant_id"`
	GraphRevision uint64                 `json:"graph_revision"`
	Resource      GraphEntityRef         `json:"resource"`
	Account       string                 `json:"account,omitempty"`
	Provenance    provenance.Result      `json:"provenance"`
	Attributes    map[string]string      `json:"attributes"`
	Stacks        []ProvenanceStackRef   `json:"stacks"`
	Changes       []ProvenanceChange     `json:"changes"`
	Completeness  ProvenanceCompleteness `json:"completeness"`
}

type provenanceReader struct {
	catalog   ports.EntityCatalogStore
	tenantID  string
	workspace string
}

// GetProvenanceSummary classifies a bounded page of cloud resources and rolls
// them up by account and IaC stack. Classification happens at read time
// because it combines facts projected from different source events.
func (s *Service) GetProvenanceSummary(ctx context.Context, request ProvenanceSummaryRequest) (*ProvenanceSummaryResult, error) {
	if s == nil || s.catalog == nil {
		return nil, ErrRuntimeUnavailable
	}
	tenantID := strings.TrimSpace(request.TenantID)
	if tenantID == "" {
		return nil, fmt.Errorf("%w: tenant_id is required", ErrInvalidRequest)
	}
	filters, err := normalizeProvenanceFilters(request)
	if err != nil {
		return nil, err
	}
	reader := provenanceReader{catalog: s.catalog, tenantID: tenantID, workspace: strings.TrimSpace(request.ApplicationWorkspaceID)}
	page, err := s.catalog.ListEntities(ctx, ports.EntityCatalogPageRequest{
		Filter: ports.EntityCatalogFilter{
			TenantID:               tenantID,
			ApplicationWorkspaceID: reader.workspace,
			IncludeKindPrefixes:    []string{filters.Provider + "."},
			RelationCounts: &ports.EntityRelationCountFilter{
				Directions: []ports.EntityRelationDirection{ports.EntityRelationOutgoing},
				Relations:  []string{fabriccontract.RelationChangedBy},
			},
		},
		Limit: filters.Limit,
	})
	if err != nil {
		return nil, err
	}
	if page == nil || page.TenantID != tenantID {
		return nil, fmt.Errorf("%w: entity catalog returned an invalid tenant", ErrRuntimeUnavailable)
	}
	result := &ProvenanceSummaryResult{
		TenantID: tenantID, GraphRevision: page.GraphRevision, Filters: filters,
		Totals: newProvenanceCounts(), Accounts: []ProvenanceAccountSummary{},
		Completeness: ProvenanceCompleteness{ResourcesTruncated: page.Truncated || len(page.Entities) > filters.Limit},
	}
	changed := map[string]bool{}
	for _, count := range page.RelationCounts {
		if count.Direction == ports.EntityRelationOutgoing && count.Relation == fabriccontract.RelationChangedBy && count.Count > 0 {
			changed[count.AgentKey] = true
		}
	}
	resources := make([]ports.CatalogEntity, 0, len(page.Entities))
	for index, entity := range page.Entities {
		if index >= filters.Limit {
			break
		}
		if !isProvenanceResource(entity, filters.Provider) {
			continue
		}
		if filters.Account != "" && provenanceAccount(entity.Attributes) != filters.Account {
			continue
		}
		resources = append(resources, entity)
	}
	changeLookups := make([]string, 0, len(resources))
	stackLookups := []string{}
	seenStacks := map[string]bool{}
	for _, entity := range resources {
		if changed[entity.URN] {
			changeLookups = append(changeLookups, entity.URN)
		}
		if stackURN := strings.TrimSpace(entity.Attributes["iac_stack_urn"]); stackURN != "" && !seenStacks[stackURN] {
			seenStacks[stackURN] = true
			stackLookups = append(stackLookups, stackURN)
		}
	}
	if len(changeLookups) > maxProvenanceChangeLookups {
		changeLookups, result.Completeness.ChangesTruncated = changeLookups[:maxProvenanceChangeLookups], true
	}
	if len(stackLookups) > maxProvenanceStackLookups {
		stackLookups, result.Completeness.StacksTruncated = stackLookups[:maxProvenanceStackLookups], true
	}
	changes, changesTruncated, err := reader.changesFor(ctx, changeLookups)
	if err != nil {
		return nil, err
	}
	result.Completeness.ChangesTruncated = result.Completeness.ChangesTruncated || changesTruncated
	trusts, trustsTruncated, err := reader.trustsFor(ctx, ciPrincipals(changes))
	if err != nil {
		return nil, err
	}
	result.Completeness.TrustsTruncated = trustsTruncated
	stackRepos, stacksTruncated, err := reader.stackRepositories(ctx, stackLookups)
	if err != nil {
		return nil, err
	}
	result.Completeness.StacksTruncated = result.Completeness.StacksTruncated || stacksTruncated

	accounts := map[string]*ProvenanceAccountSummary{}
	stacks := map[string]map[string]*ProvenanceStackSummary{}
	for _, entity := range resources {
		stackURN := strings.TrimSpace(entity.Attributes["iac_stack_urn"])
		classified := provenance.Classify(provenanceFacts(entity, stackRepos[stackURN], attachTrusts(changes[entity.URN], trusts)))
		if filters.Class != "" && classified.Class != filters.Class {
			continue
		}
		if filters.Tool != "" && classified.Tool != filters.Tool {
			continue
		}
		account := firstNonEmptyString(provenanceAccount(entity.Attributes), "unknown")
		summary := accounts[account]
		if summary == nil {
			summary = &ProvenanceAccountSummary{Account: account, Counts: newProvenanceCounts()}
			accounts[account] = summary
			stacks[account] = map[string]*ProvenanceStackSummary{}
		}
		key := firstNonEmptyString(stackURN, "tool:"+classified.Tool)
		stack := stacks[account][key]
		if stack == nil {
			stack = &ProvenanceStackSummary{StackURN: stackURN, Stack: classified.Stack, Tool: firstNonEmptyString(entity.Attributes["iac_tool"], classified.Tool), Counts: newProvenanceCounts()}
			if stackURN == "" {
				stack.Stack = ""
			}
			stacks[account][key] = stack
		}
		if stack.Repository == "" && stackURN != "" {
			stack.Repository = classified.Repository
		}
		result.Totals.add(classified)
		summary.Counts.add(classified)
		stack.Counts.add(classified)
	}
	for account, summary := range accounts {
		for _, stack := range stacks[account] {
			summary.Stacks = append(summary.Stacks, *stack)
		}
		sort.Slice(summary.Stacks, func(i, j int) bool {
			left, right := summary.Stacks[i], summary.Stacks[j]
			if left.Counts.Resources != right.Counts.Resources {
				return left.Counts.Resources > right.Counts.Resources
			}
			if left.Stack != right.Stack {
				return left.Stack < right.Stack
			}
			return left.Tool < right.Tool
		})
		result.Accounts = append(result.Accounts, *summary)
	}
	sort.Slice(result.Accounts, func(i, j int) bool { return result.Accounts[i].Account < result.Accounts[j].Account })
	return result, nil
}

// ExplainProvenance returns the classification for one resource with the
// stack, change, and repository-trust evidence behind it.
func (s *Service) ExplainProvenance(ctx context.Context, request ProvenanceExplainRequest) (*ProvenanceExplainResult, error) {
	if s == nil || s.catalog == nil {
		return nil, ErrRuntimeUnavailable
	}
	tenantID := strings.TrimSpace(request.TenantID)
	urn := strings.TrimSpace(request.URN)
	if tenantID == "" {
		return nil, fmt.Errorf("%w: tenant_id is required", ErrInvalidRequest)
	}
	if err := validateCerebroURN(urn); err != nil {
		return nil, err
	}
	reader := provenanceReader{catalog: s.catalog, tenantID: tenantID, workspace: strings.TrimSpace(request.ApplicationWorkspaceID)}
	page, err := s.catalog.ListEntities(ctx, ports.EntityCatalogPageRequest{Filter: ports.EntityCatalogFilter{
		TenantID: tenantID, ApplicationWorkspaceID: reader.workspace, ExactAgentKey: urn,
	}, Limit: 1})
	if err != nil {
		return nil, err
	}
	if page == nil || page.TenantID != tenantID {
		return nil, fmt.Errorf("%w: entity catalog returned an invalid tenant", ErrRuntimeUnavailable)
	}
	if len(page.Entities) != 1 || page.Entities[0].URN != urn {
		return nil, ports.ErrGraphEntityNotFound
	}
	entity := page.Entities[0]
	result := &ProvenanceExplainResult{
		TenantID: tenantID, GraphRevision: page.GraphRevision,
		Resource: GraphEntityRef{URN: entity.URN, EntityType: entity.EntityType, Label: entity.Label},
		Account:  provenanceAccount(entity.Attributes), Stacks: []ProvenanceStackRef{}, Changes: []ProvenanceChange{},
	}
	changes, changesTruncated, err := reader.changesFor(ctx, []string{urn})
	if err != nil {
		return nil, err
	}
	trusts, trustsTruncated, err := reader.trustsFor(ctx, ciPrincipals(changes))
	if err != nil {
		return nil, err
	}
	stackRelations, err := reader.relations(ctx, urn, []string{fabriccontract.RelationManagedBy, fabriccontract.RelationRepresents}, maxProvenanceExplainStacks)
	if err != nil {
		return nil, err
	}
	stackURNs := []string{}
	for _, relation := range stackRelations.Relations {
		if relation.Entity.EntityType == fabriccontract.EntityTypeIaCStack {
			stackURNs = append(stackURNs, relation.Entity.URN)
		}
	}
	stackRepos, stacksTruncated, err := reader.stackRepositories(ctx, stackURNs)
	if err != nil {
		return nil, err
	}
	allStackRepos := []string{}
	for _, relation := range stackRelations.Relations {
		if relation.Entity.EntityType != fabriccontract.EntityTypeIaCStack {
			continue
		}
		repos := stackRepos[relation.Entity.URN]
		allStackRepos = append(allStackRepos, repos...)
		result.Stacks = append(result.Stacks, ProvenanceStackRef{
			URN: relation.Entity.URN, Label: relation.Entity.Label, Tool: relation.Entity.Attributes["tool"],
			Relation: relation.Relation, Repositories: repos,
		})
	}
	attributed := attachTrusts(changes[urn], trusts)
	for _, change := range attributed {
		result.Changes = append(result.Changes, change.view)
	}
	sort.SliceStable(result.Changes, func(i, j int) bool { return result.Changes[i].At > result.Changes[j].At })
	result.Provenance = provenance.Classify(provenanceFacts(entity, uniqueSortedStrings(allStackRepos), attributed))
	result.Attributes = result.Provenance.Attributes()
	result.Completeness = ProvenanceCompleteness{
		ChangesTruncated: changesTruncated, TrustsTruncated: trustsTruncated,
		StacksTruncated: stacksTruncated || stackRelations.Truncated,
	}
	return result, nil
}

func normalizeProvenanceFilters(request ProvenanceSummaryRequest) (ProvenanceSummaryFilters, error) {
	filters := ProvenanceSummaryFilters{
		Account:  strings.TrimSpace(request.Account),
		Provider: strings.ToLower(strings.TrimSpace(request.Provider)),
		Tool:     strings.ToLower(strings.TrimSpace(request.Tool)),
		Class:    strings.ToLower(strings.TrimSpace(request.Class)),
		Limit:    request.Limit,
	}
	if filters.Provider == "" {
		filters.Provider = "aws"
	}
	if !provenanceProviderPattern.MatchString(filters.Provider) {
		return filters, fmt.Errorf("%w: provider must be a lowercase provider key", ErrInvalidRequest)
	}
	if filters.Class != "" && !containsString(provenanceClasses, filters.Class) {
		return filters, fmt.Errorf("%w: class must be one of %s", ErrInvalidRequest, strings.Join(provenanceClasses, ", "))
	}
	if filters.Tool != "" && !containsString(provenanceTools, filters.Tool) {
		return filters, fmt.Errorf("%w: tool must be one of %s", ErrInvalidRequest, strings.Join(provenanceTools, ", "))
	}
	switch {
	case filters.Limit <= 0:
		filters.Limit = defaultProvenanceResourceLimit
	case filters.Limit > maxProvenanceResourceLimit:
		filters.Limit = maxProvenanceResourceLimit
	}
	return filters, nil
}

var (
	provenanceClasses = []string{provenance.ClassGitOps, provenance.ClassIaCUnattributed, provenance.ClassManual, provenance.ClassUnknown}
	provenanceTools   = []string{provenance.ToolPulumi, provenance.ToolTerraform, provenance.ToolCloudFormation, provenance.ToolCDK, provenance.ToolGitHubActions, provenance.ToolConsole, provenance.ToolCLI, provenance.ToolUnknown}
)

// isProvenanceResource keeps provider-projected cloud resources (asset and
// component surfaces) and drops identities, signals, aliases, and raw records.
func isProvenanceResource(entity ports.CatalogEntity, provider string) bool {
	if !strings.EqualFold(strings.TrimSpace(entity.Attributes["resource_provider"]), provider) {
		return false
	}
	switch InventorySurfaceForEntityType(entity.EntityType) {
	case InventorySurfaceAsset, InventorySurfaceComponent:
		return true
	default:
		return false
	}
}

func provenanceAccount(attributes map[string]string) string {
	for _, key := range []string{"aws_account_id", "account_id", "domain"} {
		if value := strings.TrimSpace(attributes[key]); isAWSAccountNumber(value) {
			return value
		}
	}
	for _, key := range []string{"resource_arn", "arn", "resource_id"} {
		if parts := strings.SplitN(strings.TrimSpace(attributes[key]), ":", 6); len(parts) == 6 && parts[0] == "arn" && isAWSAccountNumber(parts[4]) {
			return parts[4]
		}
	}
	return ""
}

func isAWSAccountNumber(value string) bool {
	if len(value) != 12 {
		return false
	}
	for _, r := range value {
		if r < '0' || r > '9' {
			return false
		}
	}
	return true
}

func newProvenanceCounts() ProvenanceCounts {
	return ProvenanceCounts{ByClass: map[string]int{}, ByTool: map[string]int{}}
}

func (c *ProvenanceCounts) add(result provenance.Result) {
	c.Resources++
	c.ByClass[result.Class]++
	c.ByTool[result.Tool]++
}

type attributedChange struct {
	change provenance.Change
	view   ProvenanceChange
}

func provenanceFacts(entity ports.CatalogEntity, stackRepositories []string, changes []attributedChange) provenance.Facts {
	facts := provenance.Facts{
		Tags:                  provenance.DecodeTags(entity.Attributes["tags"]),
		IsCloudFormationStack: entity.EntityType == "aws.cloudformation.stack",
		ResourceName:          firstNonEmptyString(entity.Attributes["resource_name"], entity.Label),
		StackRepositories:     stackRepositories,
	}
	for _, change := range changes {
		facts.Changes = append(facts.Changes, change.change)
	}
	return facts
}

func ciPrincipals(changes map[string][]attributedChange) []string {
	seen := map[string]bool{}
	principals := []string{}
	for _, list := range changes {
		for _, change := range list {
			if change.change.ActorClass == provenance.ActorCIOIDC && !seen[change.change.PrincipalURN] {
				seen[change.change.PrincipalURN] = true
				principals = append(principals, change.change.PrincipalURN)
			}
		}
	}
	sort.Strings(principals)
	return principals
}

func attachTrusts(changes []attributedChange, trusts map[string][]string) []attributedChange {
	out := make([]attributedChange, 0, len(changes))
	for _, change := range changes {
		if repos := trusts[change.change.PrincipalURN]; len(repos) > 0 && change.change.ActorClass == provenance.ActorCIOIDC {
			change.change.Repositories = repos
			change.view.Repositories = repos
		}
		out = append(out, change)
	}
	return out
}

func (r provenanceReader) relations(ctx context.Context, urn string, relations []string, limit int) (*ports.EntityRelationPage, error) {
	page, err := r.catalog.ListEntityRelations(ctx, ports.EntityRelationPageRequest{
		TenantID: r.tenantID, AgentKey: urn, Directions: []ports.EntityRelationDirection{ports.EntityRelationOutgoing},
		Relations: relations, NeighborApplicationWorkspaceID: r.workspace, Limit: limit,
	})
	if err != nil {
		return nil, err
	}
	if page == nil || page.TenantID != r.tenantID {
		return nil, fmt.Errorf("%w: entity relations returned an invalid tenant", ErrRuntimeUnavailable)
	}
	return page, nil
}

// forEach runs bounded-concurrency relation reads keyed by URN.
func (r provenanceReader) forEach(ctx context.Context, urns []string, relations []string, limit int) (map[string]*ports.EntityRelationPage, error) {
	pages := make(map[string]*ports.EntityRelationPage, len(urns))
	var (
		mu       sync.Mutex
		wg       sync.WaitGroup
		firstErr error
	)
	slots := make(chan struct{}, provenanceLookupConcurrency)
	for _, urn := range urns {
		wg.Add(1)
		slots <- struct{}{}
		panicsafe.Go(ctx, "graphquery.provenance_relations", func() {
			defer wg.Done()
			defer func() { <-slots }()
			page, err := r.relations(ctx, urn, relations, limit)
			mu.Lock()
			defer mu.Unlock()
			if err != nil {
				if firstErr == nil {
					firstErr = err
				}
				return
			}
			pages[urn] = page
		})
	}
	wg.Wait()
	return pages, firstErr
}

func (r provenanceReader) changesFor(ctx context.Context, urns []string) (map[string][]attributedChange, bool, error) {
	pages, err := r.forEach(ctx, urns, []string{fabriccontract.RelationChangedBy}, maxProvenanceChangesPerEntity)
	if err != nil {
		return nil, false, err
	}
	truncated := false
	changes := make(map[string][]attributedChange, len(pages))
	for urn, page := range pages {
		truncated = truncated || page.Truncated
		for _, relation := range page.Relations {
			if relation.Relation != fabriccontract.RelationChangedBy {
				continue
			}
			changes[urn] = append(changes[urn], decodeProvenanceChange(relation))
		}
	}
	return changes, truncated, nil
}

func decodeProvenanceChange(relation ports.EntityCatalogRelation) attributedChange {
	attributes := map[string]string{}
	if raw := strings.TrimSpace(relation.AttributesJSON); raw != "" {
		_ = json.Unmarshal([]byte(raw), &attributes)
	}
	at, _ := time.Parse(time.RFC3339Nano, strings.TrimSpace(attributes["at"]))
	view := ProvenanceChange{
		PrincipalURN: relation.Entity.URN, PrincipalLabel: relation.Entity.Label,
		ActorClass:     firstNonEmptyString(attributes["actor_class"], provenance.ActorUnknown),
		ActorID:        attributes["actor_id"],
		EventName:      attributes["event_name"],
		ChangeType:     attributes["change_type"],
		UserAgentClass: attributes["user_agent_class"],
		OIDCProvider:   attributes["web_identity_provider"],
		At:             attributes["at"],
	}
	return attributedChange{
		change: provenance.Change{
			At: at, ActorClass: view.ActorClass, ActorID: firstNonEmptyString(view.ActorID, view.PrincipalLabel), PrincipalURN: view.PrincipalURN,
			EventName: view.EventName, UserAgentClass: view.UserAgentClass, OIDCProvider: view.OIDCProvider,
		},
		view: view,
	}
}

func (r provenanceReader) trustsFor(ctx context.Context, principals []string) (map[string][]string, bool, error) {
	truncated := false
	if len(principals) > maxProvenanceTrustLookups {
		principals, truncated = principals[:maxProvenanceTrustLookups], true
	}
	pages, err := r.forEach(ctx, principals, []string{fabriccontract.RelationTrustsRepository}, maxProvenanceTrustsPerRole)
	if err != nil {
		return nil, false, err
	}
	trusts := make(map[string][]string, len(pages))
	for urn, page := range pages {
		truncated = truncated || page.Truncated
		trusts[urn] = relationRepositories(page, fabriccontract.RelationTrustsRepository)
	}
	return trusts, truncated, nil
}

func (r provenanceReader) stackRepositories(ctx context.Context, stacks []string) (map[string][]string, bool, error) {
	pages, err := r.forEach(ctx, stacks, []string{fabriccontract.RelationDeployedFrom}, maxProvenanceReposPerStack)
	if err != nil {
		return nil, false, err
	}
	truncated := false
	repos := make(map[string][]string, len(pages))
	for urn, page := range pages {
		truncated = truncated || page.Truncated
		repos[urn] = relationRepositories(page, fabriccontract.RelationDeployedFrom)
	}
	return repos, truncated, nil
}

func relationRepositories(page *ports.EntityRelationPage, relation string) []string {
	repos := []string{}
	for _, candidate := range page.Relations {
		if candidate.Relation != relation {
			continue
		}
		if repo := provenance.NormalizeGitHubRepository(firstNonEmptyString(candidate.Entity.Attributes["repository"], candidate.Entity.Label)); repo != "" {
			repos = append(repos, repo)
		}
	}
	return uniqueSortedStrings(repos)
}

func uniqueSortedStrings(values []string) []string {
	seen := map[string]bool{}
	out := []string{}
	for _, value := range values {
		if value = strings.TrimSpace(value); value != "" && !seen[value] {
			seen[value] = true
			out = append(out, value)
		}
	}
	sort.Strings(out)
	return out
}

func containsString(values []string, value string) bool {
	for _, candidate := range values {
		if candidate == value {
			return true
		}
	}
	return false
}

func firstNonEmptyString(values ...string) string {
	for _, value := range values {
		if value = strings.TrimSpace(value); value != "" {
			return value
		}
	}
	return ""
}

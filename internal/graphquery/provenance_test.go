package graphquery

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"sync"
	"testing"

	"github.com/writer/cerebro/internal/ports"
)

type provenanceEdge struct {
	from, relation string
	to             ports.CatalogEntity
	attributes     map[string]string
}

type provenanceCatalog struct {
	mu               sync.Mutex
	entities         []ports.CatalogEntity
	edges            []provenanceEdge
	entityRequests   []ports.EntityCatalogPageRequest
	relationRequests []ports.EntityRelationPageRequest
}

func (c *provenanceCatalog) ListEntities(_ context.Context, request ports.EntityCatalogPageRequest) (*ports.EntityCatalogPage, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.entityRequests = append(c.entityRequests, request)
	page := &ports.EntityCatalogPage{TenantID: request.Filter.TenantID, GraphRevision: 7}
	for _, entity := range c.entities {
		if request.Filter.ExactAgentKey != "" && entity.URN != request.Filter.ExactAgentKey {
			continue
		}
		if len(request.Filter.IncludeKindPrefixes) > 0 && !strings.HasPrefix(entity.EntityType, request.Filter.IncludeKindPrefixes[0]) {
			continue
		}
		page.Entities = append(page.Entities, entity)
		if request.Filter.RelationCounts != nil {
			count := uint64(0)
			for _, edge := range c.edges {
				if edge.from == entity.URN && edge.relation == "changed_by" {
					count++
				}
			}
			if count > 0 {
				page.RelationCounts = append(page.RelationCounts, ports.EntityRelationCount{AgentKey: entity.URN, Direction: ports.EntityRelationOutgoing, Relation: "changed_by", Count: count})
			}
		}
	}
	return page, nil
}

func (c *provenanceCatalog) CountEntityKinds(context.Context, ports.EntityKindCountRequest) (*ports.EntityKindCountPage, error) {
	return &ports.EntityKindCountPage{}, nil
}

func (c *provenanceCatalog) ListEntityRelations(_ context.Context, request ports.EntityRelationPageRequest) (*ports.EntityRelationPage, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.relationRequests = append(c.relationRequests, request)
	page := &ports.EntityRelationPage{TenantID: request.TenantID}
	for _, edge := range c.edges {
		if edge.from != request.AgentKey || !containsString(request.Relations, edge.relation) {
			continue
		}
		raw, _ := json.Marshal(edge.attributes)
		page.Relations = append(page.Relations, ports.EntityCatalogRelation{Direction: ports.EntityRelationOutgoing, Relation: edge.relation, Entity: edge.to, AttributesJSON: string(raw)})
	}
	return page, nil
}

const (
	provTenant   = "tenant-a"
	provStackURN = "urn:cerebro:tenant-a:iac_stack:pulumi:111122223333:payments:prod"
	provRoleURN  = "urn:cerebro:tenant-a:aws_role:arn:aws:iam::111122223333:role/deploy"
	provSSOURN   = "urn:cerebro:tenant-a:aws_role:arn:aws:iam::111122223333:role/aws-reserved/sso.amazonaws.com/AWSReservedSSO_Admin"
)

func provenanceFixture() *provenanceCatalog {
	resource := func(id string, entityType string, attrs map[string]string) ports.CatalogEntity {
		base := map[string]string{"resource_provider": "aws", "domain": "111122223333"}
		for key, value := range attrs {
			base[key] = value
		}
		return ports.CatalogEntity{URN: "urn:cerebro:tenant-a:" + id, TenantID: provTenant, EntityType: entityType, Label: id, Attributes: base}
	}
	pulumiTags := map[string]string{"tags": "pulumi:project=payments,pulumi:stack=prod", "iac_tool": "pulumi", "iac_stack_urn": provStackURN}
	stack := ports.CatalogEntity{URN: provStackURN, TenantID: provTenant, EntityType: "iac.stack", Label: "payments/prod", Attributes: map[string]string{"tool": "pulumi"}}
	repo := ports.CatalogEntity{URN: "urn:cerebro:tenant-a:github_code_repository:example-org/infra", TenantID: provTenant, EntityType: "github.code.repository", Label: "example-org/infra", Attributes: map[string]string{"repository": "example-org/infra"}}
	role := ports.CatalogEntity{URN: provRoleURN, TenantID: provTenant, EntityType: "aws.role", Label: "deploy"}
	sso := ports.CatalogEntity{URN: provSSOURN, TenantID: provTenant, EntityType: "aws.role", Label: "AWSReservedSSO_Admin"}
	return &provenanceCatalog{
		entities: []ports.CatalogEntity{
			resource("aws_s3_bucket:gitops", "aws.s3.bucket", pulumiTags),
			resource("aws_s3_bucket:drifted", "aws.s3.bucket", pulumiTags),
			resource("aws_sqs_queue:clickops", "aws.sqs.queue", map[string]string{"domain": "123456789012"}),
			resource("aws_kms_key:untouched", "aws.kms.key", nil),
			{URN: provRoleURN, TenantID: provTenant, EntityType: "aws.role", Label: "deploy", Attributes: map[string]string{}},
			{URN: "urn:cerebro:tenant-a:aws_securityhub_finding:f1", TenantID: provTenant, EntityType: "aws.securityhub.finding", Attributes: map[string]string{"resource_provider": "aws"}},
		},
		edges: []provenanceEdge{
			{from: "urn:cerebro:tenant-a:aws_s3_bucket:gitops", relation: "changed_by", to: role, attributes: map[string]string{"actor_class": "ci_oidc", "at": "2026-05-01T00:00:00Z", "event_name": "PutBucketPolicy", "web_identity_provider": "github_actions"}},
			{from: "urn:cerebro:tenant-a:aws_s3_bucket:drifted", relation: "changed_by", to: role, attributes: map[string]string{"actor_class": "ci_oidc", "at": "2026-05-01T00:00:00Z"}},
			{from: "urn:cerebro:tenant-a:aws_s3_bucket:drifted", relation: "changed_by", to: sso, attributes: map[string]string{"actor_class": "human_console", "actor_id": "alice", "user_agent_class": "console", "at": "2026-05-02T00:00:00Z"}},
			{from: "urn:cerebro:tenant-a:aws_s3_bucket:drifted", relation: "managed_by", to: stack},
			{from: "urn:cerebro:tenant-a:aws_sqs_queue:clickops", relation: "changed_by", to: sso, attributes: map[string]string{"actor_class": "human_console", "user_agent_class": "console", "at": "2026-05-02T00:00:00Z"}},
			{from: provRoleURN, relation: "trusts_repository", to: repo},
			{from: provStackURN, relation: "deployed_from", to: repo},
		},
	}
}

func TestGetProvenanceSummaryRollsUpByAccountAndStack(t *testing.T) {
	catalog := provenanceFixture()
	result, err := NewWithCapabilities(nil, catalog, nil).GetProvenanceSummary(context.Background(), ProvenanceSummaryRequest{TenantID: provTenant, ApplicationWorkspaceID: "ws-1"})
	if err != nil {
		t.Fatalf("GetProvenanceSummary() error = %v", err)
	}
	if result.Totals.Resources != 4 {
		t.Fatalf("total resources = %d, want 4 (role and finding excluded)", result.Totals.Resources)
	}
	for class, want := range map[string]int{"gitops": 1, "manual": 2, "unknown": 1} {
		if got := result.Totals.ByClass[class]; got != want {
			t.Fatalf("by_class[%s] = %d, want %d (%#v)", class, got, want, result.Totals.ByClass)
		}
	}
	if len(result.Accounts) != 2 || result.Accounts[0].Account != "111122223333" || result.Accounts[1].Account != "123456789012" {
		t.Fatalf("accounts = %#v", result.Accounts)
	}
	stacks := result.Accounts[0].Stacks
	if len(stacks) != 2 || stacks[0].StackURN != provStackURN || stacks[0].Stack != "payments/prod" || stacks[0].Counts.Resources != 2 {
		t.Fatalf("stacks = %#v", stacks)
	}
	if stacks[0].Repository != "github.com/example-org/infra" {
		t.Fatalf("stack repository = %q", stacks[0].Repository)
	}
	if request := catalog.entityRequests[0]; request.Filter.ApplicationWorkspaceID != "ws-1" || request.Filter.IncludeKindPrefixes[0] != "aws." || request.Limit != defaultProvenanceResourceLimit {
		t.Fatalf("entity request = %#v", request)
	}
	for _, request := range catalog.relationRequests {
		if request.NeighborApplicationWorkspaceID != "ws-1" || request.TenantID != provTenant {
			t.Fatalf("relation request not scoped: %#v", request)
		}
		if request.AgentKey == "urn:cerebro:tenant-a:aws_kms_key:untouched" {
			t.Fatal("resources without changed_by counts must not trigger relation reads")
		}
	}
}

func TestGetProvenanceSummaryFiltersAndValidates(t *testing.T) {
	service := NewWithCapabilities(nil, provenanceFixture(), nil)
	result, err := service.GetProvenanceSummary(context.Background(), ProvenanceSummaryRequest{TenantID: provTenant, Class: "manual", Account: "111122223333"})
	if err != nil {
		t.Fatalf("GetProvenanceSummary(filtered) error = %v", err)
	}
	if result.Totals.Resources != 1 || result.Totals.ByTool["console"] != 1 {
		t.Fatalf("filtered totals = %#v", result.Totals)
	}
	for _, request := range []ProvenanceSummaryRequest{
		{TenantID: provTenant, Class: "clickops"},
		{TenantID: provTenant, Tool: "ansible"},
		{TenantID: provTenant, Provider: "AWS; DROP"},
		{},
	} {
		if _, err := service.GetProvenanceSummary(context.Background(), request); !errors.Is(err, ErrInvalidRequest) {
			t.Fatalf("GetProvenanceSummary(%#v) error = %v, want ErrInvalidRequest", request, err)
		}
	}
	if _, err := NewWithCapabilities(nil, nil, nil).GetProvenanceSummary(context.Background(), ProvenanceSummaryRequest{TenantID: provTenant}); !errors.Is(err, ErrRuntimeUnavailable) {
		t.Fatalf("missing catalog error = %v, want ErrRuntimeUnavailable", err)
	}
}

func TestExplainProvenanceReturnsEvidenceChain(t *testing.T) {
	service := NewWithCapabilities(nil, provenanceFixture(), nil)
	result, err := service.ExplainProvenance(context.Background(), ProvenanceExplainRequest{TenantID: provTenant, URN: "urn:cerebro:tenant-a:aws_s3_bucket:drifted"})
	if err != nil {
		t.Fatalf("ExplainProvenance() error = %v", err)
	}
	if result.Provenance.Class != "manual" || result.Attributes["provenance_class"] != "manual" || result.Attributes["provenance_tool"] != "console" {
		t.Fatalf("provenance = %#v attrs = %#v", result.Provenance, result.Attributes)
	}
	if !strings.Contains(result.Attributes["provenance_evidence"], "drift:human_write_after_iac") {
		t.Fatalf("evidence = %q", result.Attributes["provenance_evidence"])
	}
	if len(result.Stacks) != 1 || result.Stacks[0].URN != provStackURN || len(result.Stacks[0].Repositories) != 1 {
		t.Fatalf("stacks = %#v", result.Stacks)
	}
	if len(result.Changes) != 2 || result.Changes[0].ActorClass != "human_console" || result.Changes[1].Repositories[0] != "example-org/infra" {
		t.Fatalf("changes = %#v", result.Changes)
	}

	gitops, err := service.ExplainProvenance(context.Background(), ProvenanceExplainRequest{TenantID: provTenant, URN: "urn:cerebro:tenant-a:aws_s3_bucket:gitops"})
	if err != nil {
		t.Fatalf("ExplainProvenance(gitops) error = %v", err)
	}
	if gitops.Provenance.Class != "gitops" || gitops.Provenance.Repository != "github.com/example-org/infra" {
		t.Fatalf("gitops provenance = %#v", gitops.Provenance)
	}

	if _, err := service.ExplainProvenance(context.Background(), ProvenanceExplainRequest{TenantID: provTenant, URN: "urn:cerebro:tenant-a:aws_s3_bucket:missing"}); !errors.Is(err, ports.ErrGraphEntityNotFound) {
		t.Fatalf("missing entity error = %v", err)
	}
	if _, err := service.ExplainProvenance(context.Background(), ProvenanceExplainRequest{TenantID: provTenant, URN: "not-a-urn"}); !errors.Is(err, ErrInvalidRequest) {
		t.Fatalf("invalid urn error = %v", err)
	}
}

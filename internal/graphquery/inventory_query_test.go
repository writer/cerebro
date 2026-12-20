package graphquery

import (
	"context"
	"errors"
	"sort"
	"strings"
	"sync"
	"testing"

	"github.com/writer/cerebro/internal/ports"
)

const inventoryTestTenant = "tenant-a"

type inventoryGraphEdge struct {
	from     string
	relation string
	to       string
}

// inventoryGraphStub is a synthetic catalog that answers entity pages,
// relation counts, and relation pages from an in-memory edge list.
type inventoryGraphStub struct {
	mu               sync.Mutex
	entities         map[string]ports.CatalogEntity
	edges            []inventoryGraphEdge
	entityRequests   []ports.EntityCatalogPageRequest
	relationRequests []ports.EntityRelationPageRequest
}

func newInventoryGraphStub(entities ...ports.CatalogEntity) *inventoryGraphStub {
	stub := &inventoryGraphStub{entities: map[string]ports.CatalogEntity{}}
	for _, entity := range entities {
		entity.TenantID = inventoryTestTenant
		stub.entities[entity.URN] = entity
	}
	return stub
}

func (s *inventoryGraphStub) edge(from, relation, to string) {
	s.edges = append(s.edges, inventoryGraphEdge{from: from, relation: relation, to: to})
}

func (s *inventoryGraphStub) sortedEntities() []ports.CatalogEntity {
	entities := make([]ports.CatalogEntity, 0, len(s.entities))
	for _, entity := range s.entities {
		entities = append(entities, entity)
	}
	sort.Slice(entities, func(i, j int) bool { return entities[i].URN < entities[j].URN })
	return entities
}

func (s *inventoryGraphStub) ListEntities(_ context.Context, request ports.EntityCatalogPageRequest) (*ports.EntityCatalogPage, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.entityRequests = append(s.entityRequests, request)
	page := &ports.EntityCatalogPage{TenantID: request.Filter.TenantID}
	limit := request.Limit
	if limit <= 0 {
		limit = 100
	}
	for _, entity := range s.sortedEntities() {
		if request.Filter.ExactAgentKey != "" && entity.URN != request.Filter.ExactAgentKey {
			continue
		}
		if request.AfterAgentKey != "" && entity.URN <= request.AfterAgentKey {
			continue
		}
		if request.Filter.ExactAgentKey == "" && !inventoryCatalogFilterMatches(request.Filter, entity) {
			continue
		}
		if len(page.Entities) >= limit {
			page.Truncated = true
			break
		}
		page.Entities = append(page.Entities, entity)
	}
	if page.Truncated && len(page.Entities) > 0 {
		page.NextAfterAgentKey = page.Entities[len(page.Entities)-1].URN
	}
	if counts := request.Filter.RelationCounts; counts != nil {
		for _, entity := range page.Entities {
			page.RelationCounts = append(page.RelationCounts, s.relationCounts(entity.URN, counts)...)
		}
	}
	return page, nil
}

func (s *inventoryGraphStub) relationCounts(urn string, filter *ports.EntityRelationCountFilter) []ports.EntityRelationCount {
	type key struct {
		direction ports.EntityRelationDirection
		relation  string
		kind      string
	}
	tally := map[key]uint64{}
	for _, relation := range s.relationsFor(urn) {
		if !containsDirection(filter.Directions, relation.Direction) || !containsString(filter.Relations, relation.Relation) || !containsString(filter.NeighborKinds, relation.Entity.EntityType) {
			continue
		}
		tally[key{relation.Direction, relation.Relation, relation.Entity.EntityType}]++
	}
	counts := make([]ports.EntityRelationCount, 0, len(tally))
	for k, count := range tally {
		counts = append(counts, ports.EntityRelationCount{AgentKey: urn, Direction: k.direction, Relation: k.relation, NeighborKind: k.kind, Count: count})
	}
	return counts
}

func (s *inventoryGraphStub) relationsFor(urn string) []ports.EntityCatalogRelation {
	var relations []ports.EntityCatalogRelation
	for _, edge := range s.edges {
		switch urn {
		case edge.from:
			relations = append(relations, ports.EntityCatalogRelation{Direction: ports.EntityRelationOutgoing, Relation: edge.relation, Entity: s.entities[edge.to]})
		case edge.to:
			relations = append(relations, ports.EntityCatalogRelation{Direction: ports.EntityRelationIncoming, Relation: edge.relation, Entity: s.entities[edge.from]})
		}
	}
	return relations
}

func (s *inventoryGraphStub) CountEntityKinds(_ context.Context, request ports.EntityKindCountRequest) (*ports.EntityKindCountPage, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	counts := map[string]uint64{}
	for _, entity := range s.entities {
		counts[entity.EntityType]++
	}
	page := &ports.EntityKindCountPage{TenantID: request.Filter.TenantID}
	for kind, count := range counts {
		page.Counts = append(page.Counts, ports.EntityKindCount{EntityKind: kind, Count: count})
	}
	return page, nil
}

func (s *inventoryGraphStub) ListEntityRelations(_ context.Context, request ports.EntityRelationPageRequest) (*ports.EntityRelationPage, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.relationRequests = append(s.relationRequests, request)
	page := &ports.EntityRelationPage{TenantID: request.TenantID}
	for _, relation := range s.relationsFor(request.AgentKey) {
		if len(request.Directions) > 0 && !containsDirection(request.Directions, relation.Direction) {
			continue
		}
		if len(request.Relations) > 0 && !containsString(request.Relations, relation.Relation) {
			continue
		}
		if len(request.NeighborKinds) > 0 && !containsString(request.NeighborKinds, relation.Entity.EntityType) {
			continue
		}
		if request.Limit > 0 && len(page.Relations) >= request.Limit {
			page.Truncated = true
			break
		}
		page.Relations = append(page.Relations, relation)
	}
	return page, nil
}

func containsDirection(values []ports.EntityRelationDirection, value ports.EntityRelationDirection) bool {
	for _, candidate := range values {
		if candidate == value {
			return true
		}
	}
	return false
}

func containsString(values []string, value string) bool {
	for _, candidate := range values {
		if candidate == value {
			return true
		}
	}
	return false
}

func inventoryTestURN(kind, id string) string {
	return "urn:cerebro:" + inventoryTestTenant + ":" + kind + ":" + id
}

func inventoryTestVulnerability(id, severity string, extra map[string]string) ports.CatalogEntity {
	attrs := map[string]string{"cve_id": id, "severity": severity}
	for key, value := range extra {
		attrs[key] = value
	}
	return ports.CatalogEntity{URN: projectionURN(inventoryTestTenant, inventoryKindVulnerability, strings.ToLower(id)), EntityType: inventoryKindVulnerability, Label: id, Attributes: attrs}
}

// inventoryFixture builds a mixed inventory: AWS and GCP assets, a supporting
// raw record, an unknown future type, vulnerabilities, packages, and alerts.
func inventoryFixture() *inventoryGraphStub {
	web := ports.CatalogEntity{URN: inventoryTestURN("aws.ec2.instance", "i-web"), EntityType: "aws.ec2.instance", SourceID: "aws", Label: "web", Attributes: map[string]string{
		"resource_arn": "arn:aws:ec2:us-east-1:111122223333:instance/i-web", "environment": "prod", "provenance_class": "gitops",
	}}
	db := ports.CatalogEntity{URN: inventoryTestURN("aws.rds.instance", "db"), EntityType: "aws.rds.instance", SourceID: "aws", Label: "db", Attributes: map[string]string{
		"resource_arn": "arn:aws:rds:us-west-2:111122223333:db:db", "environment": "staging",
	}}
	vm := ports.CatalogEntity{URN: inventoryTestURN("gcp.compute.instance", "vm"), EntityType: "gcp.compute.instance", SourceID: "gcp", Label: "vm", Attributes: map[string]string{
		"project_id": "example-project", "zone": "us-central1-a", "provenance_class": "manual",
	}}
	repo := ports.CatalogEntity{URN: inventoryTestURN("github.repository", "example-org-api"), EntityType: "github.repository", SourceID: "github", Label: "example-org/api", Attributes: map[string]string{"repository": "example-org/api"}}
	future := ports.CatalogEntity{URN: inventoryTestURN("acme.gizmo", "g1"), EntityType: "acme.gizmo", SourceID: "acme", Label: "gizmo"}
	raw := ports.CatalogEntity{URN: inventoryTestURN("aws.resource", "raw-1"), EntityType: "aws.resource", SourceID: "aws", Label: "raw", Attributes: map[string]string{"region": "us-east-1"}}
	critical := inventoryTestVulnerability("CVE-2024-0001", "CRITICAL", map[string]string{"known_exploited": "true"})
	low := inventoryTestVulnerability("CVE-2024-0002", "low", nil)
	lodash := ports.CatalogEntity{URN: projectionURN(inventoryTestTenant, inventoryKindPackage, "canonical", "pkg:npm/lodash"), EntityType: inventoryKindPackage, Label: "lodash", Attributes: map[string]string{"name": "lodash", "ecosystem": "npm", "purl": "pkg:npm/lodash", "canonical": "true"}}
	lodashScoped := ports.CatalogEntity{URN: inventoryTestURN("package", "scoped:npm:lodash@4.17.20"), EntityType: inventoryKindPackage, Label: "lodash", Attributes: map[string]string{"name": "lodash", "ecosystem": "npm", "version": "4.17.20"}}
	fixedAlert := ports.CatalogEntity{URN: inventoryTestURN("github.dependabot_alert", "7"), EntityType: inventoryKindDependabotAlert, Label: "alert 7", Attributes: map[string]string{"state": "fixed", "advisory_cve_id": "CVE-2023-9999", "advisory_severity": "high"}}
	openAlert := ports.CatalogEntity{URN: inventoryTestURN("github.dependabot_alert", "8"), EntityType: inventoryKindDependabotAlert, Label: "alert 8", Attributes: map[string]string{"state": "open", "advisory_cve_id": "CVE-2024-0001", "advisory_severity": "critical", "package_name": "lodash"}}
	stub := newInventoryGraphStub(web, db, vm, repo, future, raw, critical, low, lodash, lodashScoped, fixedAlert, openAlert)
	stub.edge(web.URN, inventoryRelationAffectedBy, critical.URN)
	stub.edge(vm.URN, inventoryRelationAffectedBy, low.URN)
	stub.edge(db.URN, inventoryRelationContains, lodashScoped.URN)
	stub.edge(lodashScoped.URN, inventoryRelationRepresents, lodash.URN)
	stub.edge(lodashScoped.URN, inventoryRelationAffectedBy, critical.URN)
	stub.edge(fixedAlert.URN, inventoryRelationBelongsTo, repo.URN)
	stub.edge(openAlert.URN, inventoryRelationBelongsTo, repo.URN)
	stub.edge(openAlert.URN, inventoryRelationAffectedBy, critical.URN)
	return stub
}

func inventoryURNs(assets []InventoryAsset) []string {
	urns := make([]string, 0, len(assets))
	for _, asset := range assets {
		urns = append(urns, asset.URN)
	}
	sort.Strings(urns)
	return urns
}

func boolPointer(value bool) *bool { return &value }

func TestQueryInventoryAssetsOmittedParamsIssueSingleCatalogRead(t *testing.T) {
	for _, surface := range []string{"", "asset"} {
		stub := inventoryFixture()
		service := NewWithCapabilities(nil, stub, nil)
		page, err := service.QueryInventoryAssets(context.Background(), InventoryAssetRequest{TenantID: inventoryTestTenant, Surface: surface, Limit: 50})
		if err != nil {
			t.Fatalf("surface %q: %v", surface, err)
		}
		if page.Page != nil {
			t.Fatalf("surface %q: page info = %#v, want nil for the original contract", surface, page.Page)
		}
		if len(stub.entityRequests) != 1 || len(stub.relationRequests) != 0 {
			t.Fatalf("surface %q: entity requests = %d relation requests = %d, want 1 and 0", surface, len(stub.entityRequests), len(stub.relationRequests))
		}
		request := stub.entityRequests[0]
		if request.Filter.RelationCounts != nil || request.AfterAgentKey != "" || request.Limit != 50 {
			t.Fatalf("surface %q: catalog request = %#v", surface, request)
		}
		for _, asset := range page.Assets {
			if asset.Vulnerabilities != nil {
				t.Fatalf("surface %q: default listing attached vulnerabilities to %s", surface, asset.URN)
			}
		}
		urns := inventoryURNs(page.Assets)
		hasRaw := containsString(urns, inventoryTestURN("aws.resource", "raw-1"))
		if surface == "" && !hasRaw {
			t.Fatalf("omitted surface must keep supporting records: %v", urns)
		}
		if surface == "asset" && hasRaw {
			t.Fatalf("surface=asset must drop supporting records: %v", urns)
		}
		if !containsString(urns, inventoryTestURN("acme.gizmo", "g1")) {
			t.Fatalf("surface %q dropped unknown future type: %v", surface, urns)
		}
	}
}

func TestQueryInventoryAssetsCanonicalFilters(t *testing.T) {
	service := NewWithCapabilities(nil, inventoryFixture(), nil)
	tests := []struct {
		name    string
		request InventoryAssetRequest
		want    []string
	}{
		{name: "provider and region", request: InventoryAssetRequest{Provider: "AWS", Region: "us-east-1", Surface: "asset"}, want: []string{inventoryTestURN("aws.ec2.instance", "i-web")}},
		{name: "provider list", request: InventoryAssetRequest{Provider: "gcp, github", Surface: "asset"}, want: []string{inventoryTestURN("gcp.compute.instance", "vm"), inventoryTestURN("github.repository", "example-org-api")}},
		{name: "omitted surface includes supporting records", request: InventoryAssetRequest{Region: "us-east-1"}, want: []string{inventoryTestURN("aws.ec2.instance", "i-web"), inventoryTestURN("aws.resource", "raw-1")}},
		{name: "account and service", request: InventoryAssetRequest{Account: "111122223333", Service: "rds"}, want: []string{inventoryTestURN("aws.rds.instance", "db")}},
		{name: "resource type", request: InventoryAssetRequest{ResourceType: "compute.instance"}, want: []string{inventoryTestURN("gcp.compute.instance", "vm")}},
		{name: "environment", request: InventoryAssetRequest{Environment: "staging"}, want: []string{inventoryTestURN("aws.rds.instance", "db")}},
		{name: "provenance known", request: InventoryAssetRequest{Provenance: "gitops,manual"}, want: []string{inventoryTestURN("aws.ec2.instance", "i-web"), inventoryTestURN("gcp.compute.instance", "vm")}},
		{name: "provenance unknown matches absent", request: InventoryAssetRequest{Provenance: "unknown", Provider: "acme"}, want: []string{inventoryTestURN("acme.gizmo", "g1")}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			tt.request.TenantID = inventoryTestTenant
			page, err := service.QueryInventoryAssets(context.Background(), tt.request)
			if err != nil {
				t.Fatal(err)
			}
			got := inventoryURNs(page.Assets)
			sort.Strings(tt.want)
			if strings.Join(got, ",") != strings.Join(tt.want, ",") {
				t.Fatalf("assets = %v, want %v", got, tt.want)
			}
			if page.Page == nil || page.Page.Mode != InventoryQueryModeScan {
				t.Fatalf("page = %#v, want scan mode", page.Page)
			}
		})
	}
}

func TestQueryInventoryAssetsVulnerableFilterUsesRelationCountsAndDetail(t *testing.T) {
	stub := inventoryFixture()
	service := NewWithCapabilities(nil, stub, nil)
	page, err := service.QueryInventoryAssets(context.Background(), InventoryAssetRequest{TenantID: inventoryTestTenant, Surface: "asset", Vulnerable: boolPointer(true)})
	if err != nil {
		t.Fatal(err)
	}
	want := []string{inventoryTestURN("aws.ec2.instance", "i-web"), inventoryTestURN("gcp.compute.instance", "vm"), inventoryTestURN("github.repository", "example-org-api")}
	sort.Strings(want)
	if got := inventoryURNs(page.Assets); strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf("vulnerable assets = %v, want %v", got, want)
	}
	if stub.entityRequests[0].Filter.RelationCounts == nil {
		t.Fatal("vulnerable filter must request relation counts in the catalog page")
	}
	for _, asset := range page.Assets {
		summary := asset.Vulnerabilities
		if summary == nil || summary.Partial || summary.Count != 1 {
			t.Fatalf("%s summary = %#v, want one detailed vulnerability", asset.URN, summary)
		}
		if asset.URN == inventoryTestURN("aws.ec2.instance", "i-web") && (summary.MaxSeverity != InventorySeverityCritical || summary.KnownExploited != 1 || summary.TopCVEs[0] != "CVE-2024-0001") {
			t.Fatalf("web summary = %#v", summary)
		}
		if asset.URN == inventoryTestURN("github.repository", "example-org-api") && (summary.MaxSeverity != InventorySeverityCritical || len(summary.Packages) != 1 || summary.Packages[0] != "lodash") {
			t.Fatalf("repository summary must ignore the fixed alert: %#v", summary)
		}
	}
	notVulnerable, err := service.QueryInventoryAssets(context.Background(), InventoryAssetRequest{TenantID: inventoryTestTenant, Surface: "asset", Vulnerable: boolPointer(false)})
	if err != nil {
		t.Fatal(err)
	}
	for _, asset := range notVulnerable.Assets {
		if containsString(want, asset.URN) {
			t.Fatalf("vulnerable=false returned vulnerable asset %s", asset.URN)
		}
	}
}

func TestQueryInventoryAssetsMinSeverity(t *testing.T) {
	service := NewWithCapabilities(nil, inventoryFixture(), nil)
	page, err := service.QueryInventoryAssets(context.Background(), InventoryAssetRequest{TenantID: inventoryTestTenant, MinSeverity: "HIGH"})
	if err != nil {
		t.Fatal(err)
	}
	got := inventoryURNs(page.Assets)
	if containsString(got, inventoryTestURN("gcp.compute.instance", "vm")) || !containsString(got, inventoryTestURN("aws.ec2.instance", "i-web")) {
		t.Fatalf("min_severity=high assets = %v", got)
	}
}

func TestQueryInventoryAssetsHasPackage(t *testing.T) {
	service := NewWithCapabilities(nil, inventoryFixture(), nil)
	page, err := service.QueryInventoryAssets(context.Background(), InventoryAssetRequest{TenantID: inventoryTestTenant, HasPackage: boolPointer(true)})
	if err != nil {
		t.Fatal(err)
	}
	if got := inventoryURNs(page.Assets); len(got) != 1 || got[0] != inventoryTestURN("aws.rds.instance", "db") {
		t.Fatalf("has_package assets = %v", got)
	}
}

func TestQueryInventoryAssetsCVEAnchor(t *testing.T) {
	service := NewWithCapabilities(nil, inventoryFixture(), nil)
	page, err := service.QueryInventoryAssets(context.Background(), InventoryAssetRequest{TenantID: inventoryTestTenant, CVE: "CVE-2024-0001"})
	if err != nil {
		t.Fatal(err)
	}
	want := []string{inventoryTestURN("aws.ec2.instance", "i-web"), inventoryTestURN("aws.rds.instance", "db"), inventoryTestURN("github.repository", "example-org-api")}
	sort.Strings(want)
	if got := inventoryURNs(page.Assets); strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf("cve assets = %v, want direct, package, and alert paths %v", got, want)
	}
	if page.Page == nil || page.Page.Mode != InventoryQueryModeAnchor {
		t.Fatalf("page = %#v, want anchor mode", page.Page)
	}
	narrowed, err := service.QueryInventoryAssets(context.Background(), InventoryAssetRequest{TenantID: inventoryTestTenant, CVE: "CVE-2024-0001", Provider: "github"})
	if err != nil {
		t.Fatal(err)
	}
	if got := inventoryURNs(narrowed.Assets); len(got) != 1 || got[0] != inventoryTestURN("github.repository", "example-org-api") {
		t.Fatalf("cve+provider assets = %v", got)
	}
}

func TestQueryInventoryAssetsPackageAnchor(t *testing.T) {
	service := NewWithCapabilities(nil, inventoryFixture(), nil)
	for _, request := range []InventoryAssetRequest{
		{TenantID: inventoryTestTenant, PURL: "pkg:npm/lodash@4.17.20"},
		{TenantID: inventoryTestTenant, Package: "lodash"},
	} {
		page, err := service.QueryInventoryAssets(context.Background(), request)
		if err != nil {
			t.Fatal(err)
		}
		if got := inventoryURNs(page.Assets); len(got) != 1 || got[0] != inventoryTestURN("aws.rds.instance", "db") {
			t.Fatalf("package request %#v assets = %v", request, got)
		}
	}
	page, err := service.QueryInventoryAssets(context.Background(), InventoryAssetRequest{TenantID: inventoryTestTenant, PURL: "pkg:npm/lodash@4.17.21"})
	if err != nil {
		t.Fatal(err)
	}
	if len(page.Assets) != 0 {
		t.Fatalf("version mismatch assets = %v", inventoryURNs(page.Assets))
	}
}

func TestLookupInventoryPackages(t *testing.T) {
	service := NewWithCapabilities(nil, inventoryFixture(), nil)
	lookup, err := service.LookupInventoryPackages(context.Background(), InventoryPackageLookupRequest{TenantID: inventoryTestTenant, PURL: "pkg:npm/lodash"})
	if err != nil {
		t.Fatal(err)
	}
	if len(lookup.Packages) != 2 || !lookup.Packages[0].Canonical || lookup.Packages[1].Version != "4.17.20" {
		t.Fatalf("packages = %#v", lookup.Packages)
	}
	if len(lookup.Resources) != 1 || lookup.Resources[0].Asset.URN != inventoryTestURN("aws.rds.instance", "db") || lookup.Resources[0].Version != "4.17.20" {
		t.Fatalf("resources = %#v", lookup.Resources)
	}
	byName, err := service.LookupInventoryPackages(context.Background(), InventoryPackageLookupRequest{TenantID: inventoryTestTenant, Name: "lodash", Ecosystem: "npm", Version: "4.17.20"})
	if err != nil {
		t.Fatal(err)
	}
	if len(byName.Resources) != 1 {
		t.Fatalf("name lookup resources = %#v", byName.Resources)
	}
	wrongEcosystem, err := service.LookupInventoryPackages(context.Background(), InventoryPackageLookupRequest{TenantID: inventoryTestTenant, Name: "lodash", Ecosystem: "pypi"})
	if err != nil {
		t.Fatal(err)
	}
	if len(wrongEcosystem.Packages) != 0 || len(wrongEcosystem.Resources) != 0 {
		t.Fatalf("wrong ecosystem lookup = %#v", wrongEcosystem)
	}
	if _, err := service.LookupInventoryPackages(context.Background(), InventoryPackageLookupRequest{TenantID: inventoryTestTenant}); !errors.Is(err, ErrInvalidRequest) {
		t.Fatalf("empty lookup error = %v, want invalid request", err)
	}
}

func TestListInventoryFacetsMixedSurfaces(t *testing.T) {
	service := NewWithCapabilities(nil, inventoryFixture(), nil)
	all, err := service.ListInventoryFacets(context.Background(), InventoryAssetRequest{TenantID: inventoryTestTenant})
	if err != nil {
		t.Fatal(err)
	}
	assets, err := service.ListInventoryFacets(context.Background(), InventoryAssetRequest{TenantID: inventoryTestTenant, Surface: "asset"})
	if err != nil {
		t.Fatal(err)
	}
	// Omitted surface adds the raw record and the two alert records.
	if all.Total != 8 || assets.Total != 5 {
		t.Fatalf("totals all=%d asset=%d, want 8 and 5", all.Total, assets.Total)
	}
	for name, facets := range map[string]*InventoryFacets{"all": all, "asset": assets} {
		for facet, values := range facets.Facets {
			sum := 0
			for _, value := range values {
				sum += value.Count
			}
			if facet != "severity" && sum != facets.Total {
				t.Fatalf("%s facet %s sums to %d, want denominator %d", name, facet, sum, facets.Total)
			}
		}
	}
	if count := facetCount(assets.Facets["provider"], "aws"); count != 2 {
		t.Fatalf("asset provider aws = %d, want 2", count)
	}
	if count := facetCount(all.Facets["provider"], "aws"); count != 3 {
		t.Fatalf("all provider aws = %d, want 3", count)
	}
	if count := facetCount(assets.Facets["vulnerable"], "true"); count != 3 {
		t.Fatalf("vulnerable=true = %d, want 3", count)
	}
	if count := facetCount(assets.Facets["severity"], InventorySeverityCritical); count != 2 {
		t.Fatalf("severity critical = %d, want 2", count)
	}
	if count := facetCount(assets.Facets["provenance"], InventoryProvenanceUnknown); count != 3 {
		t.Fatalf("provenance unknown = %d, want 3", count)
	}
	filtered, err := service.ListInventoryFacets(context.Background(), InventoryAssetRequest{TenantID: inventoryTestTenant, Surface: "asset", Provider: "aws"})
	if err != nil {
		t.Fatal(err)
	}
	if filtered.Total != 2 || facetCount(filtered.Facets["region"], "us-west-2") != 1 {
		t.Fatalf("filtered facets = %#v", filtered)
	}
}

func facetCount(values []InventoryFacetValue, value string) int {
	for _, candidate := range values {
		if candidate.Value == value {
			return candidate.Count
		}
	}
	return 0
}

func TestQueryInventoryAssetsCursorContinuesScan(t *testing.T) {
	service := NewWithCapabilities(nil, inventoryFixture(), nil)
	first, err := service.QueryInventoryAssets(context.Background(), InventoryAssetRequest{TenantID: inventoryTestTenant, Provider: "aws", Surface: "asset", Limit: 1})
	if err != nil {
		t.Fatal(err)
	}
	if len(first.Assets) != 1 || first.Page.NextCursor == "" {
		t.Fatalf("first page = %#v %#v", inventoryURNs(first.Assets), first.Page)
	}
	second, err := service.QueryInventoryAssets(context.Background(), InventoryAssetRequest{TenantID: inventoryTestTenant, Provider: "aws", Surface: "asset", Limit: 1, Cursor: first.Page.NextCursor})
	if err != nil {
		t.Fatal(err)
	}
	if len(second.Assets) != 1 || second.Assets[0].URN == first.Assets[0].URN {
		t.Fatalf("second page = %v after %v", inventoryURNs(second.Assets), inventoryURNs(first.Assets))
	}
	if second.Page.NextCursor != "" {
		t.Fatalf("final page cursor = %q, want empty", second.Page.NextCursor)
	}
}

func TestQueryInventoryAssetsValidatesExtendedParams(t *testing.T) {
	service := NewWithCapabilities(nil, inventoryFixture(), nil)
	for _, request := range []InventoryAssetRequest{
		{MinSeverity: "severe"},
		{Provenance: "terraform"},
		{Cursor: "not-a-urn"},
		{Provider: strings.Repeat("a", maxInventoryFilterValueLen+1)},
	} {
		request.TenantID = inventoryTestTenant
		if _, err := service.QueryInventoryAssets(context.Background(), request); !errors.Is(err, ErrInvalidRequest) {
			t.Fatalf("request %#v error = %v, want invalid request", request, err)
		}
	}
}

func TestGetInventoryAssetIncludesVulnerabilitySummaryOnRequest(t *testing.T) {
	stub := inventoryFixture()
	service := NewWithCapabilities(nil, stub, nil)
	detail, err := service.GetInventoryAsset(context.Background(), InventoryAssetDetailRequest{URN: inventoryTestURN("aws.ec2.instance", "i-web"), ApplicationWorkspaceID: "workspace-a", IncludeVulnerabilities: true})
	if err != nil {
		t.Fatal(err)
	}
	if detail.Asset.Vulnerabilities == nil || detail.Asset.Vulnerabilities.Count != 1 || detail.Asset.Vulnerabilities.Critical != 1 {
		t.Fatalf("detail vulnerabilities = %#v", detail.Asset.Vulnerabilities)
	}
	if detail.Asset.Provider != "aws" || detail.Asset.Region != "us-east-1" {
		t.Fatalf("detail canonical fields = %#v", detail.Asset)
	}
	without, err := service.GetInventoryAsset(context.Background(), InventoryAssetDetailRequest{URN: inventoryTestURN("aws.ec2.instance", "i-web"), ApplicationWorkspaceID: "workspace-a"})
	if err != nil {
		t.Fatal(err)
	}
	if without.Asset.Vulnerabilities != nil {
		t.Fatalf("detail without include = %#v", without.Asset.Vulnerabilities)
	}
}

func TestInventoryRelationCountFilterStaysWithinCatalogLimits(t *testing.T) {
	filter := inventoryRelationCountFilter()
	if len(filter.Relations) > 16 || len(filter.NeighborKinds) > 32 {
		t.Fatalf("relation count filter = %#v exceeds catalog limits", filter)
	}
	for _, value := range append(append([]string{}, filter.Relations...), filter.NeighborKinds...) {
		if strings.TrimSpace(value) == "" {
			t.Fatalf("relation count filter has empty value: %#v", filter)
		}
	}
}

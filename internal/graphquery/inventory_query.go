package graphquery

import (
	"context"
	"fmt"
	"sort"
	"strings"

	packageurl "github.com/package-url/packageurl-go"
	"golang.org/x/sync/errgroup"

	"github.com/writer/cerebro/internal/ports"
)

const (
	InventoryQueryModeCatalog = "catalog"
	InventoryQueryModeScan    = "scan"
	InventoryQueryModeAnchor  = "anchor"

	// Filters the catalog cannot evaluate are applied to at most this many
	// catalog pages per request; callers continue with next_cursor.
	maxInventoryScanPages      = 10
	maxInventoryFacetAssets    = maxInventoryScanPages * maxInventoryLimit
	maxInventoryFacetValues    = 50
	maxInventoryAnchorPackages = 25
	maxInventoryAnchorHops     = 50
	maxInventoryAnchorFanout   = 500
	maxInventoryFilterValueLen = 256
)

type InventoryAssetPage struct {
	Assets []InventoryAsset
	Page   *InventoryPageInfo
}

// InventoryPageInfo describes how a filtered inventory page was assembled so
// callers can tell a complete answer from a bounded one.
type InventoryPageInfo struct {
	Mode          string `json:"mode"`
	NextCursor    string `json:"next_cursor,omitempty"`
	Scanned       int    `json:"scanned"`
	ScanTruncated bool   `json:"scan_truncated,omitempty"`
	Partial       bool   `json:"partial,omitempty"`
}

type InventoryFacetValue struct {
	Value string `json:"value"`
	Count int    `json:"count"`
}

type InventoryFacets struct {
	Total         int                              `json:"total"`
	Scanned       int                              `json:"scanned"`
	Truncated     bool                             `json:"truncated"`
	Facets        map[string][]InventoryFacetValue `json:"facets"`
	PartialFacets []string                         `json:"partial_facets,omitempty"`
}

type InventoryPackageLookupRequest struct {
	TenantID               string
	ApplicationWorkspaceID string
	PURL                   string
	Name                   string
	Ecosystem              string
	Version                string
	Limit                  uint32
}

type InventoryPackage struct {
	URN       string `json:"urn"`
	Name      string `json:"name"`
	Ecosystem string `json:"ecosystem,omitempty"`
	PURL      string `json:"purl,omitempty"`
	Version   string `json:"version,omitempty"`
	Canonical bool   `json:"canonical,omitempty"`
}

type InventoryPackageResource struct {
	Asset      InventoryAsset `json:"asset"`
	PackageURN string         `json:"package_urn"`
	Version    string         `json:"version,omitempty"`
}

type InventoryPackageLookup struct {
	Packages  []InventoryPackage         `json:"packages"`
	Resources []InventoryPackageResource `json:"resources"`
	Truncated bool                       `json:"truncated"`
}

func (request InventoryAssetRequest) canonicalFilters() bool {
	return request.Provider != "" || request.Account != "" || request.Region != "" || request.Service != "" ||
		request.ResourceType != "" || request.Environment != "" || request.Provenance != ""
}

func (request InventoryAssetRequest) relationFilters() bool {
	return request.Vulnerable != nil || request.HasPackage != nil || request.MinSeverity != ""
}

func (request InventoryAssetRequest) anchored() bool {
	return request.CVE != "" || request.Package != "" || request.PURL != ""
}

func (request InventoryAssetRequest) extended() bool {
	return request.Cursor != "" || request.IncludeVulnerabilities || request.canonicalFilters() || request.relationFilters() || request.anchored()
}

func (request InventoryAssetRequest) wantsVulnerabilities() bool {
	return request.IncludeVulnerabilities || request.relationFilters() || request.CVE != ""
}

func (request *InventoryAssetRequest) normalizeExtended() error {
	for _, field := range []*string{&request.Cursor, &request.Provider, &request.Account, &request.Region, &request.Service, &request.ResourceType, &request.Environment, &request.Provenance, &request.MinSeverity, &request.CVE, &request.Package, &request.PURL} {
		*field = strings.TrimSpace(*field)
		if len(*field) > maxInventoryFilterValueLen && field != &request.Cursor {
			return fmt.Errorf("%w: inventory filter values must be <= %d characters", ErrInvalidRequest, maxInventoryFilterValueLen)
		}
	}
	if request.MinSeverity != "" {
		severity := NormalizeInventorySeverity(request.MinSeverity)
		if severity == InventorySeverityUnknown {
			return fmt.Errorf("%w: min_severity must be one of critical, high, medium, low", ErrInvalidRequest)
		}
		request.MinSeverity = severity
	}
	for _, class := range inventoryCSV(request.Provenance, maxInventoryProvenanceItems) {
		if NormalizeInventoryProvenanceClass(class) != strings.ToLower(class) {
			return fmt.Errorf("%w: provenance must be one of gitops, iac_unattributed, manual, unknown", ErrInvalidRequest)
		}
	}
	if request.Cursor != "" {
		if err := validateCerebroURN(request.Cursor); err != nil {
			return fmt.Errorf("%w: cursor is invalid", ErrInvalidRequest)
		}
	}
	return nil
}

// QueryInventoryAssets lists inventory with optional canonical, vulnerability,
// and package filters. A request without any of those parameters issues the
// same single catalog read as before they existed.
func (s *Service) QueryInventoryAssets(ctx context.Context, request InventoryAssetRequest) (*InventoryAssetPage, error) {
	if s == nil || s.catalog == nil {
		return nil, ErrRuntimeUnavailable
	}
	tenantID := strings.TrimSpace(request.TenantID)
	if tenantID == "" {
		return nil, fmt.Errorf("%w: tenant_id is required", ErrInvalidRequest)
	}
	if err := request.normalizeExtended(); err != nil {
		return nil, err
	}
	filter, empty, err := s.inventoryAssetFilter(ctx, tenantID, request)
	if err != nil {
		return nil, err
	}
	if !request.extended() {
		if empty {
			return &InventoryAssetPage{Assets: []InventoryAsset{}}, nil
		}
		return s.listInventoryCatalogPage(ctx, tenantID, filter, request.Limit)
	}
	limit := normalizeInventoryLimit(request.Limit)
	if empty {
		return &InventoryAssetPage{Assets: []InventoryAsset{}, Page: &InventoryPageInfo{Mode: inventoryQueryMode(request)}}, nil
	}
	assets, info, err := s.collectInventoryAssets(ctx, tenantID, request, filter, limit, request.wantsVulnerabilities())
	if err != nil {
		return nil, err
	}
	if request.wantsVulnerabilities() {
		budget := maxInventoryVulnerabilityDetails - info.detailCalls
		if err := s.expandInventoryVulnerabilities(ctx, tenantID, assets, max(budget, 0)); err != nil {
			return nil, err
		}
		for _, asset := range assets {
			if inventoryVulnerabilityNeedsDetail(asset.Vulnerabilities) {
				info.page.Partial = true
				break
			}
		}
	}
	return &InventoryAssetPage{Assets: assets, Page: info.page}, nil
}

func inventoryQueryMode(request InventoryAssetRequest) string {
	if request.anchored() {
		return InventoryQueryModeAnchor
	}
	return InventoryQueryModeScan
}

func (s *Service) inventoryAssetFilter(ctx context.Context, tenantID string, request InventoryAssetRequest) (ports.EntityCatalogFilter, bool, error) {
	filter := inventoryCatalogFilter(tenantID, request.ApplicationWorkspaceID, request.SourceID, request.Surface)
	filter.Query = strings.TrimSpace(request.Query)
	entityTypes, grouped, err := s.inventoryFilterKinds(ctx, request, filter)
	if err != nil {
		return filter, false, err
	}
	// A group that matches no live kind must return nothing rather than fall
	// through to an unfiltered listing.
	if grouped && len(entityTypes) == 0 {
		return filter, true, nil
	}
	if len(entityTypes) > 0 {
		filter.IncludeKinds = entityTypes
		filter.IncludeKindPrefixes = nil
	}
	return filter, false, nil
}

func (s *Service) listInventoryCatalogPage(ctx context.Context, tenantID string, filter ports.EntityCatalogFilter, limit uint32) (*InventoryAssetPage, error) {
	page, err := s.catalog.ListEntities(ctx, ports.EntityCatalogPageRequest{Filter: filter, Limit: normalizeInventoryLimit(limit)})
	if err != nil {
		return nil, err
	}
	if page == nil || page.TenantID != tenantID {
		return nil, ErrRuntimeUnavailable
	}
	assets := make([]InventoryAsset, 0, len(page.Entities))
	for _, entity := range page.Entities {
		asset := inventoryAssetFromCatalog(entity)
		if strings.TrimSpace(asset.URN) != "" {
			assets = append(assets, asset)
		}
	}
	return &InventoryAssetPage{Assets: assets}, nil
}

type inventoryCollection struct {
	page        *InventoryPageInfo
	detailCalls int
}

func (s *Service) collectInventoryAssets(ctx context.Context, tenantID string, request InventoryAssetRequest, filter ports.EntityCatalogFilter, maxMatches int, withRelations bool) ([]InventoryAsset, *inventoryCollection, error) {
	if request.anchored() {
		return s.collectAnchoredInventoryAssets(ctx, tenantID, request, filter, maxMatches)
	}
	return s.scanInventoryAssets(ctx, tenantID, request, filter, maxMatches, withRelations)
}

func (s *Service) scanInventoryAssets(ctx context.Context, tenantID string, request InventoryAssetRequest, filter ports.EntityCatalogFilter, maxMatches int, withRelations bool) ([]InventoryAsset, *inventoryCollection, error) {
	collection := &inventoryCollection{page: &InventoryPageInfo{Mode: InventoryQueryModeScan}}
	pageSize := min(maxMatches, maxInventoryLimit)
	if request.canonicalFilters() || request.relationFilters() {
		pageSize = maxInventoryLimit
	}
	if withRelations || request.relationFilters() {
		filter.RelationCounts = inventoryRelationCountFilter()
	}
	assets := make([]InventoryAsset, 0, min(maxMatches, maxInventoryLimit))
	after := request.Cursor
	for pageIndex := 0; ; pageIndex++ {
		if pageIndex >= maxInventoryScanPages {
			collection.page.ScanTruncated = true
			collection.page.NextCursor = after
			break
		}
		page, err := s.catalog.ListEntities(ctx, ports.EntityCatalogPageRequest{Filter: filter, Limit: pageSize, AfterAgentKey: after})
		if err != nil {
			return nil, nil, err
		}
		if page == nil || page.TenantID != tenantID {
			return nil, nil, ErrRuntimeUnavailable
		}
		tallies := inventoryRelationTallies(page.RelationCounts)
		candidates := make([]InventoryAsset, 0, len(page.Entities))
		for _, entity := range page.Entities {
			collection.page.Scanned++
			asset := inventoryAssetFromCatalog(entity)
			if strings.TrimSpace(asset.URN) == "" {
				continue
			}
			if filter.RelationCounts != nil {
				asset.Vulnerabilities = summaryFromInventoryTally(tallies[entity.URN])
			}
			if request.matchesCanonical(asset) && request.matchesRelationCounts(asset) {
				candidates = append(candidates, asset)
			}
		}
		lastURN := ""
		if count := len(page.Entities); count > 0 {
			lastURN = page.Entities[count-1].URN
		}
		accepted, resumeAfter, stopped, err := s.acceptInventoryCandidates(ctx, tenantID, request, candidates, maxMatches-len(assets), collection, request.MinSeverity != "")
		if err != nil {
			return nil, nil, err
		}
		assets = append(assets, accepted...)
		if !stopped && len(assets) >= maxMatches {
			if page.Truncated {
				collection.page.NextCursor = page.NextAfterAgentKey
			}
			break
		}
		if stopped {
			if resumeAfter == "" {
				resumeAfter = after
			}
			if resumeAfter != lastURN || page.Truncated {
				collection.page.NextCursor = resumeAfter
			}
			break
		}
		if !page.Truncated {
			break
		}
		after = page.NextAfterAgentKey
	}
	return assets, collection, nil
}

// acceptInventoryCandidates applies filters that need per-asset relation
// detail and stops at the match budget. resumeAfter names the last candidate
// whose evaluation completed so a cursor never skips an unevaluated asset.
func (s *Service) acceptInventoryCandidates(ctx context.Context, tenantID string, request InventoryAssetRequest, candidates []InventoryAsset, remaining int, collection *inventoryCollection, needsDetail bool) ([]InventoryAsset, string, bool, error) {
	if remaining <= 0 {
		return nil, "", len(candidates) > 0, nil
	}
	if !needsDetail {
		if len(candidates) > remaining {
			return candidates[:remaining], candidates[remaining-1].URN, true, nil
		}
		return candidates, "", false, nil
	}
	accepted := make([]InventoryAsset, 0, min(len(candidates), remaining))
	resume := ""
	for start := 0; start < len(candidates); {
		budget := maxInventoryVulnerabilityDetails - collection.detailCalls
		if budget <= 0 {
			collection.page.Partial = true
			return accepted, resume, true, nil
		}
		end := min(start+inventoryVulnerabilityDetailParallism, len(candidates), start+budget)
		chunk := candidates[start:end]
		if err := s.detailInventoryCandidates(ctx, tenantID, request, chunk); err != nil {
			return nil, "", false, err
		}
		collection.detailCalls += len(chunk)
		for offset, asset := range chunk {
			resume = asset.URN
			if !request.matchesDetail(asset) {
				continue
			}
			accepted = append(accepted, asset)
			if len(accepted) >= remaining {
				// Only report a stop when unevaluated candidates remain.
				return accepted, resume, start+offset < len(candidates)-1, nil
			}
		}
		start = end
	}
	return accepted, "", false, nil
}

func (s *Service) detailInventoryCandidates(ctx context.Context, tenantID string, request InventoryAssetRequest, chunk []InventoryAsset) error {
	group, groupCtx := errgroup.WithContext(ctx)
	group.SetLimit(inventoryVulnerabilityDetailParallism)
	for index := range chunk {
		asset := &chunk[index]
		group.Go(func() error {
			if (request.Vulnerable != nil || request.MinSeverity != "") && inventoryVulnerabilityNeedsDetail(asset.Vulnerabilities) {
				packageCount := 0
				if asset.Vulnerabilities != nil {
					packageCount = asset.Vulnerabilities.PackageCount
				}
				summary, err := s.summarizeInventoryVulnerabilities(groupCtx, tenantID, asset.URN, packageCount)
				if err != nil {
					return err
				}
				asset.Vulnerabilities = summary
			}
			if request.HasPackage != nil && request.anchored() && (asset.Vulnerabilities == nil || asset.Vulnerabilities.PackageCount == 0) {
				has, err := s.inventoryHasPackage(groupCtx, tenantID, asset.URN)
				if err != nil {
					return err
				}
				if asset.Vulnerabilities == nil {
					asset.Vulnerabilities = &InventoryVulnerabilitySummary{Partial: true}
				}
				if has {
					asset.Vulnerabilities.PackageCount = 1
				}
			}
			return nil
		})
	}
	return group.Wait()
}

func (request InventoryAssetRequest) matchesDetail(asset InventoryAsset) bool {
	summary := asset.Vulnerabilities
	if summary == nil {
		return !request.relationFilters()
	}
	if request.Vulnerable != nil && (summary.Count > 0) != *request.Vulnerable {
		return false
	}
	if request.MinSeverity != "" && InventorySeverityRank(summary.MaxSeverity) < InventorySeverityRank(request.MinSeverity) {
		return false
	}
	if request.HasPackage != nil && (summary.PackageCount > 0) != *request.HasPackage {
		return false
	}
	return true
}

func (request InventoryAssetRequest) matchesCanonical(asset InventoryAsset) bool {
	if !inventoryValueMatches(request.Provider, asset.Provider) ||
		!inventoryValueMatches(request.Account, asset.Account) ||
		!inventoryValueMatches(request.Region, asset.Region) ||
		!inventoryValueMatches(request.Service, asset.Service) ||
		!inventoryValueMatches(request.ResourceType, asset.ResourceType) ||
		!inventoryValueMatches(request.Environment, asset.Environment) {
		return false
	}
	if request.Provenance != "" {
		class := InventoryProvenanceUnknown
		if asset.Provenance != nil {
			class = asset.Provenance.Class
		}
		if !inventoryValueMatches(request.Provenance, class) {
			return false
		}
	}
	return true
}

func (request InventoryAssetRequest) matchesRelationCounts(asset InventoryAsset) bool {
	summary := asset.Vulnerabilities
	if summary == nil {
		summary = &InventoryVulnerabilitySummary{}
	}
	if request.Vulnerable != nil && (summary.Count > 0) != *request.Vulnerable {
		return false
	}
	if request.HasPackage != nil && (summary.PackageCount > 0) != *request.HasPackage {
		return false
	}
	if request.MinSeverity != "" && summary.Count == 0 {
		return false
	}
	return true
}

// inventoryValueMatches treats a comma-separated filter as an OR list and
// compares case-insensitively.
func inventoryValueMatches(filter, value string) bool {
	if filter == "" {
		return true
	}
	for _, candidate := range strings.Split(filter, ",") {
		if strings.EqualFold(strings.TrimSpace(candidate), strings.TrimSpace(value)) {
			return true
		}
	}
	return false
}

// ListInventoryFacets counts canonical values over the filtered population,
// bounded to maxInventoryFacetAssets matches.
func (s *Service) ListInventoryFacets(ctx context.Context, request InventoryAssetRequest) (*InventoryFacets, error) {
	if s == nil || s.catalog == nil {
		return nil, ErrRuntimeUnavailable
	}
	tenantID := strings.TrimSpace(request.TenantID)
	if tenantID == "" {
		return nil, fmt.Errorf("%w: tenant_id is required", ErrInvalidRequest)
	}
	if err := request.normalizeExtended(); err != nil {
		return nil, err
	}
	result := &InventoryFacets{Facets: map[string][]InventoryFacetValue{}}
	filter, empty, err := s.inventoryAssetFilter(ctx, tenantID, request)
	if err != nil {
		return nil, err
	}
	if empty {
		for _, name := range inventoryFacetNames() {
			result.Facets[name] = []InventoryFacetValue{}
		}
		return result, nil
	}
	assets, collection, err := s.collectInventoryAssets(ctx, tenantID, request, filter, maxInventoryFacetAssets, true)
	if err != nil {
		return nil, err
	}
	budget := maxInventoryVulnerabilityDetails - collection.detailCalls
	if err := s.expandInventoryVulnerabilities(ctx, tenantID, assets, max(budget, 0)); err != nil {
		return nil, err
	}
	result.Total = len(assets)
	result.Scanned = collection.page.Scanned
	result.Truncated = collection.page.ScanTruncated || collection.page.NextCursor != ""
	counts := map[string]map[string]int{}
	for _, name := range inventoryFacetNames() {
		counts[name] = map[string]int{}
	}
	severityPartial := false
	for _, asset := range assets {
		counts["provider"][facetValue(asset.Provider)]++
		counts["account"][facetValue(asset.Account)]++
		counts["region"][facetValue(asset.Region)]++
		counts["service"][facetValue(asset.Service)]++
		counts["resource_type"][facetValue(asset.ResourceType)]++
		counts["environment"][facetValue(asset.Environment)]++
		class := InventoryProvenanceUnknown
		if asset.Provenance != nil {
			class = asset.Provenance.Class
		}
		counts["provenance"][class]++
		summary := asset.Vulnerabilities
		if summary == nil {
			counts["vulnerable"][InventorySeverityUnknown]++
			severityPartial = true
			continue
		}
		if summary.Count == 0 && !summary.Partial {
			counts["vulnerable"]["false"]++
			continue
		}
		counts["vulnerable"]["true"]++
		if summary.Partial && summary.MaxSeverity == "" {
			severityPartial = true
			continue
		}
		counts["severity"][facetValue(summary.MaxSeverity)]++
	}
	for _, name := range inventoryFacetNames() {
		result.Facets[name] = sortedInventoryFacetValues(counts[name])
	}
	if severityPartial || collection.page.Partial {
		result.PartialFacets = append(result.PartialFacets, "severity")
	}
	return result, nil
}

func inventoryFacetNames() []string {
	return []string{"provider", "account", "region", "service", "resource_type", "environment", "provenance", "vulnerable", "severity"}
}

func facetValue(value string) string {
	if value = strings.TrimSpace(value); value == "" {
		return "unknown"
	}
	return strings.ToLower(value)
}

func sortedInventoryFacetValues(counts map[string]int) []InventoryFacetValue {
	values := make([]InventoryFacetValue, 0, len(counts))
	for value, count := range counts {
		values = append(values, InventoryFacetValue{Value: value, Count: count})
	}
	sort.Slice(values, func(i, j int) bool {
		if values[i].Count != values[j].Count {
			return values[i].Count > values[j].Count
		}
		return values[i].Value < values[j].Value
	})
	if len(values) > maxInventoryFacetValues {
		values = values[:maxInventoryFacetValues]
	}
	return values
}

type inventoryAnchorHit struct {
	entity     ports.CatalogEntity
	packageURN string
	version    string
}

func (s *Service) collectAnchoredInventoryAssets(ctx context.Context, tenantID string, request InventoryAssetRequest, filter ports.EntityCatalogFilter, maxMatches int) ([]InventoryAsset, *inventoryCollection, error) {
	collection := &inventoryCollection{page: &InventoryPageInfo{Mode: InventoryQueryModeAnchor}}
	workspace := strings.TrimSpace(request.ApplicationWorkspaceID)
	var hits map[string]inventoryAnchorHit
	if request.CVE != "" {
		vulnerabilityHits, truncated, err := s.inventoryVulnerabilityAnchor(ctx, tenantID, workspace, request.CVE)
		if err != nil {
			return nil, nil, err
		}
		hits = vulnerabilityHits
		collection.page.ScanTruncated = collection.page.ScanTruncated || truncated
	}
	if request.Package != "" || request.PURL != "" {
		_, packageHits, truncated, err := s.inventoryPackageAnchor(ctx, tenantID, workspace, InventoryPackageLookupRequest{Name: request.Package, PURL: request.PURL})
		if err != nil {
			return nil, nil, err
		}
		collection.page.ScanTruncated = collection.page.ScanTruncated || truncated
		if hits == nil {
			hits = packageHits
		} else {
			for urn := range hits {
				if _, ok := packageHits[urn]; !ok {
					delete(hits, urn)
				}
			}
		}
	}
	urns := make([]string, 0, len(hits))
	for urn := range hits {
		urns = append(urns, urn)
	}
	sort.Strings(urns)
	candidates := make([]InventoryAsset, 0, len(urns))
	for _, urn := range urns {
		entity := hits[urn].entity
		collection.page.Scanned++
		if request.Cursor != "" && urn <= request.Cursor {
			continue
		}
		if !inventoryCatalogFilterMatches(filter, entity) {
			continue
		}
		asset := inventoryAssetFromCatalog(entity)
		if !request.matchesCanonical(asset) {
			continue
		}
		candidates = append(candidates, asset)
	}
	packageAnchored := request.Package != "" || request.PURL != ""
	for index := range candidates {
		if packageAnchored && request.wantsVulnerabilities() {
			candidates[index].Vulnerabilities = &InventoryVulnerabilitySummary{PackageCount: 1, Partial: true}
		}
	}
	accepted, resume, stopped, err := s.acceptInventoryCandidates(ctx, tenantID, request, candidates, maxMatches, collection, request.relationFilters())
	if err != nil {
		return nil, nil, err
	}
	if stopped && resume != "" && len(candidates) > 0 && resume != candidates[len(candidates)-1].URN {
		collection.page.NextCursor = resume
	}
	return accepted, collection, nil
}

func (s *Service) inventoryHasPackage(ctx context.Context, tenantID, assetURN string) (bool, error) {
	page, err := s.catalog.ListEntityRelations(ctx, ports.EntityRelationPageRequest{
		TenantID:      tenantID,
		AgentKey:      assetURN,
		Directions:    []ports.EntityRelationDirection{ports.EntityRelationOutgoing},
		Relations:     []string{inventoryRelationContains},
		NeighborKinds: []string{inventoryKindPackage},
		Limit:         1,
	})
	if err != nil {
		return false, err
	}
	if page == nil || page.TenantID != tenantID {
		return false, ErrRuntimeUnavailable
	}
	return len(page.Relations) > 0, nil
}

// inventoryVulnerabilityAnchor resolves assets reached from one vulnerability:
// directly, through an affected package, or through a vulnerability record
// such as a Dependabot alert or scanner finding.
func (s *Service) inventoryVulnerabilityAnchor(ctx context.Context, tenantID, workspace, identifier string) (map[string]inventoryAnchorHit, bool, error) {
	vulnerabilityURN := projectionURN(tenantID, inventoryKindVulnerability, strings.ToLower(strings.TrimSpace(identifier)))
	if err := validateCerebroURN(vulnerabilityURN); err != nil {
		return nil, false, fmt.Errorf("%w: cve is invalid", ErrInvalidRequest)
	}
	request := ports.EntityRelationPageRequest{
		TenantID:   tenantID,
		AgentKey:   vulnerabilityURN,
		Directions: []ports.EntityRelationDirection{ports.EntityRelationIncoming, ports.EntityRelationOutgoing},
		Relations:  []string{inventoryRelationAffectedBy, inventoryRelationAffects},
		Limit:      maxInventoryAnchorFanout,
	}
	relations, truncated, err := s.inventoryRelations(ctx, request)
	if err != nil {
		return nil, false, err
	}
	hits := map[string]inventoryAnchorHit{}
	var packages, records []string
	for _, relation := range relations {
		incomingAffectedBy := relation.Direction == ports.EntityRelationIncoming && relation.Relation == inventoryRelationAffectedBy
		outgoingAffects := relation.Direction == ports.EntityRelationOutgoing && relation.Relation == inventoryRelationAffects
		if !incomingAffectedBy && !outgoingAffects {
			continue
		}
		neighbor := relation.Entity
		switch {
		case neighbor.EntityType == inventoryKindPackage:
			packages = append(packages, neighbor.URN)
		case inventoryVulnerabilityRecordKind(neighbor.EntityType):
			records = append(records, neighbor.URN)
		case workspace == "" && inventoryAnchorAssetKind(neighbor.EntityType):
			hits[neighbor.URN] = inventoryAnchorHit{entity: neighbor}
		}
	}
	if workspace != "" {
		scoped := request
		scoped.NeighborApplicationWorkspaceID = workspace
		scopedRelations, scopedTruncated, err := s.inventoryRelations(ctx, scoped)
		if err != nil {
			return nil, false, err
		}
		truncated = truncated || scopedTruncated
		for _, relation := range scopedRelations {
			if (relation.Direction == ports.EntityRelationIncoming && relation.Relation == inventoryRelationAffectedBy) || (relation.Direction == ports.EntityRelationOutgoing && relation.Relation == inventoryRelationAffects) {
				if inventoryAnchorAssetKind(relation.Entity.EntityType) {
					hits[relation.Entity.URN] = inventoryAnchorHit{entity: relation.Entity}
				}
			}
		}
	}
	second := make([]inventoryAnchorHop, 0, len(packages)+len(records))
	for _, urn := range packages {
		second = append(second, inventoryAnchorHop{agentKey: urn, packageURN: urn, direction: ports.EntityRelationIncoming, relations: []string{inventoryRelationContains}})
	}
	for _, urn := range records {
		second = append(second, inventoryAnchorHop{agentKey: urn, direction: ports.EntityRelationOutgoing, relations: []string{inventoryRelationAffects, inventoryRelationBelongsTo}})
	}
	hopHits, hopTruncated, err := s.followInventoryAnchorHops(ctx, tenantID, workspace, second)
	if err != nil {
		return nil, false, err
	}
	for urn, hit := range hopHits {
		if _, exists := hits[urn]; !exists {
			hits[urn] = hit
		}
	}
	return hits, truncated || hopTruncated, nil
}

type inventoryAnchorHop struct {
	agentKey   string
	packageURN string
	version    string
	direction  ports.EntityRelationDirection
	relations  []string
}

func (s *Service) followInventoryAnchorHops(ctx context.Context, tenantID, workspace string, hops []inventoryAnchorHop) (map[string]inventoryAnchorHit, bool, error) {
	truncated := false
	if len(hops) > maxInventoryAnchorHops {
		hops = hops[:maxInventoryAnchorHops]
		truncated = true
	}
	results := make([][]ports.EntityCatalogRelation, len(hops))
	truncations := make([]bool, len(hops))
	group, groupCtx := errgroup.WithContext(ctx)
	group.SetLimit(inventoryVulnerabilityDetailParallism)
	for index, hop := range hops {
		index, hop := index, hop
		group.Go(func() error {
			relations, hopTruncated, err := s.inventoryRelations(groupCtx, ports.EntityRelationPageRequest{
				TenantID:                       tenantID,
				AgentKey:                       hop.agentKey,
				Directions:                     []ports.EntityRelationDirection{hop.direction},
				Relations:                      hop.relations,
				NeighborApplicationWorkspaceID: workspace,
				Limit:                          maxInventoryAnchorFanout,
			})
			if err != nil {
				return err
			}
			results[index] = relations
			truncations[index] = hopTruncated
			return nil
		})
	}
	if err := group.Wait(); err != nil {
		return nil, false, err
	}
	hits := map[string]inventoryAnchorHit{}
	for index, hop := range hops {
		truncated = truncated || truncations[index]
		for _, relation := range results[index] {
			if !inventoryAnchorAssetKind(relation.Entity.EntityType) {
				continue
			}
			version := hop.version
			if version == "" {
				edge := inventoryEdgeAttributes(relation.AttributesJSON)
				version = firstInventoryString(edge["version"], edge["package_version"], edge["vulnerable_version"], edge["installed_version"])
			}
			if _, exists := hits[relation.Entity.URN]; !exists {
				hits[relation.Entity.URN] = inventoryAnchorHit{entity: relation.Entity, packageURN: hop.packageURN, version: version}
			}
		}
	}
	return hits, truncated, nil
}

func (s *Service) inventoryRelations(ctx context.Context, request ports.EntityRelationPageRequest) ([]ports.EntityCatalogRelation, bool, error) {
	page, err := s.catalog.ListEntityRelations(ctx, request)
	if err != nil {
		return nil, false, err
	}
	if page == nil || page.TenantID != request.TenantID {
		return nil, false, ErrRuntimeUnavailable
	}
	return page.Relations, page.Truncated, nil
}

func inventoryAnchorAssetKind(entityType string) bool {
	entityType = strings.TrimSpace(entityType)
	if entityType == "" || inventoryVulnerabilityRecordKind(entityType) {
		return false
	}
	for _, excluded := range excludedInventoryEntityTypes() {
		if entityType == excluded {
			return false
		}
	}
	return true
}

// inventoryCatalogFilterMatches mirrors the catalog filter for records that
// were reached through relations rather than a catalog listing.
func inventoryCatalogFilterMatches(filter ports.EntityCatalogFilter, entity ports.CatalogEntity) bool {
	entityType := strings.TrimSpace(entity.EntityType)
	if filter.SourceID != "" && entity.SourceID != filter.SourceID {
		return false
	}
	for _, kind := range filter.ExcludeKinds {
		if entityType == kind {
			return false
		}
	}
	for _, prefix := range filter.ExcludeKindPrefixes {
		if strings.HasPrefix(entityType, prefix) {
			return false
		}
	}
	if len(filter.IncludeKinds) > 0 || len(filter.IncludeKindPrefixes) > 0 {
		included := false
		for _, kind := range filter.IncludeKinds {
			included = included || entityType == kind
		}
		for _, prefix := range filter.IncludeKindPrefixes {
			included = included || strings.HasPrefix(entityType, prefix)
		}
		if !included {
			return false
		}
	}
	if query := strings.ToLower(strings.TrimSpace(filter.Query)); query != "" {
		if !strings.Contains(strings.ToLower(entity.URN), query) && !strings.Contains(strings.ToLower(entity.Label), query) && !inventoryAttributesContain(entity.Attributes, query) {
			return false
		}
	}
	return true
}

func inventoryAttributesContain(attrs map[string]string, query string) bool {
	for _, value := range attrs {
		if strings.Contains(strings.ToLower(value), query) {
			return true
		}
	}
	return false
}

// LookupInventoryPackages finds packages by purl or exact name and the
// inventory records that contain them.
func (s *Service) LookupInventoryPackages(ctx context.Context, request InventoryPackageLookupRequest) (*InventoryPackageLookup, error) {
	if s == nil || s.catalog == nil {
		return nil, ErrRuntimeUnavailable
	}
	tenantID := strings.TrimSpace(request.TenantID)
	if tenantID == "" {
		return nil, fmt.Errorf("%w: tenant_id is required", ErrInvalidRequest)
	}
	request.PURL = strings.TrimSpace(request.PURL)
	request.Name = strings.TrimSpace(request.Name)
	request.Ecosystem = strings.TrimSpace(request.Ecosystem)
	request.Version = strings.TrimSpace(request.Version)
	if request.PURL == "" && request.Name == "" {
		return nil, fmt.Errorf("%w: purl or name is required", ErrInvalidRequest)
	}
	for _, value := range []string{request.PURL, request.Name, request.Ecosystem, request.Version} {
		if len(value) > maxInventoryFilterValueLen {
			return nil, fmt.Errorf("%w: package lookup values must be <= %d characters", ErrInvalidRequest, maxInventoryFilterValueLen)
		}
	}
	packages, hits, truncated, err := s.inventoryPackageAnchor(ctx, tenantID, strings.TrimSpace(request.ApplicationWorkspaceID), request)
	if err != nil {
		return nil, err
	}
	urns := make([]string, 0, len(hits))
	for urn := range hits {
		urns = append(urns, urn)
	}
	sort.Strings(urns)
	limit := normalizeInventoryLimit(request.Limit)
	result := &InventoryPackageLookup{Packages: packages, Resources: make([]InventoryPackageResource, 0, min(len(urns), limit)), Truncated: truncated}
	for _, urn := range urns {
		if len(result.Resources) >= limit {
			result.Truncated = true
			break
		}
		hit := hits[urn]
		result.Resources = append(result.Resources, InventoryPackageResource{Asset: inventoryAssetFromCatalog(hit.entity), PackageURN: hit.packageURN, Version: hit.version})
	}
	return result, nil
}

func (s *Service) inventoryPackageAnchor(ctx context.Context, tenantID, workspace string, request InventoryPackageLookupRequest) ([]InventoryPackage, map[string]inventoryAnchorHit, bool, error) {
	version := strings.TrimSpace(request.Version)
	var (
		entities  []ports.CatalogEntity
		truncated bool
		err       error
	)
	if purl := strings.TrimSpace(request.PURL); purl != "" {
		if version == "" {
			if parsed, parseErr := packageurl.FromString(purl); parseErr == nil {
				version = parsed.Version
			}
		}
		entities, truncated, err = s.inventoryPackagesByPURL(ctx, tenantID, purl)
	} else {
		entities, truncated, err = s.inventoryPackagesByName(ctx, tenantID, request.Name, request.Ecosystem)
	}
	if err != nil {
		return nil, nil, false, err
	}
	packages := make([]InventoryPackage, 0, len(entities))
	hops := make([]inventoryAnchorHop, 0, len(entities))
	for _, entity := range entities {
		attrs := entity.Attributes
		canonical := inventoryBoolAttribute(attrs, "canonical")
		packageVersion := ""
		if !canonical {
			packageVersion = inventoryAttr(attrs, "version")
		}
		packages = append(packages, InventoryPackage{URN: entity.URN, Name: firstInventoryString(attrs["name"], entity.Label), Ecosystem: inventoryAttr(attrs, "ecosystem"), PURL: inventoryAttr(attrs, "purl"), Version: packageVersion, Canonical: canonical})
		hops = append(hops, inventoryAnchorHop{agentKey: entity.URN, packageURN: entity.URN, version: packageVersion, direction: ports.EntityRelationIncoming, relations: []string{inventoryRelationContains}})
	}
	hits, hopTruncated, err := s.followInventoryAnchorHops(ctx, tenantID, workspace, hops)
	if err != nil {
		return nil, nil, false, err
	}
	if version != "" {
		for urn, hit := range hits {
			if !strings.EqualFold(strings.TrimSpace(hit.version), version) {
				delete(hits, urn)
			}
		}
	}
	return packages, hits, truncated || hopTruncated, nil
}

func (s *Service) inventoryPackagesByPURL(ctx context.Context, tenantID, purl string) ([]ports.CatalogEntity, bool, error) {
	canonicalURN := projectionURN(tenantID, inventoryKindPackage, "canonical", canonicalPackageImpactIdentity(purl))
	if err := validateCerebroURN(canonicalURN); err != nil {
		return nil, false, fmt.Errorf("%w: purl is invalid", ErrInvalidRequest)
	}
	page, err := s.catalog.ListEntities(ctx, ports.EntityCatalogPageRequest{Filter: ports.EntityCatalogFilter{TenantID: tenantID, ExactAgentKey: canonicalURN}, Limit: 1})
	if err != nil {
		return nil, false, err
	}
	if page == nil || page.TenantID != tenantID {
		return nil, false, ErrRuntimeUnavailable
	}
	if len(page.Entities) == 0 {
		return nil, false, nil
	}
	entities := []ports.CatalogEntity{page.Entities[0]}
	// Scoped packages carry installed versions and are what software
	// inventories attach to, so follow represents back to them.
	scoped, truncated, err := s.inventoryRelations(ctx, ports.EntityRelationPageRequest{
		TenantID:      tenantID,
		AgentKey:      canonicalURN,
		Directions:    []ports.EntityRelationDirection{ports.EntityRelationIncoming},
		Relations:     []string{inventoryRelationRepresents},
		NeighborKinds: []string{inventoryKindPackage},
		Limit:         maxInventoryAnchorPackages,
	})
	if err != nil {
		return nil, false, err
	}
	for _, relation := range scoped {
		entities = append(entities, relation.Entity)
	}
	return entities, truncated, nil
}

func (s *Service) inventoryPackagesByName(ctx context.Context, tenantID, name, ecosystem string) ([]ports.CatalogEntity, bool, error) {
	page, err := s.catalog.ListEntities(ctx, ports.EntityCatalogPageRequest{Filter: ports.EntityCatalogFilter{TenantID: tenantID, IncludeKinds: []string{inventoryKindPackage}, Query: name, QueryAttributes: true}, Limit: maxInventoryLimit})
	if err != nil {
		return nil, false, err
	}
	if page == nil || page.TenantID != tenantID {
		return nil, false, ErrRuntimeUnavailable
	}
	truncated := page.Truncated
	entities := make([]ports.CatalogEntity, 0, maxInventoryAnchorPackages)
	for _, entity := range page.Entities {
		if entity.EntityType != inventoryKindPackage || !strings.EqualFold(firstInventoryString(entity.Attributes["name"], entity.Label), name) {
			continue
		}
		if ecosystem != "" && !strings.EqualFold(inventoryAttr(entity.Attributes, "ecosystem"), ecosystem) {
			continue
		}
		if len(entities) >= maxInventoryAnchorPackages {
			truncated = true
			break
		}
		entities = append(entities, entity)
	}
	return entities, truncated, nil
}

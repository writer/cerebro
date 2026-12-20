package mcpoperations

const (
	InventoryToolDefaultLimit = 25
	InventoryToolMaxLimit     = 100
)

type InventoryToolDefinition struct {
	Name         string
	Title        string
	Description  string
	InputSchema  InputSchema
	OutputSchema OutputSchema
}

// InventoryToolDefinitions describes the read-only inventory tools. The
// surface enum mirrors the HTTP API: an omitted surface counts all records.
func InventoryToolDefinitions() []InventoryToolDefinition {
	str := func() map[string]any { return map[string]any{"type": "string"} }
	enum := func(values ...string) map[string]any { return map[string]any{"type": "string", "enum": values} }
	array := map[string]any{"type": "array"}
	surface := enum("asset", "component", "signal", "alias", "raw_record", "all")
	limit := LimitSchema(InventoryToolMaxLimit, "inventory records")
	filters := func(extra map[string]any) InputSchema {
		properties := map[string]any{
			"tenant_id": str(), "source_id": str(), "surface": surface, "category_id": str(), "entity_type": str(), "query": str(),
			"provider": str(), "account": str(), "region": str(), "service": str(), "resource_type": str(), "environment": str(),
			"provenance":   enum("gitops", "iac_unattributed", "manual", "unknown"),
			"min_severity": enum("critical", "high", "medium", "low"),
			"cve":          str(), "package": str(), "purl": str(),
			"has_package": map[string]any{"type": "boolean"},
		}
		for key, value := range extra {
			properties[key] = value
		}
		return objectSchema(properties, nil)
	}
	output := func(properties map[string]any) OutputSchema { return ResponseSchema(Properties(properties)) }
	return []InventoryToolDefinition{
		{
			Name: "cerebro.inventory.categories", Title: "Inventory Categories",
			Description:  "List inventory categories with record counts and their Devices, IAM, Code, Cloud, or SaaS group. Omitted surface counts all records; pass surface=asset for reviewable assets only.",
			InputSchema:  objectSchema(map[string]any{"tenant_id": str(), "source_id": str(), "surface": surface, "limit": LimitSchema(InventoryToolMaxLimit, "categories")}, nil),
			OutputSchema: output(map[string]any{"categories": array}),
		},
		{
			Name: "cerebro.inventory.list", Title: "List Inventory",
			Description:  "List normalized inventory records with provider, account, region, service, resource type, environment, owner, tags, and provenance, filtered by those fields or by vulnerability, CVE, package, or purl. Filtered requests scan a bounded number of catalog pages and return page.next_cursor to continue.",
			InputSchema:  filters(map[string]any{"vulnerable": map[string]any{"type": "boolean"}, "include_vulnerabilities": map[string]any{"type": "boolean"}, "cursor": str(), "limit": limit}),
			OutputSchema: output(map[string]any{"assets": array, "page": map[string]any{"type": "object"}}),
		},
		{
			Name: "cerebro.inventory.facets", Title: "Inventory Facets",
			Description:  "Count inventory records by provider, account, region, service, resource type, environment, provenance, vulnerable, and severity under the same filters as cerebro.inventory.list. Counts are bounded; truncated and partial_facets mark incomplete answers.",
			InputSchema:  filters(map[string]any{"vulnerable": map[string]any{"type": "boolean"}}),
			OutputSchema: output(map[string]any{"facets": map[string]any{"type": "object"}, "total": map[string]any{"type": "integer"}, "truncated": map[string]any{"type": "boolean"}}),
		},
		{
			Name: "cerebro.inventory.get", Title: "Get Inventory Record",
			Description:  "Return one normalized inventory record by Cerebro URN with its vulnerability summary and sensitive attributes redacted.",
			InputSchema:  objectSchema(map[string]any{"urn": str()}, []string{"urn"}),
			OutputSchema: output(map[string]any{"asset": map[string]any{"type": "object"}}),
		},
		{
			Name: "cerebro.inventory.vulnerable", Title: "Vulnerable Inventory",
			Description:  "List inventory records with open vulnerabilities and per-record severity, known-exploited, top CVE, and package summaries. Narrow with min_severity, cve, package, purl, or the canonical inventory filters.",
			InputSchema:  filters(map[string]any{"cursor": str(), "limit": limit}),
			OutputSchema: output(map[string]any{"assets": array, "page": map[string]any{"type": "object"}}),
		},
		{
			Name: "cerebro.inventory.packages", Title: "Inventory Package Lookup",
			Description:  "Find packages by purl or exact name and the inventory records that contain them, optionally narrowed by ecosystem and installed version.",
			InputSchema:  objectSchema(map[string]any{"tenant_id": str(), "purl": str(), "name": str(), "ecosystem": str(), "version": str(), "limit": limit}, nil),
			OutputSchema: output(map[string]any{"packages": array, "resources": array, "truncated": map[string]any{"type": "boolean"}}),
		},
	}
}

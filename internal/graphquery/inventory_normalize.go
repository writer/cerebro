package graphquery

import (
	"encoding/json"
	"sort"
	"strings"

	"github.com/writer/cerebro/internal/ports"
)

const (
	InventoryProvenanceGitOps          = "gitops"
	InventoryProvenanceIaCUnattributed = "iac_unattributed"
	InventoryProvenanceManual          = "manual"
	InventoryProvenanceUnknown         = "unknown"

	maxInventoryTags            = 64
	maxInventoryTagValueLength  = 256
	maxInventoryProvenanceItems = 16
)

// InventoryProvenance is read from provenance_* attributes written by the
// projection layer; inventory never infers it.
type InventoryProvenance struct {
	Class      string   `json:"class"`
	Tool       string   `json:"tool,omitempty"`
	Stack      string   `json:"stack,omitempty"`
	Repository string   `json:"repository,omitempty"`
	Actor      string   `json:"actor,omitempty"`
	Evidence   []string `json:"evidence,omitempty"`
}

// inventoryNormalizer fills provider-specific canonical fields. Generic
// fallbacks run afterwards and only fill fields a normalizer left empty.
type inventoryNormalizer func(entity ports.CatalogEntity, asset *InventoryAsset)

var inventoryNormalizers = map[string]inventoryNormalizer{
	"aws":              normalizeAWSInventoryAsset,
	"azure":            normalizeAzureInventoryAsset,
	"gcp":              normalizeGCPInventoryAsset,
	"github":           normalizeCodeHostInventoryAsset,
	"gitlab":           normalizeCodeHostInventoryAsset,
	"bitbucket":        normalizeCodeHostInventoryAsset,
	"okta":             normalizeIdentityProviderInventoryAsset,
	"google_workspace": normalizeIdentityProviderInventoryAsset,
	"auth0":            normalizeIdentityProviderInventoryAsset,
	"kubernetes":       normalizeKubernetesInventoryAsset,
	"sentinelone":      normalizeEndpointInventoryAsset,
	"kolide":           normalizeEndpointInventoryAsset,
	"kandji":           normalizeEndpointInventoryAsset,
	"jamf":             normalizeEndpointInventoryAsset,
	"intune":           normalizeEndpointInventoryAsset,
	"trusted_endpoint": normalizeEndpointInventoryAsset,
	"crowdstrike":      normalizeEndpointInventoryAsset,
	"tenable":          normalizeScannerInventoryAsset,
	"qualys":           normalizeScannerInventoryAsset,
	"rapid7":           normalizeScannerInventoryAsset,
	"snyk":             normalizeScannerInventoryAsset,
	"wiz":              normalizeScannerInventoryAsset,
}

var inventoryProviderAliases = map[string]string{
	"jamf_pro":           "jamf",
	"microsoft_intune":   "intune",
	"gsuite":             "google_workspace",
	"googleworkspace":    "google_workspace",
	"bitbucket_cloud":    "bitbucket",
	"crowdstrike_falcon": "crowdstrike",
	"k8s":                "kubernetes",
}

// Entity-type namespaces that do not name the upstream provider.
var inventoryGenericNamespaces = map[string]bool{
	"cerebro": true, "cloud": true, "container": true, "endpoint": true, "external": true,
	"grc": true, "identifier": true, "identity": true, "internet": true, "owner": true,
	"policy": true, "privileged": true, "runtime": true, "saas": true, "sdk": true,
	"security": true, "vendor": true,
}

func normalizeInventoryAsset(entity ports.CatalogEntity, asset *InventoryAsset) {
	if asset == nil {
		return
	}
	attrs := entity.Attributes
	asset.Provider = inventoryProvider(entity)
	if normalizer := inventoryNormalizers[asset.Provider]; normalizer != nil {
		normalizer(entity, asset)
	}
	asset.Tags = inventoryTags(asset.Provider, attrs)
	setInventoryField(&asset.Account, inventoryAttr(attrs, "account_id", "aws_account_id", "cloud_account_id", "subscription_id", "gcp_project_id", "project_id"))
	setInventoryField(&asset.Region, inventoryAttr(attrs, "region", "aws_region", "location", "zone"))
	setInventoryField(&asset.Service, inventoryAttr(attrs, "service"))
	setInventoryField(&asset.Service, inventoryServiceFromEntityType(asset.Provider, entity.EntityType))
	setInventoryField(&asset.ResourceType, inventoryResourceTypeFromEntityType(asset.Provider, entity.EntityType))
	setInventoryField(&asset.ResourceType, strings.ToLower(inventoryAttr(attrs, "resource_type")))
	setInventoryField(&asset.NativeID, inventoryAttr(attrs, "resource_arn", "arn", "resource_id", "external_id", "id"))
	setInventoryField(&asset.NativeID, inventoryURNLocalID(entity.URN))
	setInventoryField(&asset.Name, inventoryAttr(attrs, "resource_name", "name", "display_name", "hostname", "computer_name"))
	setInventoryField(&asset.Name, strings.TrimSpace(entity.Label))
	asset.Environment = firstInventoryString(inventoryAttr(attrs, "environment", "env", "stage", "deployment_environment"), inventoryTagValue(asset.Tags, "environment", "env", "stage"))
	asset.Owner = firstInventoryString(inventoryAttr(attrs, "accountability_principal", "owner", "owner_email", "application_owner", "service_owner", "business_owner"), inventoryTagValue(asset.Tags, "owner", "application_owner", "service_owner", "business_owner"))
	asset.Provenance = inventoryProvenance(attrs)
}

func inventoryProvider(entity ports.CatalogEntity) string {
	entityType := strings.ToLower(strings.TrimSpace(entity.EntityType))
	if namespace, _, ok := strings.Cut(entityType, "."); ok && namespace != "" && !inventoryGenericNamespaces[namespace] {
		return canonicalInventoryProvider(namespace)
	}
	attrs := entity.Attributes
	if provider := inventoryAttr(attrs, "resource_provider", "cloud_provider", "source_provider", "source_product", "provider"); provider != "" {
		return canonicalInventoryProvider(provider)
	}
	return canonicalInventoryProvider(entity.SourceID)
}

func canonicalInventoryProvider(value string) string {
	normalized := strings.ReplaceAll(strings.ToLower(strings.TrimSpace(value)), "-", "_")
	if alias, ok := inventoryProviderAliases[normalized]; ok {
		return alias
	}
	return normalized
}

func normalizeAWSInventoryAsset(entity ports.CatalogEntity, asset *InventoryAsset) {
	attrs := entity.Attributes
	arn := firstInventoryString(inventoryAttr(attrs, "resource_arn", "arn"), inventoryARNCandidate(attrs["resource_id"]))
	asset.NativeID = firstInventoryString(arn, inventoryAttr(attrs, "resource_id", "instance_id", "image_uri"))
	asset.Account = firstInventoryString(inventoryAWSAccountID(attrs["aws_account_id"]), inventoryAWSAccountID(attrs["account_id"]), inventoryAWSAccountID(attrs["domain"]), inventoryARNPart(arn, 4))
	asset.Region = firstInventoryString(inventoryAttr(attrs, "region", "aws_region"), inventoryARNPart(arn, 3))
	asset.Service = inventoryServiceFromEntityType("aws", entity.EntityType)
	// Cloud Control types arrive as aws.aws::<service>::<type>.
	if parts := strings.Split(inventoryEntityTypeRemainder("aws", entity.EntityType), "::"); len(parts) == 3 && parts[0] == "aws" && parts[1] != "" && parts[2] != "" {
		asset.Service = parts[1]
		asset.ResourceType = parts[1] + "." + parts[2]
	}
	if asset.Service == "" {
		asset.Service = inventoryARNPart(arn, 2)
	}
	asset.Name = inventoryAttr(attrs, "resource_name", "name", "image_uri")
}

func normalizeAzureInventoryAsset(entity ports.CatalogEntity, asset *InventoryAsset) {
	attrs := entity.Attributes
	asset.Account = firstInventoryString(inventoryAttr(attrs, "subscription_id"), inventoryAzureSubscription(firstInventoryString(attrs["resource_id"], attrs["scope"])))
	asset.Region = inventoryAttr(attrs, "location", "region")
	asset.NativeID = inventoryAttr(attrs, "resource_id", "id")
}

func normalizeGCPInventoryAsset(entity ports.CatalogEntity, asset *InventoryAsset) {
	attrs := entity.Attributes
	asset.Account = inventoryAttr(attrs, "gcp_project_id", "project_id")
	asset.Region = inventoryAttr(attrs, "region", "location", "zone")
	asset.NativeID = inventoryAttr(attrs, "resource_id", "self_link", "id")
}

func normalizeCodeHostInventoryAsset(entity ports.CatalogEntity, asset *InventoryAsset) {
	attrs := entity.Attributes
	asset.Account = inventoryAttr(attrs, "owner_login", "org", "organization", "owner", "namespace")
	if asset.Account == "" {
		if owner, _, ok := strings.Cut(inventoryAttr(attrs, "repository", "full_name"), "/"); ok {
			asset.Account = owner
		}
	}
	asset.NativeID = inventoryAttr(attrs, "repo_id", "resource_id", "repository", "login", "id")
	asset.Name = inventoryAttr(attrs, "repository", "full_name", "name", "login")
}

func normalizeIdentityProviderInventoryAsset(entity ports.CatalogEntity, asset *InventoryAsset) {
	attrs := entity.Attributes
	asset.Account = inventoryAttr(attrs, "domain", "org", "customer_id", "tenant")
	asset.Service = "identity"
	asset.NativeID = inventoryAttr(attrs, "user_id", "group_id", "app_id", "application_id", "resource_id", "id")
	asset.Name = inventoryAttr(attrs, "login", "email", "name", "display_name", "label")
}

func normalizeKubernetesInventoryAsset(entity ports.CatalogEntity, asset *InventoryAsset) {
	attrs := entity.Attributes
	asset.Account = inventoryAttr(attrs, "cloud_account_id", "aws_account_id", "account_id", "subscription_id", "project_id", "cluster_name", "cluster_id")
	asset.Service = "kubernetes"
	asset.NativeID = inventoryAttr(attrs, "uid", "provider_id", "resource_id", "node_name", "name")
	asset.Name = inventoryAttr(attrs, "name", "node_name", "resource_name")
}

func normalizeEndpointInventoryAsset(entity ports.CatalogEntity, asset *InventoryAsset) {
	attrs := entity.Attributes
	asset.Account = inventoryAttr(attrs, "account_name", "account_id", "site_name", "tenant")
	asset.Service = "endpoint"
	asset.NativeID = inventoryAttr(attrs, "agent_id", "agent_uuid", "device_id", "device_uuid", "udid", "serial_number", "resource_id")
	asset.Name = inventoryAttr(attrs, "computer_name", "hostname", "device_name", "name", "resource_name")
}

func normalizeScannerInventoryAsset(entity ports.CatalogEntity, asset *InventoryAsset) {
	attrs := entity.Attributes
	asset.NativeID = inventoryAttr(attrs, "asset_id", "resource_id", "project_id", "id")
	asset.Name = inventoryAttr(attrs, "hostname", "fqdn", "name", "resource_name", "ip_address")
}

func inventoryServiceFromEntityType(provider, entityType string) string {
	remainder := inventoryEntityTypeRemainder(provider, entityType)
	service, rest, ok := strings.Cut(remainder, ".")
	if !ok || rest == "" {
		return ""
	}
	return service
}

func inventoryResourceTypeFromEntityType(provider, entityType string) string {
	return inventoryEntityTypeRemainder(provider, entityType)
}

func inventoryEntityTypeRemainder(provider, entityType string) string {
	entityType = strings.ToLower(strings.TrimSpace(entityType))
	namespace, remainder, ok := strings.Cut(entityType, ".")
	if !ok || provider == "" || canonicalInventoryProvider(namespace) != provider {
		return ""
	}
	return remainder
}

func inventoryAttr(attrs map[string]string, keys ...string) string {
	for _, key := range keys {
		if value := strings.TrimSpace(attrs[key]); value != "" {
			return value
		}
	}
	return ""
}

func setInventoryField(field *string, value string) {
	if strings.TrimSpace(*field) == "" {
		*field = strings.TrimSpace(value)
	}
}

func inventoryURNLocalID(urn string) string {
	parts := strings.SplitN(strings.TrimSpace(urn), ":", 5)
	if len(parts) != 5 || parts[0] != "urn" || parts[1] != "cerebro" {
		return ""
	}
	return parts[4]
}

func inventoryAWSAccountID(value string) string {
	value = strings.TrimSpace(value)
	if len(value) != 12 {
		return ""
	}
	for _, r := range value {
		if r < '0' || r > '9' {
			return ""
		}
	}
	return value
}

func inventoryARNCandidate(value string) string {
	value = strings.TrimSpace(value)
	if strings.HasPrefix(value, "arn:") {
		return value
	}
	return ""
}

// inventoryARNPart returns arn:partition:service:region:account fields by index.
func inventoryARNPart(arn string, index int) string {
	parts := strings.SplitN(strings.TrimSpace(arn), ":", 6)
	if len(parts) < 6 || parts[0] != "arn" || index >= len(parts) {
		return ""
	}
	return strings.TrimSpace(parts[index])
}

func inventoryAzureSubscription(scope string) string {
	parts := strings.Split(strings.Trim(strings.TrimSpace(scope), "/"), "/")
	for index := 0; index+1 < len(parts); index++ {
		if strings.EqualFold(parts[index], "subscriptions") {
			return parts[index+1]
		}
	}
	return ""
}

func inventoryTags(provider string, attrs map[string]string) map[string]string {
	if len(attrs) == 0 {
		return nil
	}
	tags := map[string]string{}
	add := func(key, value string) {
		key = strings.TrimSpace(key)
		value = strings.TrimSpace(value)
		if key == "" || value == "" || len(tags) >= maxInventoryTags {
			return
		}
		if _, exists := tags[key]; exists {
			return
		}
		tags[truncateInventoryString(key, maxInventoryTagValueLength)] = truncateInventoryString(value, maxInventoryTagValueLength)
	}
	for _, key := range []string{"tags", "labels"} {
		for tagKey, tagValue := range inventoryJSONTags(attrs[key]) {
			add(tagKey, tagValue)
		}
	}
	keys := make([]string, 0, len(attrs))
	for key := range attrs {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	for _, key := range keys {
		switch {
		case strings.HasPrefix(key, "tag:"):
			add(strings.TrimPrefix(key, "tag:"), attrs[key])
		case strings.HasPrefix(key, "tags."):
			add(strings.TrimPrefix(key, "tags."), attrs[key])
		case strings.HasPrefix(key, "labels."):
			add(strings.TrimPrefix(key, "labels."), attrs[key])
		case provider == "gcp" && strings.HasPrefix(key, "label_"):
			// GCP sources flatten resource labels as label_<key>.
			add(strings.TrimPrefix(key, "label_"), attrs[key])
		}
	}
	if len(tags) == 0 {
		return nil
	}
	return tags
}

func inventoryJSONTags(raw string) map[string]string {
	raw = strings.TrimSpace(raw)
	if raw == "" || (raw[0] != '{' && raw[0] != '[') {
		return nil
	}
	result := map[string]string{}
	var object map[string]any
	if err := json.Unmarshal([]byte(raw), &object); err == nil {
		for key, value := range object {
			if text, ok := value.(string); ok {
				result[key] = text
			}
		}
		return result
	}
	var list []map[string]any
	if err := json.Unmarshal([]byte(raw), &list); err == nil {
		for _, item := range list {
			key := firstInventoryJSONString(item, "Key", "key")
			value := firstInventoryJSONString(item, "Value", "value")
			if key != "" {
				result[key] = value
			}
		}
	}
	return result
}

func firstInventoryJSONString(item map[string]any, keys ...string) string {
	for _, key := range keys {
		if value, ok := item[key].(string); ok {
			return value
		}
	}
	return ""
}

func inventoryTagValue(tags map[string]string, keys ...string) string {
	if len(tags) == 0 {
		return ""
	}
	for _, key := range keys {
		for tagKey, value := range tags {
			if strings.EqualFold(tagKey, key) && strings.TrimSpace(value) != "" {
				return strings.TrimSpace(value)
			}
		}
	}
	return ""
}

func inventoryProvenance(attrs map[string]string) *InventoryProvenance {
	class := strings.ToLower(inventoryAttr(attrs, "provenance_class"))
	tool := inventoryAttr(attrs, "provenance_tool")
	stack := inventoryAttr(attrs, "provenance_stack")
	repository := inventoryAttr(attrs, "provenance_repository")
	actor := inventoryAttr(attrs, "provenance_actor")
	evidence := inventoryCSV(attrs["provenance_evidence"], maxInventoryProvenanceItems)
	if class == "" && tool == "" && stack == "" && repository == "" && actor == "" && len(evidence) == 0 {
		return nil
	}
	return &InventoryProvenance{Class: NormalizeInventoryProvenanceClass(class), Tool: tool, Stack: stack, Repository: repository, Actor: actor, Evidence: evidence}
}

// NormalizeInventoryProvenanceClass maps unrecognized classes to unknown so a
// future writer value never masquerades as a known provenance.
func NormalizeInventoryProvenanceClass(class string) string {
	switch strings.ToLower(strings.TrimSpace(class)) {
	case InventoryProvenanceGitOps:
		return InventoryProvenanceGitOps
	case InventoryProvenanceIaCUnattributed:
		return InventoryProvenanceIaCUnattributed
	case InventoryProvenanceManual:
		return InventoryProvenanceManual
	default:
		return InventoryProvenanceUnknown
	}
}

func inventoryCSV(value string, limit int) []string {
	var result []string
	for _, part := range strings.Split(value, ",") {
		if trimmed := strings.TrimSpace(part); trimmed != "" && len(result) < limit {
			result = append(result, trimmed)
		}
	}
	return result
}

func truncateInventoryString(value string, limit int) string {
	if len(value) <= limit {
		return value
	}
	return value[:limit]
}

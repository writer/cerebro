package graphquery

import (
	"encoding/json"
	"reflect"
	"testing"

	"github.com/writer/cerebro/internal/ports"
)

func normalizedInventoryAsset(entity ports.CatalogEntity) InventoryAsset {
	return inventoryAssetFromCatalog(entity)
}

func TestNormalizeInventoryAssetPerSource(t *testing.T) {
	tests := []struct {
		name   string
		entity ports.CatalogEntity
		want   InventoryCanonicalFields
	}{
		{
			name: "aws arn",
			entity: ports.CatalogEntity{URN: "urn:cerebro:tenant-a:aws.ec2.instance:i-0abc", EntityType: "aws.ec2.instance", SourceID: "aws", Label: "web-1", Attributes: map[string]string{
				"resource_arn": "arn:aws:ec2:us-west-2:111122223333:instance/i-0abc",
				"tags":         `[{"Key":"Environment","Value":"staging"},{"Key":"team","Value":"platform"}]`,
			}},
			want: InventoryCanonicalFields{Provider: "aws", Account: "111122223333", Region: "us-west-2", Service: "ec2", ResourceType: "ec2.instance", NativeID: "arn:aws:ec2:us-west-2:111122223333:instance/i-0abc", Name: "web-1", Environment: "staging", Tags: map[string]string{"Environment": "staging", "team": "platform"}},
		},
		{
			name: "aws cloud control type",
			entity: ports.CatalogEntity{URN: "urn:cerebro:tenant-a:aws.aws::ec2::instance:i-1", EntityType: "aws.aws::ec2::instance", Attributes: map[string]string{
				"resource_id": "i-1", "domain": "111122223333", "region": "eu-west-1",
			}},
			want: InventoryCanonicalFields{Provider: "aws", Account: "111122223333", Region: "eu-west-1", Service: "ec2", ResourceType: "ec2.instance", NativeID: "i-1"},
		},
		{
			name: "gcp labels",
			entity: ports.CatalogEntity{URN: "urn:cerebro:tenant-a:gcp.compute.instance:vm-1", EntityType: "gcp.compute.instance", Label: "vm-1", Attributes: map[string]string{
				"project_id": "example-project", "zone": "us-central1-a", "label_env": "prod", "label_owner": "team-a@example.com",
			}},
			want: InventoryCanonicalFields{Provider: "gcp", Account: "example-project", Region: "us-central1-a", Service: "compute", ResourceType: "compute.instance", NativeID: "vm-1", Name: "vm-1", Environment: "prod", Owner: "team-a@example.com", Tags: map[string]string{"env": "prod", "owner": "team-a@example.com"}},
		},
		{
			name: "github repository",
			entity: ports.CatalogEntity{URN: "urn:cerebro:tenant-a:github.repository:example-org/api", EntityType: "github.repository", Attributes: map[string]string{
				"repository": "example-org/api", "repo_id": "42",
			}},
			want: InventoryCanonicalFields{Provider: "github", Account: "example-org", ResourceType: "repository", NativeID: "42", Name: "example-org/api"},
		},
		{
			name: "okta user",
			entity: ports.CatalogEntity{URN: "urn:cerebro:tenant-a:okta.user:00u1", EntityType: "okta.user", Attributes: map[string]string{
				"domain": "example.okta.test", "user_id": "00u1", "login": "user@example.com",
			}},
			want: InventoryCanonicalFields{Provider: "okta", Account: "example.okta.test", Service: "identity", ResourceType: "user", NativeID: "00u1", Name: "user@example.com"},
		},
		{
			name: "kubernetes pod",
			entity: ports.CatalogEntity{URN: "urn:cerebro:tenant-a:kubernetes.pod:uid-1", EntityType: "kubernetes.pod", Attributes: map[string]string{
				"cluster_name": "cluster-a", "uid": "uid-1", "name": "api-0", "labels": `{"app":"api"}`,
			}},
			want: InventoryCanonicalFields{Provider: "kubernetes", Account: "cluster-a", Service: "kubernetes", ResourceType: "pod", NativeID: "uid-1", Name: "api-0", Tags: map[string]string{"app": "api"}},
		},
		{
			name: "sentinelone agent",
			entity: ports.CatalogEntity{URN: "urn:cerebro:tenant-a:sentinelone.agent:a1", EntityType: "sentinelone.agent", Attributes: map[string]string{
				"agent_id": "a1", "computer_name": "laptop-1", "site_name": "site-a",
			}},
			want: InventoryCanonicalFields{Provider: "sentinelone", Account: "site-a", Service: "endpoint", ResourceType: "agent", NativeID: "a1", Name: "laptop-1"},
		},
		{
			name: "kolide device",
			entity: ports.CatalogEntity{URN: "urn:cerebro:tenant-a:kolide.device:d1", EntityType: "kolide.device", Attributes: map[string]string{
				"device_id": "d1", "hostname": "laptop-2",
			}},
			want: InventoryCanonicalFields{Provider: "kolide", Service: "endpoint", ResourceType: "device", NativeID: "d1", Name: "laptop-2"},
		},
		{
			name: "kandji device",
			entity: ports.CatalogEntity{URN: "urn:cerebro:tenant-a:kandji.device:d2", EntityType: "kandji.device", Attributes: map[string]string{
				"device_id": "d2", "device_name": "laptop-3", "serial_number": "SER1",
			}},
			want: InventoryCanonicalFields{Provider: "kandji", Service: "endpoint", ResourceType: "device", NativeID: "d2", Name: "laptop-3"},
		},
		{
			name: "jamf alias from attributes",
			entity: ports.CatalogEntity{URN: "urn:cerebro:tenant-a:endpoint.device:c1", EntityType: "endpoint.device", Attributes: map[string]string{
				"source_provider": "jamf_pro", "udid": "c1", "computer_name": "mac-1",
			}},
			want: InventoryCanonicalFields{Provider: "jamf", Service: "endpoint", NativeID: "c1", Name: "mac-1"},
		},
		{
			name: "trusted endpoint",
			entity: ports.CatalogEntity{URN: "urn:cerebro:tenant-a:trusted_endpoint.device:t1", EntityType: "trusted_endpoint.device", Attributes: map[string]string{
				"device_uuid": "t1", "hostname": "laptop-4",
			}},
			want: InventoryCanonicalFields{Provider: "trusted_endpoint", Service: "endpoint", ResourceType: "device", NativeID: "t1", Name: "laptop-4"},
		},
		{
			name:   "unknown future type",
			entity: ports.CatalogEntity{URN: "urn:cerebro:tenant-a:acme.widget.gizmo:g1", EntityType: "acme.widget.gizmo", Label: "Gizmo", Attributes: map[string]string{"region": "zone-9"}},
			want:   InventoryCanonicalFields{Provider: "acme", Region: "zone-9", Service: "widget", ResourceType: "widget.gizmo", NativeID: "g1", Name: "Gizmo"},
		},
		{
			name:   "missing attributes falls back to source and urn",
			entity: ports.CatalogEntity{URN: "urn:cerebro:tenant-a:runtime.host:h1", EntityType: "runtime.host", SourceID: "acme-cloud", Label: "host-1"},
			want:   InventoryCanonicalFields{Provider: "acme_cloud", NativeID: "h1", Name: "host-1"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := normalizedInventoryAsset(tt.entity)
			if !reflect.DeepEqual(got.InventoryCanonicalFields, tt.want) {
				t.Fatalf("normalized = %#v\nwant %#v", got.InventoryCanonicalFields, tt.want)
			}
			if got.Provenance != nil {
				t.Fatalf("provenance without projection attributes = %#v", got.Provenance)
			}
			if got.URN != tt.entity.URN || got.EntityType != tt.entity.EntityType {
				t.Fatalf("legacy fields changed: %#v", got)
			}
		})
	}
}

func TestNormalizeInventoryProvenanceReadsProjectionAttributesOnly(t *testing.T) {
	asset := normalizedInventoryAsset(ports.CatalogEntity{URN: "urn:cerebro:tenant-a:aws.s3.bucket:b", EntityType: "aws.s3.bucket", Attributes: map[string]string{
		"provenance_class": "GitOps", "provenance_tool": "terraform", "provenance_repository": "example-org/infra", "provenance_evidence": "tag, state",
	}})
	want := &InventoryProvenance{Class: InventoryProvenanceGitOps, Tool: "terraform", Repository: "example-org/infra", Evidence: []string{"tag", "state"}}
	if !reflect.DeepEqual(asset.Provenance, want) {
		t.Fatalf("provenance = %#v, want %#v", asset.Provenance, want)
	}
	future := normalizedInventoryAsset(ports.CatalogEntity{URN: "urn:cerebro:tenant-a:aws.s3.bucket:c", EntityType: "aws.s3.bucket", Attributes: map[string]string{"provenance_class": "something_new"}})
	if future.Provenance == nil || future.Provenance.Class != InventoryProvenanceUnknown {
		t.Fatalf("future provenance class = %#v, want unknown", future.Provenance)
	}
	if none := normalizedInventoryAsset(ports.CatalogEntity{URN: "urn:cerebro:tenant-a:aws.s3.bucket:d", EntityType: "aws.s3.bucket"}); none.Provenance != nil {
		t.Fatalf("absent provenance = %#v, want nil", none.Provenance)
	}
}

func TestNormalizeInventoryOwnerPrefersAccountabilityPrincipal(t *testing.T) {
	asset := normalizedInventoryAsset(ports.CatalogEntity{URN: "urn:cerebro:tenant-a:aws.s3.bucket:b", EntityType: "aws.s3.bucket", Attributes: map[string]string{
		"accountability_principal": "owner@example.com", "tag:owner": "tag-owner@example.com",
	}})
	if asset.Owner != "owner@example.com" {
		t.Fatalf("owner = %q", asset.Owner)
	}
	tagged := normalizedInventoryAsset(ports.CatalogEntity{URN: "urn:cerebro:tenant-a:aws.s3.bucket:c", EntityType: "aws.s3.bucket", Attributes: map[string]string{"tag:Owner": "tag-owner@example.com"}})
	if tagged.Owner != "tag-owner@example.com" {
		t.Fatalf("tag owner = %q", tagged.Owner)
	}
}

func TestNormalizeInventoryTagsAreBounded(t *testing.T) {
	attrs := map[string]string{}
	for index := 0; index < maxInventoryTags+10; index++ {
		attrs["tag:k"+string(rune('a'+index%26))+string(rune('a'+index/26))] = "v"
	}
	asset := normalizedInventoryAsset(ports.CatalogEntity{URN: "urn:cerebro:tenant-a:aws.s3.bucket:b", EntityType: "aws.s3.bucket", Attributes: attrs})
	if len(asset.Tags) != maxInventoryTags {
		t.Fatalf("tags = %d, want %d", len(asset.Tags), maxInventoryTags)
	}
}

func TestInventoryAssetCanonicalFieldsAreAdditive(t *testing.T) {
	asset := normalizedInventoryAsset(ports.CatalogEntity{URN: "urn:cerebro:tenant-a:asset:a", EntityType: "asset", Label: "Asset A"})
	encoded, err := json.Marshal(asset)
	if err != nil {
		t.Fatal(err)
	}
	var decoded map[string]any
	if err := json.Unmarshal(encoded, &decoded); err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{"urn", "entity_type", "surface", "label", "risk_level", "scope_state"} {
		if _, ok := decoded[key]; !ok {
			t.Fatalf("legacy key %q missing from %s", key, encoded)
		}
	}
	for _, key := range []string{"provenance", "vulnerabilities", "tags", "account", "region"} {
		if _, ok := decoded[key]; ok {
			t.Fatalf("empty canonical key %q should be omitted: %s", key, encoded)
		}
	}
}

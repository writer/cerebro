package awsevidence

import (
	"encoding/json"
	"strconv"
	"strings"

	"github.com/writer/cerebro/internal/provenance"
)

const (
	maxCloudTrailUserAgentLength  = 256
	maxCloudTrailChangedResources = 10
)

type CloudTrailSessionContext struct {
	SessionIssuer       CloudTrailSessionIssuer `json:"sessionIssuer"`
	WebIDFederationData struct {
		FederatedProvider string `json:"federatedProvider,omitempty"`
	} `json:"webIdFederationData"`
	Attributes struct {
		MFAAuthenticated string `json:"mfaAuthenticated,omitempty"`
	} `json:"attributes"`
}

type CloudTrailSessionIssuer struct {
	Type string `json:"type,omitempty"`
	Arn  string `json:"arn,omitempty"`
}

// ChangedResource is one bounded resource reference touched by a CloudTrail write.
type ChangedResource struct {
	Type string `json:"type"`
	ID   string `json:"id"`
}

// ParseCloudTrailDetail decodes a raw CloudTrail record, tolerating malformed input.
func ParseCloudTrailDetail(raw string) CloudTrailDetail {
	detail := CloudTrailDetail{}
	if strings.TrimSpace(raw) != "" {
		_ = json.Unmarshal([]byte(raw), &detail)
	}
	return detail
}

// AddCloudTrailAttributes adds ECS workload evidence and change-provenance
// facts (identity context, user agent, IP class, changed resources) to a
// CloudTrail event. Raw source IPs are not added here.
func AddCloudTrailAttributes(attributes map[string]string, raw string) {
	if strings.TrimSpace(raw) == "" {
		return
	}
	detail := CloudTrailDetail{}
	if json.Unmarshal([]byte(raw), &detail) != nil {
		return
	}
	addCloudTrailECSAttributes(attributes, detail)
	identity := detail.UserIdentity
	session := CloudTrailSessionContext{}
	if identity.SessionContext != nil {
		session = *identity.SessionContext
	}
	setNonEmpty(attributes, "session_issuer_arn", session.SessionIssuer.Arn)
	setNonEmpty(attributes, "session_issuer_type", session.SessionIssuer.Type)
	setNonEmpty(attributes, "web_identity_provider", session.WebIDFederationData.FederatedProvider)
	setNonEmpty(attributes, "mfa_authenticated", session.Attributes.MFAAuthenticated)
	setNonEmpty(attributes, "invoked_by", identity.InvokedBy)
	setNonEmpty(attributes, "user_agent", truncate(detail.UserAgent, maxCloudTrailUserAgentLength))
	setNonEmpty(attributes, "event_source", detail.EventSource)
	setNonEmpty(attributes, "aws_region", detail.AWSRegion)
	if strings.EqualFold(strings.TrimSpace(detail.SessionCredentialFromConsole), "true") {
		attributes["session_from_console"] = "true"
	}
	if detail.SourceIPAddress != "" {
		attributes["source_ip_class"] = provenance.SourceIPClass(detail.SourceIPAddress)
	}
	readOnly := ""
	if detail.ReadOnly != nil {
		readOnly = strconv.FormatBool(*detail.ReadOnly)
		attributes["read_only"] = readOnly
	}
	if !provenance.IsWriteEvent(first(detail.EventName, attributes["event_name"]), readOnly) {
		return
	}
	if encoded := encodeChangedResources(changedResources(detail, attributes)); encoded != "" {
		attributes["changed_resources"] = encoded
	}
}

func changedResources(detail CloudTrailDetail, attributes map[string]string) []ChangedResource {
	resources := make([]ChangedResource, 0, len(detail.Resources))
	seen := map[string]struct{}{}
	add := func(resourceType string, id string) {
		resourceType, id = strings.TrimSpace(resourceType), strings.TrimSpace(id)
		if id == "" || len(resources) >= maxCloudTrailChangedResources {
			return
		}
		if _, ok := seen[id]; ok {
			return
		}
		seen[id] = struct{}{}
		resources = append(resources, ChangedResource{Type: resourceType, ID: id})
	}
	for _, resource := range detail.Resources {
		add(first(resource.ResourceType, resource.Type), first(resource.ARN, resource.ARNLower, resource.Name))
	}
	if len(resources) == 0 && attributes["resource_type"] != "" && attributes["resource_type"] != "resource" {
		add(attributes["resource_type"], attributes["resource_id"])
	}
	return resources
}

func encodeChangedResources(resources []ChangedResource) string {
	if len(resources) == 0 {
		return ""
	}
	payload, err := json.Marshal(resources)
	if err != nil {
		return ""
	}
	return string(payload)
}

// AddRoleTrustOIDCAttributes adds web identity trust facts for federated
// OIDC principals, including GitHub Actions repository/ref/environment scope.
func AddRoleTrustOIDCAttributes(attributes map[string]string, principalType string, principal string, condition provenance.IAMCondition) {
	trust, ok := provenance.ParseOIDCTrust(principalType, principal, condition)
	if !ok {
		return
	}
	for key, value := range trust.Attributes() {
		setNonEmpty(attributes, key, value)
	}
}

func setNonEmpty(attributes map[string]string, key string, value string) {
	if value = strings.TrimSpace(value); value != "" {
		attributes[key] = value
	}
}

func truncate(value string, limit int) string {
	value = strings.TrimSpace(value)
	if len(value) <= limit {
		return value
	}
	return value[:limit]
}

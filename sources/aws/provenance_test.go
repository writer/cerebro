package aws

import (
	"encoding/json"
	"testing"

	awssdk "github.com/aws/aws-sdk-go-v2/aws"
	cloudtrailtypes "github.com/aws/aws-sdk-go-v2/service/cloudtrail/types"
	iamtypes "github.com/aws/aws-sdk-go-v2/service/iam/types"
)

func TestIAMRoleTrustEmitsGitHubOIDCScope(t *testing.T) {
	trustPolicy := `{"Version":"2012-10-17","Statement":[{"Sid":"GitHub","Effect":"Allow","Principal":{"Federated":"arn:aws:iam::123456789012:oidc-provider/token.actions.githubusercontent.com"},"Action":"sts:AssumeRoleWithWebIdentity","Condition":{"StringEquals":{"token.actions.githubusercontent.com:aud":"sts.amazonaws.com"},"StringLike":{"token.actions.githubusercontent.com:sub":["repo:example-org/infra:ref:refs/heads/main","repo:example-org/app:environment:prod"]}}},{"Sid":"Open","Effect":"Allow","Principal":{"Federated":"arn:aws:iam::123456789012:oidc-provider/token.actions.githubusercontent.com"},"Action":"sts:AssumeRoleWithWebIdentity"},{"Sid":"Account","Effect":"Allow","Principal":{"AWS":"arn:aws:iam::123456789012:root"},"Action":"sts:AssumeRole"}]}`
	role := iamtypes.Role{Arn: awssdk.String("arn:aws:iam::123456789012:role/deploy"), AssumeRolePolicyDocument: awssdk.String(trustPolicy), RoleId: awssdk.String("AROADEPLOY"), RoleName: awssdk.String("deploy")}
	events := map[string]map[string]string{}
	for _, trust := range roleTrusts(role) {
		event, err := iamRoleTrustEvent(settings{accountID: "123456789012"}, trust)
		if err != nil {
			t.Fatalf("iamRoleTrustEvent() error = %v", err)
		}
		events[event.Attributes["statement_sid"]] = event.Attributes
	}
	github := events["GitHub"]
	for key, want := range map[string]string{
		"oidc_provider":            "github_actions",
		"oidc_provider_host":       "token.actions.githubusercontent.com",
		"oidc_audiences":           "sts.amazonaws.com",
		"oidc_repositories":        "example-org/app,example-org/infra",
		"oidc_refs":                "refs/heads/main",
		"oidc_environments":        "prod",
		"oidc_subject_wildcard":    "false",
		"oidc_repository_wildcard": "false",
		"oidc_condition_missing":   "false",
	} {
		if got := github[key]; got != want {
			t.Fatalf("GitHub %s = %q, want %q", key, got, want)
		}
	}
	if open := events["Open"]; open["oidc_condition_missing"] != "true" || open["oidc_repository_wildcard"] != "true" {
		t.Fatalf("open trust must flag missing conditions: %#v", open)
	}
	if _, ok := events["Account"]["oidc_provider"]; ok {
		t.Fatal("non-federated trust must not emit OIDC attributes")
	}
}

func TestCloudTrailEventEmitsProvenanceFacts(t *testing.T) {
	detail, err := json.Marshal(map[string]any{
		"eventName":       "PutBucketPolicy",
		"eventTime":       "2026-04-23T00:00:00Z",
		"eventSource":     "s3.amazonaws.com",
		"awsRegion":       "us-east-1",
		"readOnly":        false,
		"sourceIPAddress": "203.0.113.10",
		"userAgent":       "APN/1.0 HashiCorp/1.0 Terraform/1.7.0",
		"userIdentity": map[string]any{
			"type": "AssumedRole", "arn": "arn:aws:sts::123456789012:assumed-role/deploy/GitHubActions", "principalId": "AROADEPLOY:GitHubActions",
			"sessionContext": map[string]any{
				"sessionIssuer":       map[string]any{"type": "Role", "arn": "arn:aws:iam::123456789012:role/deploy"},
				"webIdFederationData": map[string]any{"federatedProvider": "arn:aws:iam::123456789012:oidc-provider/token.actions.githubusercontent.com"},
			},
		},
	})
	if err != nil {
		t.Fatalf("marshal detail: %v", err)
	}
	event, err := cloudTrailEvent(settings{accountID: "123456789012"}, cloudtrailtypes.Event{
		EventId: awssdk.String("evt-provenance"), EventName: awssdk.String("PutBucketPolicy"), CloudTrailEvent: awssdk.String(string(detail)),
		Resources: []cloudtrailtypes.Resource{{ResourceType: awssdk.String("AWS::S3::Bucket"), ResourceName: awssdk.String("example-bucket")}},
	})
	if err != nil {
		t.Fatalf("cloudTrailEvent() error = %v", err)
	}
	for key, want := range map[string]string{
		"session_issuer_arn":    "arn:aws:iam::123456789012:role/deploy",
		"session_issuer_type":   "Role",
		"web_identity_provider": "arn:aws:iam::123456789012:oidc-provider/token.actions.githubusercontent.com",
		"user_agent":            "APN/1.0 HashiCorp/1.0 Terraform/1.7.0",
		"event_source":          "s3.amazonaws.com",
		"aws_region":            "us-east-1",
		"read_only":             "false",
		"source_ip_class":       "external",
		"changed_resources":     `[{"type":"AWS::S3::Bucket","id":"example-bucket"}]`,
	} {
		if got := event.Attributes[key]; got != want {
			t.Fatalf("%s = %q, want %q", key, got, want)
		}
	}
}

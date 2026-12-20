package provenance

import (
	"reflect"
	"strings"
	"testing"
	"time"
)

func TestDecodeTagsHandlesCommasInValues(t *testing.T) {
	got := DecodeTags("Name=orders,description=a,b,c,pulumi:stack=prod")
	want := map[string]string{"Name": "orders", "description": "a,b,c", "pulumi:stack": "prod"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("DecodeTags() = %#v, want %#v", got, want)
	}
	if DecodeTags("  ") != nil {
		t.Fatal("DecodeTags(empty) should be nil")
	}
}

func TestDetectIaCPerTool(t *testing.T) {
	tests := []struct {
		name         string
		tags         map[string]string
		tool         string
		stack        string
		repository   string
		evidenceHint string
	}{
		{name: "pulumi", tags: map[string]string{"pulumi:project": "payments", "pulumi:stack": "prod"}, tool: ToolPulumi, stack: "payments/prod", evidenceHint: "tag:pulumi:stack"},
		{name: "cloudformation", tags: map[string]string{"aws:cloudformation:stack-name": "network", "aws:cloudformation:logical-id": "Vpc"}, tool: ToolCloudFormation, stack: "network", evidenceHint: "tag:aws:cloudformation:stack-name"},
		{name: "cloudformation stack id only", tags: map[string]string{"aws:cloudformation:stack-id": "arn:aws:cloudformation:us-east-1:111122223333:stack/edge/abc"}, tool: ToolCloudFormation, stack: "edge"},
		{name: "cdk", tags: map[string]string{"aws:cloudformation:stack-name": "app", "aws:cdk:path": "App/Bucket/Resource"}, tool: ToolCDK, stack: "app", evidenceHint: "tag:aws:cdk:path"},
		{name: "terraform managed-by", tags: map[string]string{"ManagedBy": "Terraform"}, tool: ToolTerraform, evidenceHint: "tag:ManagedBy"},
		{name: "terraform workspace", tags: map[string]string{"terraform-workspace": "staging"}, tool: ToolTerraform, stack: "staging", evidenceHint: "tag:terraform-workspace"},
		{name: "pulumi managed_by value", tags: map[string]string{"managed_by": "pulumi"}, tool: ToolPulumi},
		{name: "repository tag", tags: map[string]string{"managed-by": "terraform", "git_repo": "https://github.com/example-org/infra.git"}, tool: ToolTerraform, repository: "example-org/infra", evidenceHint: "tag:git_repo"},
		{name: "no markers", tags: map[string]string{"Name": "orders", "owner": "team-a"}},
		{name: "unrelated managed-by", tags: map[string]string{"managed-by": "platform-team"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			marker := DetectIaC(tt.tags)
			if marker.Tool != tt.tool || marker.StackLabel() != tt.stack || marker.Repository != tt.repository {
				t.Fatalf("DetectIaC() = %#v, want tool=%q stack=%q repo=%q", marker, tt.tool, tt.stack, tt.repository)
			}
			if tt.evidenceHint != "" && !contains(marker.Evidence, tt.evidenceHint) {
				t.Fatalf("evidence %v missing %q", marker.Evidence, tt.evidenceHint)
			}
		})
	}
}

func TestNormalizeGitHubRepository(t *testing.T) {
	for input, want := range map[string]string{
		"example-org/infra":                        "example-org/infra",
		"github.com/example-org/infra":             "example-org/infra",
		"https://github.com/Example-Org/Infra.git": "Example-Org/Infra",
		"git@github.com:example-org/infra.git":     "example-org/infra",
		"https://gitlab.example.test/a/b":          "",
		"not a repo":                               "",
		"a/b/c":                                    "",
	} {
		if got := NormalizeGitHubRepository(input); got != want {
			t.Fatalf("NormalizeGitHubRepository(%q) = %q, want %q", input, got, want)
		}
	}
}

const githubProvider = "arn:aws:iam::111122223333:oidc-provider/token.actions.githubusercontent.com"

func TestParseOIDCTrustExactSubject(t *testing.T) {
	trust, ok := ParseOIDCTrust("Federated", githubProvider, map[string]any{
		"StringEquals": map[string]any{ // #nosec G101 -- synthetic OIDC condition keys, not credentials.
			"token.actions.githubusercontent.com:aud": "sts.amazonaws.com",
			"token.actions.githubusercontent.com:sub": "repo:example-org/infra:ref:refs/heads/main",
		},
	})
	if !ok || trust.Provider != OIDCProviderGitHubActions {
		t.Fatalf("ParseOIDCTrust() = %#v, %v", trust, ok)
	}
	if !reflect.DeepEqual(trust.Repositories, []string{"example-org/infra"}) || !reflect.DeepEqual(trust.Refs, []string{"refs/heads/main"}) || trust.SubjectWildcard || trust.RepositoryWildcard || trust.ConditionMissing {
		t.Fatalf("unexpected trust %#v", trust)
	}
	if !reflect.DeepEqual(trust.Audiences, []string{"sts.amazonaws.com"}) {
		t.Fatalf("audiences = %v", trust.Audiences)
	}
}

func TestParseOIDCTrustStringLikeWildcardsAndMultipleRepos(t *testing.T) {
	trust, ok := ParseOIDCTrust("Federated", githubProvider, map[string]any{
		"StringLike": map[string]any{
			"token.actions.githubusercontent.com:sub": []any{"repo:example-org/infra:*", "repo:example-org/app:environment:production", "repo:example-org/*"},
		},
	})
	if !ok {
		t.Fatal("expected OIDC trust")
	}
	if !trust.SubjectWildcard || !trust.RepositoryWildcard {
		t.Fatalf("expected wildcard flags: %#v", trust)
	}
	if !reflect.DeepEqual(trust.Environments, []string{"production"}) {
		t.Fatalf("environments = %v", trust.Environments)
	}
	scopes := trust.RepositoryScopes()
	if len(scopes) != 2 || scopes[0].Repository != "example-org/app" || scopes[1].Repository != "example-org/infra" {
		t.Fatalf("scopes = %#v", scopes)
	}
	if !reflect.DeepEqual(scopes[0].Environments, []string{"production"}) || !scopes[1].Wildcard {
		t.Fatalf("scope detail = %#v", scopes)
	}
}

func TestParseOIDCTrustMissingSubjectIsWildcard(t *testing.T) {
	trust, ok := ParseOIDCTrust("Federated", githubProvider, map[string]any{
		"StringEquals": map[string]any{"token.actions.githubusercontent.com:aud": "sts.amazonaws.com"}, // #nosec G101 -- synthetic OIDC condition keys, not credentials.
	})
	if !ok || !trust.ConditionMissing || !trust.SubjectWildcard || !trust.RepositoryWildcard {
		t.Fatalf("missing sub must be wildcard: %#v", trust)
	}
	trust, _ = ParseOIDCTrust("Federated", githubProvider, nil)
	if !trust.ConditionMissing {
		t.Fatalf("nil condition must be missing: %#v", trust)
	}
}

func TestParseOIDCTrustOtherProvidersAndNonOIDC(t *testing.T) {
	trust, ok := ParseOIDCTrust("Federated", "arn:aws:iam::111122223333:oidc-provider/app.terraform.io", map[string]any{
		"StringLike": map[string]any{"app.terraform.io:sub": "organization:example:project:*:workspace:*:run_phase:*"},
	})
	if !ok || trust.Provider != OIDCProviderTerraformCloud || !trust.SubjectWildcard || len(trust.Repositories) != 0 {
		t.Fatalf("terraform cloud trust = %#v", trust)
	}
	if _, ok := trust.Attributes()["oidc_repositories"]; ok {
		t.Fatal("non-GitHub trusts must not emit repository attributes")
	}
	if _, ok := ParseOIDCTrust("Federated", "arn:aws:iam::111122223333:saml-provider/Example", nil); ok {
		t.Fatal("SAML providers are not OIDC")
	}
	if _, ok := ParseOIDCTrust("AWS", "arn:aws:iam::111122223333:root", nil); ok {
		t.Fatal("AWS principals are not OIDC")
	}
	trust, _ = ParseOIDCTrust("Federated", "arn:aws:iam::111122223333:oidc-provider/oidc.example.test", nil)
	if trust.Provider != OIDCProviderGeneric || trust.ProviderHost != "oidc.example.test" {
		t.Fatalf("generic trust = %#v", trust)
	}
}

func TestOIDCTrustAttributesRoundTrip(t *testing.T) {
	trust, _ := ParseOIDCTrust("Federated", githubProvider, map[string]any{
		"StringEquals": map[string]any{"token.actions.githubusercontent.com:sub": []any{"repo:example-org/infra:ref:refs/heads/main", "repo:example-org/infra:environment:prod"}},
	})
	parsed, ok := OIDCTrustFromAttributes(trust.Attributes())
	if !ok || !reflect.DeepEqual(parsed, trust) {
		t.Fatalf("round trip = %#v, want %#v", parsed, trust)
	}
}

func TestClassifyActor(t *testing.T) {
	tests := []struct {
		name  string
		actor CloudTrailActor
		want  string
	}{
		{name: "github oidc role", actor: CloudTrailActor{IdentityType: "AssumedRole", SessionIssuerARN: "arn:aws:iam::111122223333:role/deploy", WebIdentityProvider: githubProvider, UserAgent: "APN/1.0 HashiCorp/1.0 Terraform/1.7.0"}, want: ActorCIOIDC},
		{name: "sso human", actor: CloudTrailActor{IdentityType: "AssumedRole", SessionIssuerARN: "arn:aws:iam::111122223333:role/aws-reserved/sso.amazonaws.com/AWSReservedSSO_Admin_0123", UserAgent: "aws-cli/2.15.0"}, want: ActorHumanSSO},
		{name: "sso console", actor: CloudTrailActor{IdentityType: "AssumedRole", SessionIssuerARN: "arn:aws:iam::111122223333:role/aws-reserved/sso.amazonaws.com/AWSReservedSSO_Admin_0123", FromConsole: true}, want: ActorHumanConsole},
		{name: "sso running pulumi", actor: CloudTrailActor{IdentityType: "AssumedRole", SessionIssuerARN: "arn:aws:iam::111122223333:role/aws-reserved/sso.amazonaws.com/AWSReservedSSO_Admin_0123", UserAgent: "APN/1.0 Pulumi/1.0 pulumi-aws/6.0.0"}, want: ActorHumanIaC},
		{name: "iam user", actor: CloudTrailActor{IdentityType: "IAMUser", ARN: "arn:aws:iam::111122223333:user/example"}, want: ActorHumanIAMUser},
		{name: "root", actor: CloudTrailActor{IdentityType: "Root", ARN: "arn:aws:iam::111122223333:root"}, want: ActorHumanRoot},
		{name: "console user agent", actor: CloudTrailActor{IdentityType: "IAMUser", UserAgent: "console.amazonaws.com"}, want: ActorHumanConsole},
		{name: "service linked", actor: CloudTrailActor{IdentityType: "AssumedRole", SessionIssuerARN: "arn:aws:iam::111122223333:role/aws-service-role/autoscaling.amazonaws.com/AWSServiceRoleForAutoScaling"}, want: ActorAWSService},
		{name: "aws service", actor: CloudTrailActor{IdentityType: "AWSService", InvokedBy: "ec2.amazonaws.com"}, want: ActorAWSService},
		{name: "cloudformation service", actor: CloudTrailActor{IdentityType: "AssumedRole", SessionIssuerARN: "arn:aws:iam::111122223333:role/cfn-exec", InvokedBy: "cloudformation.amazonaws.com"}, want: ActorIaCService},
		{name: "automation role with terraform", actor: CloudTrailActor{IdentityType: "AssumedRole", SessionIssuerARN: "arn:aws:iam::111122223333:role/runner", UserAgent: "Terraform/1.7.0"}, want: ActorIaCAutomation},
		{name: "automation role", actor: CloudTrailActor{IdentityType: "AssumedRole", SessionIssuerARN: "arn:aws:iam::111122223333:role/app"}, want: ActorAutomation},
		{name: "eks web identity", actor: CloudTrailActor{IdentityType: "AssumedRole", WebIdentityProvider: "arn:aws:iam::111122223333:oidc-provider/oidc.eks.us-east-1.amazonaws.com/id/EXAMPLE"}, want: ActorAutomation},
		{name: "unknown", actor: CloudTrailActor{}, want: ActorUnknown},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := ClassifyActor(tt.actor); got != tt.want {
				t.Fatalf("ClassifyActor() = %q, want %q", got, tt.want)
			}
		})
	}
}

func TestUserAgentAndSourceIPClasses(t *testing.T) {
	for ua, want := range map[string]string{
		"aws-cli/2.15.0 Python/3.11":                       UserAgentCLI,
		"Boto3/1.34.0 md/Botocore#1.34.0":                  UserAgentSDK,
		"APN/1.0 HashiCorp/1.0 Terraform/1.7.0 aws-sdk-go": UserAgentTerraform,
		"aws-cdk/2.120.0":                                  UserAgentCDK,
		"cloudformation.amazonaws.com":                     UserAgentCloudFormation,
		"signin.amazonaws.com":                             UserAgentConsole,
		"AWS Internal":                                     UserAgentAWSInternal,
		"":                                                 UserAgentUnknown,
	} {
		if got := UserAgentClass(ua); got != want {
			t.Fatalf("UserAgentClass(%q) = %q, want %q", ua, got, want)
		}
	}
	for ip, want := range map[string]string{"203.0.113.10": SourceIPExternal, "10.0.0.5": SourceIPPrivate, "AWS Internal": SourceIPAWSInternal, "ec2.amazonaws.com": SourceIPAWSInternal, "": SourceIPUnknown, "garbage": SourceIPUnknown} {
		if got := SourceIPClass(ip); got != want {
			t.Fatalf("SourceIPClass(%q) = %q, want %q", ip, got, want)
		}
	}
	if IsWriteEvent("PutBucketPolicy", "true") || !IsWriteEvent("PutBucketPolicy", "false") || IsWriteEvent("DescribeInstances", "") || !IsWriteEvent("CreateBucket", "") {
		t.Fatal("IsWriteEvent classification mismatch")
	}
	if ChangeType("CreateBucket") != "create" || ChangeType("DeleteBucket") != "delete" || ChangeType("PutBucketPolicy") != "modify" {
		t.Fatal("ChangeType mismatch")
	}
}

func TestClassify(t *testing.T) {
	base := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	ci := Change{At: base, ActorClass: ActorCIOIDC, ActorID: "arn:aws:sts::111122223333:assumed-role/deploy/GitHubActions", Repositories: []string{"example-org/infra"}}
	human := Change{At: base.Add(time.Hour), ActorClass: ActorHumanConsole, ActorID: "arn:aws:sts::111122223333:assumed-role/AWSReservedSSO_Admin_0123/person", UserAgentClass: UserAgentConsole}
	pulumiTags := map[string]string{"pulumi:project": "payments", "pulumi:stack": "prod"}
	tests := []struct {
		name     string
		facts    Facts
		class    string
		tool     string
		repo     string
		evidence []string
	}{
		{name: "iac plus ci oidc", facts: Facts{Tags: pulumiTags, Changes: []Change{ci}}, class: ClassGitOps, tool: ToolPulumi, repo: "github.com/example-org/infra", evidence: []string{"tag:pulumi:stack", EvidenceGitHubOIDCRole, EvidenceGitHubOIDCTrust}},
		{name: "iac plus stack repo", facts: Facts{Tags: pulumiTags, StackRepositories: []string{"example-org/infra"}}, class: ClassGitOps, tool: ToolPulumi, repo: "github.com/example-org/infra", evidence: []string{EvidenceDeployedFrom}},
		{name: "iac without repo", facts: Facts{Tags: map[string]string{"ManagedBy": "terraform"}}, class: ClassIaCUnattributed, tool: ToolTerraform},
		{name: "drift", facts: Facts{Tags: pulumiTags, Changes: []Change{ci, human}}, class: ClassManual, tool: ToolConsole, evidence: []string{EvidenceDrift, EvidenceHumanWrite}},
		{name: "ci after human is not drift", facts: Facts{Tags: pulumiTags, Changes: []Change{{At: base.Add(-time.Hour), ActorClass: ActorHumanSSO}, ci}}, class: ClassGitOps, tool: ToolPulumi, repo: "github.com/example-org/infra"},
		{name: "human iac apply", facts: Facts{Tags: pulumiTags, Changes: []Change{{At: base, ActorClass: ActorHumanIaC, UserAgentClass: UserAgentPulumi}}}, class: ClassIaCUnattributed, tool: ToolPulumi, evidence: []string{EvidenceHumanIaCApply}},
		{name: "manual no markers", facts: Facts{Changes: []Change{{At: base, ActorClass: ActorHumanSSO, UserAgentClass: UserAgentCLI}}}, class: ClassManual, tool: ToolCLI},
		{name: "ci only", facts: Facts{Changes: []Change{ci}}, class: ClassGitOps, tool: ToolGitHubActions, repo: "github.com/example-org/infra"},
		{name: "cloudformation service", facts: Facts{Changes: []Change{{At: base, ActorClass: ActorIaCService}}}, class: ClassIaCUnattributed, tool: ToolCloudFormation},
		{name: "cloudformation stack resource", facts: Facts{IsCloudFormationStack: true, ResourceName: "network"}, class: ClassIaCUnattributed, tool: ToolCloudFormation},
		{name: "automation only is unknown", facts: Facts{Changes: []Change{{At: base, ActorClass: ActorAutomation}}}, class: ClassUnknown, tool: ToolUnknown},
		{name: "unknown actor never manual", facts: Facts{Changes: []Change{{At: base, ActorClass: ActorUnknown}}}, class: ClassUnknown, tool: ToolUnknown, evidence: []string{EvidenceNoAttributableData}},
		{name: "nothing", facts: Facts{}, class: ClassUnknown, tool: ToolUnknown},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := Classify(tt.facts)
			if result.Class != tt.class || result.Tool != tt.tool || result.Repository != tt.repo {
				t.Fatalf("Classify() = %#v, want class=%q tool=%q repo=%q", result, tt.class, tt.tool, tt.repo)
			}
			for _, evidence := range tt.evidence {
				if !contains(result.Evidence, evidence) {
					t.Fatalf("evidence %v missing %q", result.Evidence, evidence)
				}
			}
			attributes := result.Attributes()
			for _, key := range []string{AttributeClass, AttributeTool, AttributeStack, AttributeRepository, AttributeActor, AttributeEvidence} {
				if _, ok := attributes[key]; !ok {
					t.Fatalf("attributes missing %s", key)
				}
			}
			if attributes[AttributeEvidence] != strings.Join(result.Evidence, ",") {
				t.Fatalf("evidence attribute = %q", attributes[AttributeEvidence])
			}
		})
	}
}

func TestClassifyAttributesUsesEncodedTags(t *testing.T) {
	result := ClassifyAttributes(map[string]string{"tags": "aws:cloudformation:stack-name=edge,team=platform"})
	if result.Class != ClassIaCUnattributed || result.Tool != ToolCloudFormation || result.Stack != "edge" {
		t.Fatalf("ClassifyAttributes() = %#v", result)
	}
}

func contains(values []string, want string) bool {
	for _, value := range values {
		if value == want {
			return true
		}
	}
	return false
}

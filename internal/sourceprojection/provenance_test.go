package sourceprojection

import (
	"context"
	"testing"
	"time"

	"google.golang.org/protobuf/types/known/timestamppb"

	cerebrov1 "github.com/writer/cerebro/gen/cerebro/v1"
)

func projectProvenanceEvents(t *testing.T, events ...*cerebrov1.EventEnvelope) *projectionRecorder {
	t.Helper()
	state := &projectionRecorder{}
	service := New(state, nil)
	for _, event := range events {
		if _, err := service.Project(context.Background(), event); err != nil {
			t.Fatalf("Project(%q) error = %v", event.GetId(), err)
		}
	}
	return state
}

func TestProjectAWSPulumiTaggedResourceLinksIaCStackAndRepository(t *testing.T) {
	bucketARN := "arn:aws:s3:::example-data"
	state := projectProvenanceEvents(t, &cerebrov1.EventEnvelope{
		Id: "aws-s3-pulumi", TenantId: "writer", SourceId: "aws", Kind: "aws.s3_bucket",
		OccurredAt: timestamppb.New(time.Date(2026, time.May, 1, 0, 0, 0, 0, time.UTC)),
		Attributes: map[string]string{
			"domain": "111122223333", "region": "us-east-1", "resource_id": bucketARN, "resource_name": "example-data",
			"resource_provider": "aws", "resource_type": "s3_bucket",
			"tags": "git_sha=abc123,pulumi:project=payments,pulumi:stack=prod,repository=https://github.com/example-org/infra",
		},
	})
	resourceURN := "urn:cerebro:writer:aws_s3_bucket:" + bucketARN
	stackURN := "urn:cerebro:writer:iac_stack:pulumi:111122223333:payments:prod"
	repoURN := "urn:cerebro:writer:github_code_repository:example-org/infra"
	resource := state.entities[resourceURN]
	if resource == nil {
		t.Fatalf("resource %s missing", resourceURN)
	}
	for key, want := range map[string]string{
		"iac_tool": "pulumi", "iac_stack": "payments/prod", "iac_repository": "github.com/example-org/infra", "iac_stack_urn": stackURN,
	} {
		if got := resource.Attributes[key]; got != want {
			t.Fatalf("resource %s = %q, want %q", key, got, want)
		}
	}
	assertProjectedEntityType(t, state, stackURN, "iac.stack")
	stack := state.entities[stackURN]
	if stack.Attributes["tool"] != "pulumi" || stack.Attributes["project"] != "payments" || stack.Attributes["account"] != "111122223333" {
		t.Fatalf("stack attributes = %#v", stack.Attributes)
	}
	assertProjectedEntityType(t, state, repoURN, "github.code.repository")
	assertProjectedLinkAttribute(t, state, resourceURN, relationManagedBy, stackURN, "tool", "pulumi")
	assertProjectedLinkAttribute(t, state, resourceURN, relationManagedBy, stackURN, "at", "2026-05-01T00:00:00Z")
	assertProjectedLinkAttribute(t, state, stackURN, relationDeployedFrom, repoURN, "commit", "abc123")
}

func TestProjectAWSCloudFormationResourcesShareStackIdentity(t *testing.T) {
	stackARN := "arn:aws:cloudformation:us-east-1:111122223333:stack/app-stack/stack-1"
	state := projectProvenanceEvents(t,
		&cerebrov1.EventEnvelope{
			Id: "aws-cfn-stack", TenantId: "writer", SourceId: "aws", Kind: "aws.cloudformation_stack",
			Attributes: map[string]string{
				"domain": "111122223333", "region": "us-east-1", "resource_id": stackARN, "resource_name": "app-stack",
				"resource_provider": "aws", "resource_type": "aws_cloudformation_stack",
			},
		},
		&cerebrov1.EventEnvelope{
			Id: "aws-cdk-queue", TenantId: "writer", SourceId: "aws", Kind: "aws.sqs_queue",
			Attributes: map[string]string{
				"domain": "111122223333", "region": "us-east-1", "resource_id": "arn:aws:sqs:us-east-1:111122223333:jobs",
				"resource_provider": "aws", "resource_type": "sqs_queue",
				"tags": "aws:cdk:path=AppStack/Jobs/Resource,aws:cloudformation:stack-id=" + stackARN + ",aws:cloudformation:stack-name=app-stack",
			},
		},
	)
	stackURN := "urn:cerebro:writer:iac_stack:cloudformation:111122223333:us-east-1:app-stack"
	assertProjectedEntityType(t, state, stackURN, "iac.stack")
	if got := state.entities[stackURN].Attributes["tool"]; got != "cloudformation" {
		t.Fatalf("stack tool = %q, want cloudformation", got)
	}
	assertProjectedLink(t, state, "urn:cerebro:writer:aws_cloudformation_stack:"+stackARN, relationRepresents, stackURN)
	queueURN := "urn:cerebro:writer:aws_sqs_queue:arn:aws:sqs:us-east-1:111122223333:jobs"
	assertProjectedLinkAttribute(t, state, queueURN, relationManagedBy, stackURN, "tool", "cdk")
	if got := state.entities[queueURN].Attributes["iac_tool"]; got != "cdk" {
		t.Fatalf("queue iac_tool = %q, want cdk", got)
	}
}

func TestProjectAWSUntaggedResourceHasNoProvenanceFacts(t *testing.T) {
	state := projectProvenanceEvents(t, &cerebrov1.EventEnvelope{
		Id: "aws-s3-plain", TenantId: "writer", SourceId: "aws", Kind: "aws.s3_bucket",
		Attributes: map[string]string{"domain": "111122223333", "resource_id": "arn:aws:s3:::plain", "resource_provider": "aws", "resource_type": "s3_bucket", "tags": "Team=data"},
	})
	resource := state.entities["urn:cerebro:writer:aws_s3_bucket:arn:aws:s3:::plain"]
	if resource == nil {
		t.Fatal("resource missing")
	}
	if _, ok := resource.Attributes["iac_tool"]; ok {
		t.Fatalf("untagged resource must not carry iac_tool: %#v", resource.Attributes)
	}
	for urn, entity := range state.entities {
		if entity.EntityType == "iac.stack" {
			t.Fatalf("unexpected stack %s", urn)
		}
	}
}

func TestIaCStackURNKeepsSegmentsDistinct(t *testing.T) {
	left := projectProvenanceEvents(t, &cerebrov1.EventEnvelope{
		Id: "a", TenantId: "writer", SourceId: "aws", Kind: "aws.s3_bucket",
		Attributes: map[string]string{"domain": "111122223333", "resource_id": "arn:aws:s3:::a", "resource_provider": "aws", "resource_type": "s3_bucket", "tags": "pulumi:project=a:b,pulumi:stack=c"},
	})
	right := projectProvenanceEvents(t, &cerebrov1.EventEnvelope{
		Id: "b", TenantId: "writer", SourceId: "aws", Kind: "aws.s3_bucket",
		Attributes: map[string]string{"domain": "111122223333", "resource_id": "arn:aws:s3:::b", "resource_provider": "aws", "resource_type": "s3_bucket", "tags": "pulumi:project=a,pulumi:stack=b:c"},
	})
	stackURN := func(state *projectionRecorder) string {
		for urn, entity := range state.entities {
			if entity.EntityType == "iac.stack" {
				return urn
			}
		}
		return ""
	}
	l, r := stackURN(left), stackURN(right)
	if l == "" || r == "" || l == r {
		t.Fatalf("stack URNs must be distinct and present: %q vs %q", l, r)
	}
}

func TestProjectAWSRoleTrustLinksConcreteGitHubRepositories(t *testing.T) {
	roleARN := "arn:aws:iam::111122223333:role/deploy"
	state := projectProvenanceEvents(t,
		&cerebrov1.EventEnvelope{
			Id: "trust-github", TenantId: "writer", SourceId: "aws", Kind: "aws.iam_role_trust",
			Attributes: map[string]string{
				"domain": "111122223333", "path_type": "assume_role_trust", "relationship": "can_assume",
				"principal_arn": "arn:aws:iam::111122223333:oidc-provider/token.actions.githubusercontent.com",
				"role_id":       roleARN, "role_name": "deploy", "statement_sid": "GitHub",
				"subject_id": "arn:aws:iam::111122223333:oidc-provider/token.actions.githubusercontent.com", "subject_type": "federated",
				"target_arn": roleARN, "target_id": roleARN, "target_name": "deploy", "target_type": "role",
				"oidc_provider": "github_actions", "oidc_provider_host": "token.actions.githubusercontent.com", "oidc_audiences": "sts.amazonaws.com",
				"oidc_subjects":     "repo:example-org/app:environment:prod,repo:example-org/infra:ref:refs/heads/main,repo:example-org/*:ref:refs/heads/main",
				"oidc_repositories": "example-org/app,example-org/infra", "oidc_repository_wildcard": "true", "oidc_subject_wildcard": "true", "oidc_condition_missing": "false",
			},
		},
		&cerebrov1.EventEnvelope{
			Id: "trust-account", TenantId: "writer", SourceId: "aws", Kind: "aws.iam_role_trust",
			Attributes: map[string]string{
				"domain": "111122223333", "path_type": "assume_role_trust", "relationship": "can_assume",
				"role_id": "arn:aws:iam::111122223333:role/other", "subject_id": "arn:aws:iam::123456789012:root", "subject_type": "account",
				"target_arn": "arn:aws:iam::111122223333:role/other", "target_id": "arn:aws:iam::111122223333:role/other", "target_type": "role",
			},
		},
	)
	roleURN := "urn:cerebro:writer:aws_role:" + roleARN
	appURN := "urn:cerebro:writer:github_code_repository:example-org/app"
	infraURN := "urn:cerebro:writer:github_code_repository:example-org/infra"
	assertProjectedLinkAttribute(t, state, roleURN, relationTrustsRepository, appURN, "environments", "prod")
	assertProjectedLinkAttribute(t, state, roleURN, relationTrustsRepository, infraURN, "refs", "refs/heads/main")
	assertProjectedLinkAttribute(t, state, roleURN, relationTrustsRepository, infraURN, "other_repos_wildcard", "true")
	for key, link := range state.links {
		if link.Relation == relationTrustsRepository && link.FromURN != roleURN {
			t.Fatalf("unexpected trusts_repository link %s", key)
		}
		if link.Relation == relationTrustsRepository && link.ToURN != appURN && link.ToURN != infraURN {
			t.Fatalf("wildcard subject must not produce a repository link: %s", key)
		}
	}
}

func cloudTrailWrite(id string, attributes map[string]string) *cerebrov1.EventEnvelope {
	base := map[string]string{"domain": "111122223333", "aws_region": "us-east-1", "read_only": "false"}
	for key, value := range attributes {
		base[key] = value
	}
	return &cerebrov1.EventEnvelope{
		Id: id, TenantId: "writer", SourceId: "aws", Kind: "aws.cloudtrail",
		OccurredAt: timestamppb.New(time.Date(2026, time.May, 2, 12, 0, 0, 0, time.UTC)),
		Attributes: base,
	}
}

func TestProjectAWSCloudTrailWriteLinksChangedResourceToIssuingRole(t *testing.T) {
	state := projectProvenanceEvents(t, cloudTrailWrite("ct-ci", map[string]string{
		"actor_id": "arn:aws:sts::111122223333:assumed-role/deploy/GitHubActions", "actor_type": "AssumedRole",
		"event_name": "PutBucketPolicy", "event_type": "PutBucketPolicy", "event_source": "s3.amazonaws.com",
		"session_issuer_arn": "arn:aws:iam::111122223333:role/deploy", "session_issuer_type": "Role",
		"web_identity_provider": "arn:aws:iam::111122223333:oidc-provider/token.actions.githubusercontent.com",
		"user_agent":            "aws-sdk-go-v2/1.0", "source_ip_class": "external",
		"changed_resources": `[{"type":"AWS::S3::Bucket","id":"example-data"},{"type":"AWS::Lambda::Function","id":"arn:aws:lambda:us-east-1:111122223333:function:worker:live"},{"type":"AWS::Unknown::Thing","id":"x"}]`,
	}))
	roleURN := "urn:cerebro:writer:aws_role:arn:aws:iam::111122223333:role/deploy"
	bucketURN := "urn:cerebro:writer:aws_s3_bucket:arn:aws:s3:::example-data"
	lambdaURN := "urn:cerebro:writer:aws_lambda_function:arn:aws:lambda:us-east-1:111122223333:function:worker"
	assertProjectedEntityType(t, state, roleURN, "aws.role")
	assertProjectedEntityType(t, state, bucketURN, "aws.s3.bucket")
	assertProjectedLinkAttribute(t, state, bucketURN, relationChangedBy, roleURN, "actor_class", "ci_oidc")
	assertProjectedLinkAttribute(t, state, bucketURN, relationChangedBy, roleURN, "web_identity_provider", "github_actions")
	assertProjectedLinkAttribute(t, state, bucketURN, relationChangedBy, roleURN, "change_type", "modify")
	assertProjectedLinkAttribute(t, state, bucketURN, relationChangedBy, roleURN, "at", "2026-05-02T12:00:00Z")
	assertProjectedLink(t, state, lambdaURN, relationChangedBy, roleURN)
	count := 0
	for _, link := range state.links {
		if link.Relation == relationChangedBy {
			count++
		}
	}
	if count != 2 {
		t.Fatalf("changed_by links = %d, want 2 (unmapped resources skipped)", count)
	}
}

func TestProjectAWSCloudTrailHumanConsoleWriteUsesSessionRole(t *testing.T) {
	state := projectProvenanceEvents(t, cloudTrailWrite("ct-human", map[string]string{
		"actor_id": "arn:aws:sts::111122223333:assumed-role/AWSReservedSSO_Admin_0123/alice@example.com", "actor_type": "AssumedRole",
		"event_name": "AuthorizeSecurityGroupIngress", "session_issuer_arn": "arn:aws:iam::111122223333:role/aws-reserved/sso.amazonaws.com/AWSReservedSSO_Admin_0123",
		"session_issuer_type": "Role", "session_from_console": "true", "user_agent": "AWS Internal",
		"changed_resources": `[{"type":"AWS::EC2::SecurityGroup","id":"sg-0123"}]`,
	}))
	sgURN := "urn:cerebro:writer:aws_security_group:sg-0123"
	roleURN := "urn:cerebro:writer:aws_role:arn:aws:iam::111122223333:role/aws-reserved/sso.amazonaws.com/AWSReservedSSO_Admin_0123"
	assertProjectedLinkAttribute(t, state, sgURN, relationChangedBy, roleURN, "actor_class", "human_console")
}

func TestProjectAWSCloudTrailSkipsReadsAndServiceActors(t *testing.T) {
	state := projectProvenanceEvents(t,
		cloudTrailWrite("ct-read", map[string]string{
			"actor_id": "arn:aws:sts::111122223333:assumed-role/deploy/s", "actor_type": "AssumedRole", "event_name": "GetBucketPolicy",
			"read_only": "true", "session_issuer_arn": "arn:aws:iam::111122223333:role/deploy",
			"changed_resources": `[{"type":"AWS::S3::Bucket","id":"example-data"}]`,
		}),
		cloudTrailWrite("ct-service", map[string]string{
			"actor_type": "AWSService", "invoked_by": "autoscaling.amazonaws.com", "event_name": "RunInstances",
			"changed_resources": `[{"type":"AWS::EC2::Instance","id":"i-0123"}]`,
		}),
	)
	for key, link := range state.links {
		if link.Relation == relationChangedBy {
			t.Fatalf("unexpected changed_by link %s", key)
		}
	}
}

func TestProjectAWSCloudTrailIAMUserWriteUsesActorARN(t *testing.T) {
	userARN := "arn:aws:iam::111122223333:user/example-operator"
	state := projectProvenanceEvents(t, cloudTrailWrite("ct-iam-user", map[string]string{
		"actor_id": userARN, "actor_type": "IAMUser", "actor_email": "operator@example.com",
		"actor_alternate_id": "example-operator", "event_name": "PutBucketPolicy", "user_agent": "aws-cli/2.15.0",
		"changed_resources": `[{"type":"AWS::S3::Bucket","id":"example-data"}]`,
	}))
	bucketURN := "urn:cerebro:writer:aws_s3_bucket:arn:aws:s3:::example-data"
	userURN := "urn:cerebro:writer:aws_user:" + userARN
	assertProjectedEntityType(t, state, userURN, "aws.user")
	assertProjectedLinkAttribute(t, state, bucketURN, relationChangedBy, userURN, "actor_class", "human_iam_user")
	assertProjectedLinkAttribute(t, state, bucketURN, relationChangedBy, userURN, "actor_id", userARN)
	for key, link := range state.links {
		if link.Relation == relationChangedBy && link.ToURN != userURN {
			t.Fatalf("changed_by must target the ARN-derived principal, got %s", key)
		}
	}
}

func TestProjectAWSCloudTrailWriteWithoutPrincipalARNIsNotAttributed(t *testing.T) {
	state := projectProvenanceEvents(t, cloudTrailWrite("ct-no-arn", map[string]string{
		"actor_id": "example-operator", "actor_type": "IAMUser", "actor_email": "operator@example.com",
		"actor_alternate_id": "example-operator", "event_name": "PutBucketPolicy",
		"changed_resources": `[{"type":"AWS::S3::Bucket","id":"example-data"}]`,
	}))
	for key, link := range state.links {
		if link.Relation == relationChangedBy {
			t.Fatalf("display identifiers must not produce a changed_by principal: %s", key)
		}
	}
}

func TestProjectAWSCloudTrailAssumedRoleWithoutIssuerUsesSessionARN(t *testing.T) {
	sessionARN := "arn:aws:sts::111122223333:assumed-role/deploy/session-1"
	state := projectProvenanceEvents(t, cloudTrailWrite("ct-session", map[string]string{
		"actor_id": sessionARN, "actor_type": "AssumedRole", "actor_email": "deploy@example.com",
		"event_name": "PutBucketPolicy", "changed_resources": `[{"type":"AWS::S3::Bucket","id":"example-data"}]`,
	}))
	bucketURN := "urn:cerebro:writer:aws_s3_bucket:arn:aws:s3:::example-data"
	sessionURN := "urn:cerebro:writer:aws_assumed_role_session:" + sessionARN
	assertProjectedEntityType(t, state, sessionURN, "aws.assumed_role_session")
	assertProjectedLink(t, state, bucketURN, relationChangedBy, sessionURN)
}

func TestAWSChangedResourceURNRejectsAmbiguousIdentifiers(t *testing.T) {
	for _, tt := range []struct {
		name, kind, id, want string
	}{
		{name: "dynamodb table", id: "arn:aws:dynamodb:us-east-1:111122223333:table/orders", want: "urn:cerebro:writer:aws_dynamodb_table:arn:aws:dynamodb:us-east-1:111122223333:table/orders"},
		{name: "dynamodb stream rejected", id: "arn:aws:dynamodb:us-east-1:111122223333:table/orders/stream/1"},
		{name: "s3 object rejected", id: "arn:aws:s3:::bucket/key"},
		{name: "instance by name", kind: "AWS::EC2::Instance", id: "i-0abc", want: "urn:cerebro:writer:aws_ec2_instance:i-0abc"},
		{name: "name with separator rejected", kind: "AWS::S3::Bucket", id: "a/b"},
		{name: "iam role", id: "arn:aws:iam::111122223333:role/deploy", want: "urn:cerebro:writer:aws_role:arn:aws:iam::111122223333:role/deploy"},
		{name: "govcloud partition", kind: "AWS::SNS::Topic", id: "alerts", want: "urn:cerebro:writer:aws_sns_topic:arn:aws-us-gov:sns:us-gov-west-1:111122223333:alerts"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			region := "us-east-1"
			if tt.name == "govcloud partition" {
				region = "us-gov-west-1"
			}
			got, _, _ := awsChangedResourceURN("writer", tt.kind, tt.id, "111122223333", region)
			if got != tt.want {
				t.Fatalf("awsChangedResourceURN() = %q, want %q", got, tt.want)
			}
		})
	}
}

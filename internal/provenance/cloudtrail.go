package provenance

import (
	"net"
	"strings"
)

// Actor classes describe who performed a CloudTrail write. Human classes are
// the only ones that can make a resource "manual"; unknown never does.
const (
	ActorCIOIDC        = "ci_oidc"
	ActorIaCService    = "iac_service"
	ActorIaCAutomation = "iac_automation"
	ActorHumanSSO      = "human_sso"
	ActorHumanIAMUser  = "human_iam_user"
	ActorHumanRoot     = "human_root"
	ActorHumanConsole  = "human_console"
	ActorHumanIaC      = "human_iac"
	ActorAWSService    = "aws_service"
	ActorAutomation    = "automation"
	ActorUnknown       = "unknown"
)

// User agent classes.
const (
	UserAgentConsole        = "console"
	UserAgentCLI            = "cli"
	UserAgentSDK            = "sdk"
	UserAgentTerraform      = "terraform"
	UserAgentPulumi         = "pulumi"
	UserAgentCloudFormation = "cloudformation"
	UserAgentCDK            = "cdk"
	UserAgentAWSInternal    = "aws_internal"
	UserAgentUnknown        = "unknown"
)

// Source IP classes. Raw source IPs are intentionally not part of provenance.
const (
	SourceIPAWSInternal = "aws_internal"
	SourceIPExternal    = "external"
	SourceIPPrivate     = "private"
	SourceIPUnknown     = "unknown"
)

// CloudTrailActor is the provider-reported identity context for one API call.
type CloudTrailActor struct {
	IdentityType        string
	ARN                 string
	SessionIssuerARN    string
	SessionIssuerType   string
	WebIdentityProvider string
	InvokedBy           string
	UserAgent           string
	FromConsole         bool
}

// ClassifyActor maps CloudTrail identity facts to an actor class.
func ClassifyActor(actor CloudTrailActor) string {
	identityType := strings.ToLower(strings.TrimSpace(actor.IdentityType))
	invokedBy := strings.ToLower(strings.TrimSpace(actor.InvokedBy))
	agent := UserAgentClass(actor.UserAgent)
	switch {
	case strings.Contains(invokedBy, "cloudformation.amazonaws.com"):
		return ActorIaCService
	case identityType == "awsservice",
		strings.HasSuffix(invokedBy, ".amazonaws.com"),
		IsServiceLinkedRole(actor.SessionIssuerARN), IsServiceLinkedRole(actor.ARN):
		return ActorAWSService
	}
	if provider := OIDCProviderKind(OIDCProviderHost(actor.WebIdentityProvider)); provider != "" {
		if IsCIOIDCProvider(provider) {
			return ActorCIOIDC
		}
		return automationClass(agent)
	}
	class := ActorUnknown
	switch identityType {
	case "root":
		class = ActorHumanRoot
	case "iamuser":
		class = ActorHumanIAMUser
	case "identitycenteruser", "federateduser", "samluser":
		class = ActorHumanSSO
	case "assumedrole":
		if IsSSORole(firstNonEmpty(actor.SessionIssuerARN, actor.ARN)) {
			class = ActorHumanSSO
		} else {
			return automationClass(agent)
		}
	default:
		return ActorUnknown
	}
	switch {
	case actor.FromConsole || agent == UserAgentConsole:
		return ActorHumanConsole
	case IsIaCUserAgent(agent):
		return ActorHumanIaC
	}
	return class
}

func automationClass(agent string) string {
	if IsIaCUserAgent(agent) {
		return ActorIaCAutomation
	}
	return ActorAutomation
}

// IsHumanActor reports classes that represent a person acting directly.
// Humans running IaC locally (human_iac) are excluded.
func IsHumanActor(class string) bool {
	switch class {
	case ActorHumanSSO, ActorHumanIAMUser, ActorHumanRoot, ActorHumanConsole:
		return true
	default:
		return false
	}
}

// IsAutomatedIaCActor reports classes that represent IaC or CI applying change.
func IsAutomatedIaCActor(class string) bool {
	switch class {
	case ActorCIOIDC, ActorIaCService, ActorIaCAutomation, ActorHumanIaC:
		return true
	default:
		return false
	}
}

// IsSSORole reports IAM Identity Center permission-set roles.
func IsSSORole(arn string) bool {
	lower := strings.ToLower(arn)
	return strings.Contains(lower, ":role/aws-reserved/sso.amazonaws.com/") || strings.Contains(lower, "/awsreservedsso_") || strings.Contains(lower, ":role/awsreservedsso_")
}

// IsServiceLinkedRole reports AWS service-linked role ARNs.
func IsServiceLinkedRole(arn string) bool {
	return strings.Contains(strings.ToLower(arn), ":role/aws-service-role/")
}

// IsIaCUserAgent reports user agent classes emitted by IaC engines.
func IsIaCUserAgent(class string) bool {
	switch class {
	case UserAgentTerraform, UserAgentPulumi, UserAgentCloudFormation, UserAgentCDK:
		return true
	default:
		return false
	}
}

// UserAgentClass buckets a CloudTrail userAgent string.
func UserAgentClass(userAgent string) string {
	lower := strings.ToLower(strings.TrimSpace(userAgent))
	switch {
	case lower == "":
		return UserAgentUnknown
	case strings.Contains(lower, "terraform"), strings.Contains(lower, "opentofu"):
		return UserAgentTerraform
	case strings.Contains(lower, "pulumi"):
		return UserAgentPulumi
	case strings.Contains(lower, "aws-cdk"), strings.Contains(lower, "cdk-cli"):
		return UserAgentCDK
	case strings.Contains(lower, "cloudformation.amazonaws.com"):
		return UserAgentCloudFormation
	case strings.Contains(lower, "console.amazonaws.com"), strings.Contains(lower, "signin.amazonaws.com"),
		strings.Contains(lower, "console.aws.amazon.com"), strings.HasPrefix(lower, "mozilla/"):
		return UserAgentConsole
	case strings.HasPrefix(lower, "aws-cli/"), strings.Contains(lower, " aws-cli/"):
		return UserAgentCLI
	case strings.Contains(lower, "aws-sdk"), strings.Contains(lower, "boto3"), strings.Contains(lower, "botocore"):
		return UserAgentSDK
	case lower == "aws internal", strings.HasPrefix(lower, "aws internal"), strings.HasSuffix(lower, ".amazonaws.com"):
		return UserAgentAWSInternal
	default:
		return UserAgentUnknown
	}
}

// ManualTool maps a human change to the provenance_tool vocabulary.
func ManualTool(actorClass string, userAgentClass string) string {
	switch {
	case actorClass == ActorHumanConsole || userAgentClass == UserAgentConsole:
		return ToolConsole
	case userAgentClass == UserAgentCLI:
		return ToolCLI
	default:
		return ToolUnknown
	}
}

// SourceIPClass buckets a CloudTrail sourceIPAddress without retaining it.
func SourceIPClass(value string) string {
	value = strings.TrimSpace(value)
	lower := strings.ToLower(value)
	switch {
	case value == "":
		return SourceIPUnknown
	case lower == "aws internal" || strings.HasSuffix(lower, ".amazonaws.com"):
		return SourceIPAWSInternal
	}
	ip := net.ParseIP(value)
	switch {
	case ip == nil:
		return SourceIPUnknown
	case ip.IsPrivate() || ip.IsLoopback() || ip.IsLinkLocalUnicast():
		return SourceIPPrivate
	default:
		return SourceIPExternal
	}
}

// IsWriteEvent reports whether a CloudTrail event changed state. readOnly is
// the provider flag ("true"/"false"); when absent, read-style API verbs are
// treated as reads.
func IsWriteEvent(eventName string, readOnly string) bool {
	switch strings.ToLower(strings.TrimSpace(readOnly)) {
	case "true":
		return false
	case "false":
		return strings.TrimSpace(eventName) != ""
	}
	name := strings.TrimSpace(eventName)
	if name == "" {
		return false
	}
	for _, prefix := range []string{"Get", "List", "Describe", "Head", "Lookup", "Search", "Scan", "Query", "BatchGet", "Select", "ConsoleLogin", "AssumeRole", "Decrypt", "GenerateDataKey"} {
		if strings.HasPrefix(name, prefix) {
			return false
		}
	}
	return true
}

// ChangeType buckets a write event name.
func ChangeType(eventName string) string {
	name := strings.TrimSpace(eventName)
	for _, prefix := range []string{"Create", "Run", "Register", "Import", "Allocate", "Launch"} {
		if strings.HasPrefix(name, prefix) {
			return "create"
		}
	}
	for _, prefix := range []string{"Delete", "Terminate", "Deregister", "Remove", "Release", "Revoke"} {
		if strings.HasPrefix(name, prefix) {
			return "delete"
		}
	}
	return "modify"
}

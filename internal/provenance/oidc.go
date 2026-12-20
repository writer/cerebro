package provenance

import (
	"fmt"
	"sort"
	"strconv"
	"strings"
)

const (
	// GitHubActionsOIDCHost is the issuer host GitHub Actions uses for workload identity tokens.
	GitHubActionsOIDCHost = "token.actions.githubusercontent.com"

	OIDCProviderGitHubActions  = "github_actions"
	OIDCProviderGitLab         = "gitlab_ci"
	OIDCProviderTerraformCloud = "terraform_cloud"
	OIDCProviderPulumiCloud    = "pulumi_cloud"
	OIDCProviderCircleCI       = "circleci"
	OIDCProviderEKS            = "eks"
	OIDCProviderGeneric        = "oidc"

	maxOIDCSubjects = 25
)

// OIDCTrust summarizes one federated trust statement for a web identity
// provider. Repository, ref, and environment fields are only populated for
// GitHub Actions trusts.
type OIDCTrust struct {
	Provider           string
	ProviderHost       string
	Audiences          []string
	Subjects           []string
	Repositories       []string
	Refs               []string
	Environments       []string
	SubjectWildcard    bool
	RepositoryWildcard bool
	ConditionMissing   bool
}

// GitHubSubject is one parsed GitHub Actions OIDC "sub" claim pattern.
type GitHubSubject struct {
	Raw         string
	Repository  string
	Ref         string
	Environment string
	Event       string
	Wildcard    bool
}

// RepositoryIsConcrete reports whether the subject names exactly one repository.
func (s GitHubSubject) RepositoryIsConcrete() bool {
	return s.Repository != "" && !strings.ContainsAny(s.Repository, "*?")
}

// OIDCProviderHost returns the issuer host of an IAM OIDC provider principal.
func OIDCProviderHost(principal string) string {
	principal = strings.TrimSpace(principal)
	if _, host, ok := strings.Cut(principal, ":oidc-provider/"); ok {
		return strings.TrimSpace(host)
	}
	if strings.HasPrefix(principal, "arn:") {
		return ""
	}
	return principal
}

// OIDCProviderKind maps an issuer host to a stable provider label.
func OIDCProviderKind(host string) string {
	lower := strings.ToLower(strings.TrimSpace(host))
	switch {
	case lower == "":
		return ""
	case strings.HasPrefix(lower, GitHubActionsOIDCHost):
		return OIDCProviderGitHubActions
	case strings.HasPrefix(lower, "gitlab.com"):
		return OIDCProviderGitLab
	case strings.HasPrefix(lower, "app.terraform.io"):
		return OIDCProviderTerraformCloud
	case strings.HasPrefix(lower, "api.pulumi.com"):
		return OIDCProviderPulumiCloud
	case strings.HasPrefix(lower, "oidc.circleci.com"):
		return OIDCProviderCircleCI
	case strings.HasPrefix(lower, "oidc.eks.") && strings.Contains(lower, ".amazonaws.com"):
		return OIDCProviderEKS
	default:
		return OIDCProviderGeneric
	}
}

// IsCIOIDCProvider reports whether provider is a CI/CD workload identity issuer.
func IsCIOIDCProvider(provider string) bool {
	switch provider {
	case OIDCProviderGitHubActions, OIDCProviderGitLab, OIDCProviderTerraformCloud, OIDCProviderPulumiCloud, OIDCProviderCircleCI:
		return true
	default:
		return false
	}
}

// IAMCondition is a decoded IAM policy statement Condition block keyed by
// operator (for example StringEquals or StringLike) and then condition key.
type IAMCondition map[string]any

// ParseOIDCTrust parses a federated trust principal and its IAM condition
// block. It returns false for non-OIDC principals such as SAML providers.
func ParseOIDCTrust(principalType string, principal string, condition IAMCondition) (OIDCTrust, bool) {
	if !strings.EqualFold(strings.TrimSpace(principalType), "federated") {
		return OIDCTrust{}, false
	}
	if strings.Contains(principal, ":saml-provider/") {
		return OIDCTrust{}, false
	}
	host := OIDCProviderHost(principal)
	provider := OIDCProviderKind(host)
	if provider == "" {
		return OIDCTrust{}, false
	}
	trust := OIDCTrust{Provider: provider, ProviderHost: host}
	hostPrefix := strings.ToLower(host) + ":"
	subjectSeen := false
	for operator, rawClauses := range condition {
		clauses, ok := rawClauses.(map[string]any)
		if !ok {
			continue
		}
		wildcardOperator := strings.Contains(strings.ToLower(operator), "like")
		for key, rawValue := range clauses {
			lowerKey := strings.ToLower(strings.TrimSpace(key))
			if !strings.HasPrefix(lowerKey, hostPrefix) {
				continue
			}
			values := conditionValues(rawValue)
			switch strings.TrimPrefix(lowerKey, hostPrefix) {
			case "aud":
				trust.Audiences = append(trust.Audiences, values...)
			case "sub":
				subjectSeen = subjectSeen || len(values) > 0
				for _, value := range values {
					trust.Subjects = append(trust.Subjects, value)
					if wildcardOperator && strings.ContainsAny(value, "*?") {
						trust.SubjectWildcard = true
					}
				}
			}
		}
	}
	if !subjectSeen {
		trust.ConditionMissing, trust.SubjectWildcard = true, true
	}
	trust.Audiences = uniqueSorted(trust.Audiences)
	trust.Subjects = uniqueSorted(trust.Subjects)
	if len(trust.Subjects) > maxOIDCSubjects {
		trust.Subjects = trust.Subjects[:maxOIDCSubjects]
	}
	if provider == OIDCProviderGitHubActions {
		if trust.ConditionMissing {
			trust.RepositoryWildcard = true
		}
		for _, subject := range trust.Subjects {
			parsed := ParseGitHubSubject(subject)
			if parsed.Repository == "" || !parsed.RepositoryIsConcrete() {
				trust.RepositoryWildcard = true
			}
			trust.Repositories = appendNonEmpty(trust.Repositories, parsed.Repository)
			trust.Refs = appendNonEmpty(trust.Refs, parsed.Ref)
			trust.Environments = appendNonEmpty(trust.Environments, parsed.Environment)
		}
		trust.Repositories = uniqueSorted(trust.Repositories)
		trust.Refs = uniqueSorted(trust.Refs)
		trust.Environments = uniqueSorted(trust.Environments)
	}
	return trust, true
}

// ParseGitHubSubject parses GitHub Actions subject claims such as
// "repo:owner/repo:ref:refs/heads/main" or "repo:owner/repo:environment:prod".
func ParseGitHubSubject(subject string) GitHubSubject {
	parsed := GitHubSubject{Raw: strings.TrimSpace(subject), Wildcard: strings.ContainsAny(subject, "*?")}
	rest, ok := strings.CutPrefix(parsed.Raw, "repo:")
	if !ok {
		return parsed
	}
	repository, qualifier, _ := strings.Cut(rest, ":")
	parsed.Repository = strings.TrimSpace(repository)
	kind, value, _ := strings.Cut(qualifier, ":")
	switch kind {
	case "ref":
		parsed.Ref = value
	case "environment":
		parsed.Environment = value
	case "pull_request":
		parsed.Event = "pull_request"
	case "":
	default:
		if kind == "*" {
			parsed.Ref = "*"
		} else {
			parsed.Event = kind
		}
	}
	return parsed
}

// Attributes renders the trust as flat source attributes.
func (t OIDCTrust) Attributes() map[string]string {
	attributes := map[string]string{
		"oidc_provider":          t.Provider,
		"oidc_provider_host":     t.ProviderHost,
		"oidc_audiences":         strings.Join(t.Audiences, ","),
		"oidc_subjects":          strings.Join(t.Subjects, ","),
		"oidc_subject_wildcard":  strconv.FormatBool(t.SubjectWildcard),
		"oidc_condition_missing": strconv.FormatBool(t.ConditionMissing),
	}
	if t.Provider == OIDCProviderGitHubActions {
		attributes["oidc_repositories"] = strings.Join(t.Repositories, ",")
		attributes["oidc_refs"] = strings.Join(t.Refs, ",")
		attributes["oidc_environments"] = strings.Join(t.Environments, ",")
		attributes["oidc_repository_wildcard"] = strconv.FormatBool(t.RepositoryWildcard)
	}
	return attributes
}

// OIDCTrustFromAttributes reverses Attributes for projection.
func OIDCTrustFromAttributes(attributes map[string]string) (OIDCTrust, bool) {
	provider := strings.TrimSpace(attributes["oidc_provider"])
	if provider == "" {
		return OIDCTrust{}, false
	}
	return OIDCTrust{
		Provider:           provider,
		ProviderHost:       strings.TrimSpace(attributes["oidc_provider_host"]),
		Audiences:          splitList(attributes["oidc_audiences"]),
		Subjects:           splitList(attributes["oidc_subjects"]),
		Repositories:       splitList(attributes["oidc_repositories"]),
		Refs:               splitList(attributes["oidc_refs"]),
		Environments:       splitList(attributes["oidc_environments"]),
		SubjectWildcard:    attributes["oidc_subject_wildcard"] == "true",
		RepositoryWildcard: attributes["oidc_repository_wildcard"] == "true",
		ConditionMissing:   attributes["oidc_condition_missing"] == "true",
	}, true
}

// RepositoryScopes groups the trust's GitHub subjects by concrete repository
// so each trusted repository carries only its own refs and environments.
func (t OIDCTrust) RepositoryScopes() []RepositoryScope {
	byRepository := map[string]*RepositoryScope{}
	for _, subject := range t.Subjects {
		parsed := ParseGitHubSubject(subject)
		if !parsed.RepositoryIsConcrete() {
			continue
		}
		scope := byRepository[parsed.Repository]
		if scope == nil {
			scope = &RepositoryScope{Repository: parsed.Repository}
			byRepository[parsed.Repository] = scope
		}
		scope.Refs = appendNonEmpty(scope.Refs, parsed.Ref)
		scope.Environments = appendNonEmpty(scope.Environments, parsed.Environment)
		scope.Events = appendNonEmpty(scope.Events, parsed.Event)
		scope.Wildcard = scope.Wildcard || parsed.Wildcard
	}
	scopes := make([]RepositoryScope, 0, len(byRepository))
	for _, scope := range byRepository {
		scope.Refs, scope.Environments, scope.Events = uniqueSorted(scope.Refs), uniqueSorted(scope.Environments), uniqueSorted(scope.Events)
		scopes = append(scopes, *scope)
	}
	sort.Slice(scopes, func(i, j int) bool { return scopes[i].Repository < scopes[j].Repository })
	return scopes
}

// RepositoryScope is the set of refs/environments one repository may assume with.
type RepositoryScope struct {
	Repository   string
	Refs         []string
	Environments []string
	Events       []string
	Wildcard     bool
}

func conditionValues(value any) []string {
	switch typed := value.(type) {
	case string:
		return appendNonEmpty(nil, typed)
	case []any:
		values := make([]string, 0, len(typed))
		for _, item := range typed {
			values = appendNonEmpty(values, fmt.Sprint(item))
		}
		return values
	case []string:
		values := make([]string, 0, len(typed))
		for _, item := range typed {
			values = appendNonEmpty(values, item)
		}
		return values
	case nil:
		return nil
	default:
		return appendNonEmpty(nil, fmt.Sprint(typed))
	}
}

func appendNonEmpty(values []string, value string) []string {
	if value = strings.TrimSpace(value); value != "" {
		values = append(values, value)
	}
	return values
}

func uniqueSorted(values []string) []string {
	if len(values) == 0 {
		return nil
	}
	seen := make(map[string]struct{}, len(values))
	out := make([]string, 0, len(values))
	for _, value := range values {
		if _, ok := seen[value]; ok {
			continue
		}
		seen[value] = struct{}{}
		out = append(out, value)
	}
	sort.Strings(out)
	return out
}

func splitList(value string) []string {
	var values []string
	for _, item := range strings.Split(value, ",") {
		values = appendNonEmpty(values, item)
	}
	return values
}

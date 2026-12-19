package provenance

import (
	"net/url"
	"sort"
	"strings"
)

// IaCMarker is the infrastructure-as-code evidence recovered from one
// resource's provider tags.
type IaCMarker struct {
	Tool       string
	Framework  string
	StackName  string
	StackID    string
	Project    string
	Repository string
	Commit     string
	Evidence   []string
}

// StackLabel is the human-readable stack identity used in summaries.
func (m IaCMarker) StackLabel() string {
	switch {
	case m.StackName == "":
		return ""
	case m.Project != "":
		return m.Project + "/" + m.StackName
	default:
		return m.StackName
	}
}

var (
	repositoryTagKeys = []string{"git_repo", "git_repository", "github_repo", "github_repository", "repository", "repo", "source_repo", "source_repository", "repository_url", "repo_url", "git_url", "vcs_url"}
	commitTagKeys     = []string{"git_sha", "git_commit", "commit", "commit_sha", "source_commit"}
	managedByTagKeys  = []string{"managed_by", "managedby", "provisioner", "provisioned_by", "provisionedby", "iac", "iac_tool", "created_by", "createdby", "deployed_by", "deployedby", "tool"}
	terraformTagKeys  = []string{"terraform_workspace", "tf_workspace", "terraform", "terraform_module", "tf_module", "terraform_root", "tf_root"}
)

// DecodeTags parses the sorted "key=value,key=value" tag encoding emitted by
// AWS sources. Segments without "=" are treated as continuations of the
// previous value because tag values may legitimately contain commas.
func DecodeTags(encoded string) map[string]string {
	encoded = strings.TrimSpace(encoded)
	if encoded == "" {
		return nil
	}
	tags := map[string]string{}
	lastKey := ""
	for _, segment := range strings.Split(encoded, ",") {
		key, value, ok := strings.Cut(segment, "=")
		if !ok || strings.TrimSpace(key) == "" {
			if lastKey != "" {
				tags[lastKey] += "," + segment
			}
			continue
		}
		lastKey = strings.TrimSpace(key)
		tags[lastKey] = value
	}
	for key, value := range tags {
		tags[key] = strings.TrimSpace(value)
	}
	return tags
}

// DetectIaC recovers the managing IaC tool, stack, and source repository from
// provider tags. Only positive markers are reported; absence of tags is not
// evidence of manual creation.
func DetectIaC(tags map[string]string) IaCMarker {
	marker := IaCMarker{}
	if len(tags) == 0 {
		return marker
	}
	exact := func(key string) string { return strings.TrimSpace(tags[key]) }
	normalized := make(map[string]string, len(tags))
	original := make(map[string]string, len(tags))
	for _, key := range sortedKeys(tags) {
		norm := normalizeTagKey(key)
		if _, exists := normalized[norm]; !exists {
			normalized[norm] = strings.TrimSpace(tags[key])
			original[norm] = key
		}
	}
	if project, stack := exact("pulumi:project"), exact("pulumi:stack"); project != "" || stack != "" {
		marker.Tool, marker.Project, marker.StackName = ToolPulumi, project, stack
		if stack != "" {
			marker.Evidence = append(marker.Evidence, "tag:pulumi:stack")
		}
		if project != "" {
			marker.Evidence = append(marker.Evidence, "tag:pulumi:project")
		}
	}
	if stackName, stackID := exact("aws:cloudformation:stack-name"), exact("aws:cloudformation:stack-id"); marker.Tool == "" && (stackName != "" || stackID != "") {
		marker.Tool, marker.StackName, marker.StackID = ToolCloudFormation, stackName, stackID
		if marker.StackName == "" {
			marker.StackName = cloudFormationStackNameFromID(stackID)
		}
		marker.Evidence = append(marker.Evidence, "tag:aws:cloudformation:stack-name")
	}
	if cdk := cdkTagKey(tags); cdk != "" && (marker.Tool == "" || marker.Tool == ToolCloudFormation) {
		marker.Tool, marker.Framework = ToolCDK, ToolCDK
		marker.Evidence = append(marker.Evidence, "tag:"+cdk)
	}
	if marker.Tool == "" {
		for _, key := range terraformTagKeys {
			if value := normalized[key]; value != "" {
				marker.Tool = ToolTerraform
				if strings.Contains(key, "workspace") {
					marker.StackName = value
				}
				marker.Evidence = append(marker.Evidence, "tag:"+original[key])
				break
			}
		}
	}
	if marker.Tool == "" {
		for _, key := range managedByTagKeys {
			if tool := toolFromValue(normalized[key]); tool != "" {
				marker.Tool = tool
				marker.Evidence = append(marker.Evidence, "tag:"+original[key])
				break
			}
		}
	}
	if marker.Tool == ToolTerraform && marker.StackName == "" {
		marker.StackName = firstNonEmpty(normalized["terraform_workspace"], normalized["tf_workspace"], normalized["workspace"])
	}
	for _, key := range repositoryTagKeys {
		if repository := NormalizeGitHubRepository(normalized[key]); repository != "" {
			marker.Repository = repository
			marker.Evidence = append(marker.Evidence, "tag:"+original[key])
			break
		}
	}
	for _, key := range commitTagKeys {
		if value := normalized[key]; value != "" {
			marker.Commit = value
			break
		}
	}
	return marker
}

func cdkTagKey(tags map[string]string) string {
	for _, key := range sortedKeys(tags) {
		lower := strings.ToLower(strings.TrimSpace(key))
		if lower == "aws:cdk:path" || strings.HasPrefix(lower, "aws-cdk:") {
			return key
		}
	}
	return ""
}

func toolFromValue(value string) string {
	lower := strings.ToLower(strings.TrimSpace(value))
	switch {
	case lower == "":
		return ""
	case strings.Contains(lower, "pulumi"):
		return ToolPulumi
	case strings.Contains(lower, "terraform"), strings.Contains(lower, "opentofu"), lower == "tf":
		return ToolTerraform
	case strings.Contains(lower, "cdk"):
		return ToolCDK
	case strings.Contains(lower, "cloudformation"), lower == "cfn":
		return ToolCloudFormation
	default:
		return ""
	}
}

func cloudFormationStackNameFromID(stackID string) string {
	_, rest, ok := strings.Cut(strings.TrimSpace(stackID), ":stack/")
	if !ok {
		return ""
	}
	name, _, _ := strings.Cut(rest, "/")
	return name
}

func normalizeTagKey(value string) string {
	value = strings.ToLower(strings.TrimSpace(value))
	value = strings.NewReplacer("-", "_", " ", "_", ".", "_", ":", "_", "/", "_").Replace(value)
	value = strings.Trim(value, "_")
	for strings.Contains(value, "__") {
		value = strings.ReplaceAll(value, "__", "_")
	}
	return value
}

// NormalizeGitHubRepository returns "owner/repo" for GitHub URLs, SSH remotes,
// "github.com/owner/repo", or bare "owner/repo" values. It preserves case so
// graph identities match existing GitHub repository URNs.
func NormalizeGitHubRepository(value string) string {
	value = strings.TrimSpace(value)
	if value == "" {
		return ""
	}
	value = strings.TrimPrefix(value, "url:")
	value = strings.TrimPrefix(value, "github:")
	if strings.HasPrefix(value, "git@github.com:") {
		return ownerRepo(strings.Split(strings.TrimPrefix(value, "git@github.com:"), "/"), false)
	}
	if strings.Contains(value, "://") {
		parsed, err := url.Parse(value)
		if err != nil || !strings.EqualFold(parsed.Hostname(), "github.com") {
			return ""
		}
		return ownerRepo(strings.Split(strings.Trim(parsed.Path, "/"), "/"), false)
	}
	if lower := strings.ToLower(value); strings.HasPrefix(lower, "github.com/") {
		return ownerRepo(strings.Split(value[len("github.com/"):], "/"), false)
	}
	return ownerRepo(strings.Split(value, "/"), true)
}

func ownerRepo(parts []string, exact bool) string {
	if len(parts) < 2 || (exact && len(parts) != 2) {
		return ""
	}
	owner := strings.TrimSpace(parts[0])
	repo := strings.TrimSuffix(strings.TrimSpace(parts[1]), ".git")
	if owner == "" || repo == "" || strings.ContainsAny(owner+repo, " \t:@") {
		return ""
	}
	return owner + "/" + repo
}

// RepositoryReference renders an "owner/repo" identity in the public
// provenance_repository attribute form.
func RepositoryReference(repository string) string {
	if repository = strings.TrimSpace(repository); repository == "" {
		return ""
	}
	return "github.com/" + repository
}

func sortedKeys(values map[string]string) []string {
	keys := make([]string, 0, len(values))
	for key := range values {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	return keys
}

func firstNonEmpty(values ...string) string {
	for _, value := range values {
		if trimmed := strings.TrimSpace(value); trimmed != "" {
			return trimmed
		}
	}
	return ""
}

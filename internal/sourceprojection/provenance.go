package sourceprojection

import (
	"encoding/json"
	"strings"

	cerebrov1 "github.com/writer/cerebro/gen/cerebro/v1"
	"github.com/writer/cerebro/internal/fabriccontract"
	"github.com/writer/cerebro/internal/ports"
	"github.com/writer/cerebro/internal/provenance"
	cerebrourn "github.com/writer/cerebro/internal/urn"
)

// registerAWSProvenanceProjectors layers GitOps provenance facts (IaC stacks,
// GitHub OIDC repository trust, CloudTrail change attribution) on every
// Go-owned AWS projector without changing the base projection.
func registerAWSProvenanceProjectors(projectors map[string]ProjectFunc) {
	for kind, base := range projectors {
		if base == nil || !strings.HasPrefix(kind, "aws.") {
			continue
		}
		projectors[kind] = withAWSProvenance(base)
	}
}

func withAWSProvenance(base ProjectFunc) ProjectFunc {
	return func(event *cerebrov1.EventEnvelope) ([]*ports.ProjectedEntity, []*ports.ProjectedLink, error) {
		entities, links, err := base(event)
		if err != nil || event == nil {
			return entities, links, err
		}
		tenant := strings.TrimSpace(event.GetTenantId())
		if tenant == "" {
			return entities, links, nil
		}
		entityMap, linkMap := projectedEntitiesMap(entities), projectedLinksMap(links)
		before := len(entityMap) + len(linkMap)
		attributes := event.GetAttributes()
		switch strings.TrimSpace(event.GetKind()) {
		case "aws.cloudtrail":
			addAWSChangedByProjections(entityMap, linkMap, tenant, event, attributes)
		case "aws.iam_role_trust":
			addAWSTrustedRepositoryProjections(entityMap, linkMap, tenant, event, attributes)
		default:
			addAWSIaCStackProjections(entityMap, linkMap, tenant, event, attributes)
		}
		if len(entityMap)+len(linkMap) == before && !provenanceAttributesAdded(entityMap) {
			return entities, links, nil
		}
		projectedEntities, projectedLinks := entitiesAndLinks(entityMap, linkMap)
		return projectedEntities, projectedLinks, nil
	}
}

func provenanceAttributesAdded(entities map[string]*ports.ProjectedEntity) bool {
	for _, entity := range entities {
		if entity != nil && entity.Attributes["iac_tool"] != "" {
			return true
		}
	}
	return false
}

func addAWSIaCStackProjections(entities map[string]*ports.ProjectedEntity, links map[string]*ports.ProjectedLink, tenant string, event *cerebrov1.EventEnvelope, attributes map[string]string) {
	marker := provenance.DetectIaC(provenance.DecodeTags(attributes["tags"]))
	isStackResource := event.GetKind() == "aws.cloudformation_stack"
	if isStackResource && marker.Tool == "" {
		marker = provenance.IaCMarker{Tool: provenance.ToolCloudFormation, StackName: firstNonEmpty(attributes["resource_name"], attributes["name"]), StackID: firstNonEmpty(attributes["resource_id"], attributes["resource_arn"]), Evidence: []string{provenance.EvidenceCloudFormationRes}}
	}
	if marker.Tool == "" {
		return
	}
	resourceURN := awsProvenancePrimaryURN(entities, tenant, event, attributes)
	if resourceURN == "" {
		return
	}
	resource := entities[resourceURN]
	if resource.Attributes == nil {
		resource.Attributes = map[string]string{}
	}
	addProjectedAttribute(resource.Attributes, "iac_tool", marker.Tool)
	addProjectedAttribute(resource.Attributes, "iac_stack", marker.StackLabel())
	addProjectedAttribute(resource.Attributes, "iac_repository", provenance.RepositoryReference(marker.Repository))
	addProjectedAttribute(resource.Attributes, "iac_evidence", strings.Join(marker.Evidence, ","))
	accountID := firstNonEmpty(awsAccountID(attributes["domain"]), awsAccountID(attributes["account_id"]), awsAccountIDFromARN(firstNonEmpty(attributes["resource_arn"], attributes["resource_id"])))
	stackURN := iacStackURN(tenant, marker, accountID, attributes["region"])
	if stackURN == "" {
		return
	}
	addProjectedAttribute(resource.Attributes, "iac_stack_urn", stackURN)
	stackTool := marker.Tool
	if stackTool == provenance.ToolCDK {
		stackTool = provenance.ToolCloudFormation
	}
	stackAttributes := compactAttributes(map[string]string{
		"tool":      stackTool,
		"framework": marker.Framework,
		"name":      marker.StackName,
		"project":   marker.Project,
		"account":   accountID,
		"stack_id":  marker.StackID,
	})
	if stackTool == provenance.ToolCloudFormation {
		addProjectedAttribute(stackAttributes, "region", attributes["region"])
	}
	addEntity(entities, &ports.ProjectedEntity{
		URN: stackURN, TenantID: tenant, SourceID: event.GetSourceId(), EntityType: fabriccontract.EntityTypeIaCStack,
		Label: marker.StackLabel(), Attributes: stackAttributes,
	})
	linkAttributes := map[string]string{"tool": marker.Tool, "evidence": strings.Join(marker.Evidence, ",")}
	addProjectedAttribute(linkAttributes, "at", eventObservedAt(event))
	relation := relationManagedBy
	if isStackResource {
		relation = relationRepresents
	}
	addLink(links, projectedLink(tenant, event.GetSourceId(), resourceURN, stackURN, relation, linkAttributes))
	if repoURN := addProvenanceRepository(entities, tenant, marker.Repository); repoURN != "" {
		repoAttributes := map[string]string{"evidence": "tag"}
		addProjectedAttribute(repoAttributes, "commit", marker.Commit)
		addProjectedAttribute(repoAttributes, "at", eventObservedAt(event))
		addLink(links, projectedLink(tenant, event.GetSourceId(), stackURN, repoURN, relationDeployedFrom, repoAttributes))
	}
}

// iacStackURN keeps a fixed segment layout per tool so empty parts cannot
// shift provider-controlled names into another position.
func iacStackURN(tenant string, marker provenance.IaCMarker, accountID string, region string) string {
	if strings.TrimSpace(marker.StackName) == "" {
		return ""
	}
	switch marker.Tool {
	case provenance.ToolPulumi:
		return projectionURN(tenant, "iac_stack", provenance.ToolPulumi, iacURNPart(accountID), iacURNPart(marker.Project), iacURNPart(marker.StackName))
	case provenance.ToolCloudFormation, provenance.ToolCDK:
		return projectionURN(tenant, "iac_stack", provenance.ToolCloudFormation, iacURNPart(accountID), iacURNPart(region), iacURNPart(marker.StackName))
	case provenance.ToolTerraform:
		return projectionURN(tenant, "iac_stack", provenance.ToolTerraform, iacURNPart(accountID), iacURNPart(marker.StackName))
	default:
		return ""
	}
}

func iacURNPart(value string) string {
	if value = strings.TrimSpace(value); value == "" {
		return "-"
	}
	return cerebrourn.EncodeSegment(value)
}

func awsProvenancePrimaryURN(entities map[string]*ports.ProjectedEntity, tenant string, event *cerebrov1.EventEnvelope, attributes map[string]string) string {
	candidate := firstNonEmpty(attributes["resource_urn"], projectionURN(tenant, "aws_"+cloudResourceProjectionType(event, "aws", attributes), cloudResourceProjectionID(attributes)))
	if entity := entities[candidate]; entity != nil {
		return candidate
	}
	tags := strings.TrimSpace(attributes["tags"])
	if tags == "" {
		return ""
	}
	match := ""
	for urn, entity := range entities {
		if entity != nil && strings.HasPrefix(entity.EntityType, "aws.") && entity.Attributes["tags"] == tags {
			if match != "" {
				return ""
			}
			match = urn
		}
	}
	return match
}

func addProvenanceRepository(entities map[string]*ports.ProjectedEntity, tenant string, repository string) string {
	repository = provenance.NormalizeGitHubRepository(repository)
	if repository == "" {
		return ""
	}
	repoURN := projectionURN(tenant, "github_code_repository", repository)
	if repoURN == "" {
		return ""
	}
	owner, _, _ := strings.Cut(repository, "/")
	addEntity(entities, &ports.ProjectedEntity{
		URN: repoURN, TenantID: tenant, SourceID: "github", EntityType: fabriccontract.EntityTypeGithubCodeRepository,
		Label: repository, Attributes: compactAttributes(map[string]string{"owner_login": owner, "repository": repository}),
	})
	return repoURN
}

func addAWSTrustedRepositoryProjections(entities map[string]*ports.ProjectedEntity, links map[string]*ports.ProjectedLink, tenant string, event *cerebrov1.EventEnvelope, attributes map[string]string) {
	trust, ok := provenance.OIDCTrustFromAttributes(attributes)
	if !ok || trust.Provider != provenance.OIDCProviderGitHubActions {
		return
	}
	roleARN := firstNonEmpty(attributes["target_arn"], attributes["role_id"])
	if !strings.Contains(roleARN, ":role/") {
		return
	}
	roleURN := identityPrincipalURN(tenant, "aws", "role", roleARN, "")
	if roleURN == "" {
		return
	}
	addEntity(entities, &ports.ProjectedEntity{
		URN: roleURN, TenantID: tenant, SourceID: event.GetSourceId(), EntityType: awsIdentityProfile.entityType("role"),
		Label:      firstNonEmpty(attributes["role_name"], awsRoleNameFromARN(roleARN), roleARN),
		Attributes: compactAttributes(map[string]string{"role_arn": roleARN, "role_name": firstNonEmpty(attributes["role_name"], awsRoleNameFromARN(roleARN))}),
	})
	for _, scope := range trust.RepositoryScopes() {
		repoURN := addProvenanceRepository(entities, tenant, scope.Repository)
		if repoURN == "" {
			continue
		}
		linkAttributes := compactAttributes(map[string]string{
			"oidc_provider":         trust.Provider,
			"refs":                  strings.Join(scope.Refs, ","),
			"environments":          strings.Join(scope.Environments, ","),
			"events":                strings.Join(scope.Events, ","),
			"subject_wildcard":      boolAttribute(scope.Wildcard),
			"audiences":             strings.Join(trust.Audiences, ","),
			"statement_sid":         attributes["statement_sid"],
			"trust_principal":       attributes["principal_arn"],
			"repository_reference":  provenance.RepositoryReference(scope.Repository),
			"other_repos_wildcard":  boolAttribute(trust.RepositoryWildcard),
			"trust_condition_found": boolAttribute(!trust.ConditionMissing),
		})
		addProjectedAttribute(linkAttributes, "at", eventObservedAt(event))
		addLink(links, projectedLink(tenant, event.GetSourceId(), roleURN, repoURN, relationTrustsRepository, linkAttributes))
	}
}

func boolAttribute(value bool) string {
	if value {
		return "true"
	}
	return "false"
}

type awsChangedResource struct {
	Type string `json:"type"`
	ID   string `json:"id"`
}

func addAWSChangedByProjections(entities map[string]*ports.ProjectedEntity, links map[string]*ports.ProjectedLink, tenant string, event *cerebrov1.EventEnvelope, attributes map[string]string) {
	eventName := firstNonEmpty(attributes["event_name"], attributes["event_type"])
	if !provenance.IsWriteEvent(eventName, attributes["read_only"]) {
		return
	}
	var resources []awsChangedResource
	if raw := strings.TrimSpace(attributes["changed_resources"]); raw == "" || json.Unmarshal([]byte(raw), &resources) != nil || len(resources) == 0 {
		return
	}
	actor := provenance.CloudTrailActor{
		IdentityType:        attributes["actor_type"],
		ARN:                 attributes["actor_id"],
		SessionIssuerARN:    attributes["session_issuer_arn"],
		SessionIssuerType:   attributes["session_issuer_type"],
		WebIdentityProvider: attributes["web_identity_provider"],
		InvokedBy:           attributes["invoked_by"],
		UserAgent:           attributes["user_agent"],
		FromConsole:         attributes["session_from_console"] == "true",
	}
	actorClass := provenance.ClassifyActor(actor)
	if actorClass == provenance.ActorAWSService {
		return
	}
	principalURN := awsChangePrincipalURN(entities, tenant, event, attributes)
	if principalURN == "" {
		return
	}
	accountID := firstNonEmpty(awsAccountID(attributes["domain"]), awsAccountIDFromARN(attributes["actor_id"]))
	linkAttributes := compactAttributes(map[string]string{
		"actor_class":           actorClass,
		"actor_id":              attributes["actor_id"],
		"change_type":           provenance.ChangeType(eventName),
		"event_id":              event.GetId(),
		"event_name":            eventName,
		"event_source":          attributes["event_source"],
		"source_ip_class":       attributes["source_ip_class"],
		"user_agent_class":      provenance.UserAgentClass(actor.UserAgent),
		"web_identity_provider": provenance.OIDCProviderKind(provenance.OIDCProviderHost(actor.WebIdentityProvider)),
	})
	addProjectedAttribute(linkAttributes, "at", eventObservedAt(event))
	for _, resource := range resources {
		resourceURN, entityType, label := awsChangedResourceURN(tenant, resource.Type, resource.ID, accountID, firstNonEmpty(attributes["aws_region"], attributes["region"]))
		if resourceURN == "" || resourceURN == principalURN {
			continue
		}
		addEntity(entities, &ports.ProjectedEntity{
			URN: resourceURN, TenantID: tenant, SourceID: event.GetSourceId(), EntityType: entityType, Label: label,
			Attributes: map[string]string{"resource_provider": "aws"},
		})
		addLink(links, projectedLink(tenant, event.GetSourceId(), resourceURN, principalURN, relationChangedBy, cloneStringMap(linkAttributes)))
	}
}

// awsChangePrincipalURN builds the changed_by principal only from provider
// ARNs: assumed-role writes go to the issuing role so CI changes meet the
// role's trusts_repository edges, and other actors use the actor ARN in the
// same URN form the CloudTrail audit projection already emits for the event.
// Emails, user names, and alternate IDs stay attributes and never feed the
// URN, so actors without an ARN are not attributed.
func awsChangePrincipalURN(entities map[string]*ports.ProjectedEntity, tenant string, event *cerebrov1.EventEnvelope, attributes map[string]string) string {
	if issuer := strings.TrimSpace(attributes["session_issuer_arn"]); strings.HasPrefix(issuer, "arn:") && strings.Contains(issuer, ":role/") {
		roleURN := identityPrincipalURN(tenant, "aws", "role", issuer, "")
		if roleURN == "" {
			return ""
		}
		addEntity(entities, &ports.ProjectedEntity{
			URN: roleURN, TenantID: tenant, SourceID: event.GetSourceId(), EntityType: awsIdentityProfile.entityType("role"),
			Label:      firstNonEmpty(awsRoleNameFromARN(issuer), issuer),
			Attributes: compactAttributes(map[string]string{"role_arn": issuer, "role_name": awsRoleNameFromARN(issuer)}),
		})
		return roleURN
	}
	actorARN := strings.TrimSpace(attributes["actor_id"])
	if !strings.HasPrefix(actorARN, "arn:") {
		return ""
	}
	actorURN := identityUserURN(tenant, "aws", actorARN, "")
	if isAWSAssumedRoleActor(awsIdentityProfile, attributes["actor_type"], actorARN) {
		actorURN = projectionURN(tenant, "aws_assumed_role_session", actorARN)
	}
	if entities[actorURN] == nil {
		return ""
	}
	return actorURN
}

type awsChangedResourceRule struct {
	service      string
	prefix       string
	resourceType string
	useSuffixID  bool
}

// awsChangedResourceRules map ARN service/resource prefixes onto the resource
// family URNs used by the AWS inventory projectors. Unmapped resources are
// skipped rather than guessed.
var awsChangedResourceRules = []awsChangedResourceRule{
	{service: "s3", resourceType: "s3_bucket"},
	{service: "dynamodb", prefix: "table/", resourceType: "dynamodb_table"},
	{service: "sqs", resourceType: "sqs_queue"},
	{service: "sns", resourceType: "sns_topic"},
	{service: "kms", prefix: "key/", resourceType: "kms_key"},
	{service: "ecr", prefix: "repository/", resourceType: "ecr_repository"},
	{service: "rds", prefix: "db:", resourceType: "rds_instance"},
	{service: "secretsmanager", prefix: "secret:", resourceType: "secret"},
	{service: "cloudformation", prefix: "stack/", resourceType: "cloudformation_stack"},
	{service: "lambda", prefix: "function:", resourceType: "lambda_function"},
	{service: "states", prefix: "stateMachine:", resourceType: "stepfunctions_state_machine"},
	{service: "events", prefix: "rule/", resourceType: "eventbridge_rule"},
	{service: "iam", prefix: "policy/", resourceType: "iam_policy"},
	{service: "elasticloadbalancing", prefix: "loadbalancer/", resourceType: "elbv2_load_balancer"},
	{service: "acm", prefix: "certificate/", resourceType: "acm_certificate"},
	{service: "ec2", prefix: "instance/", resourceType: "ec2_instance", useSuffixID: true},
	{service: "ec2", prefix: "security-group/", resourceType: "security_group", useSuffixID: true},
	{service: "ec2", prefix: "vpc/", resourceType: "vpc", useSuffixID: true},
	{service: "ec2", prefix: "subnet/", resourceType: "subnet", useSuffixID: true},
}

func awsChangedResourceURN(tenant string, cloudTrailType string, id string, accountID string, region string) (string, string, string) {
	id = strings.TrimSpace(id)
	if id == "" {
		return "", "", ""
	}
	if !strings.HasPrefix(id, "arn:") {
		id = awsChangedResourceARN(cloudTrailType, id, accountID, region)
	}
	parts := strings.SplitN(id, ":", 6)
	if len(parts) != 6 || parts[0] != "arn" {
		return "", "", ""
	}
	service, resource := parts[2], parts[5]
	if service == "iam" && strings.HasPrefix(resource, "role/") {
		return identityPrincipalURN(tenant, "aws", "role", id, ""), awsIdentityProfile.entityType("role"), awsRoleNameFromARN(id)
	}
	for _, rule := range awsChangedResourceRules {
		if rule.service != service || !strings.HasPrefix(resource, rule.prefix) {
			continue
		}
		name := strings.TrimPrefix(resource, rule.prefix)
		if name == "" || (rule.prefix == "" && strings.ContainsAny(name, "/:")) || (rule.service == "dynamodb" && strings.Contains(name, "/")) {
			return "", "", ""
		}
		resourceID := id
		if rule.service == "lambda" {
			if function, _, qualified := strings.Cut(name, ":"); qualified {
				name = function
				resourceID = strings.Join(parts[:5], ":") + ":function:" + function
			}
		}
		if rule.useSuffixID {
			resourceID = name
		}
		return projectionURN(tenant, "aws_"+rule.resourceType, resourceID), "aws." + strings.ReplaceAll(rule.resourceType, "_", "."), name
	}
	return "", "", ""
}

func awsChangedResourceARN(cloudTrailType string, name string, accountID string, region string) string {
	partition := "aws"
	switch {
	case strings.HasPrefix(region, "cn-"):
		partition = "aws-cn"
	case strings.HasPrefix(region, "us-gov-"):
		partition = "aws-us-gov"
	}
	if strings.ContainsAny(name, "/:") {
		return ""
	}
	switch strings.TrimSpace(cloudTrailType) {
	case "AWS::S3::Bucket":
		return "arn:" + partition + ":s3:::" + name
	case "AWS::EC2::Instance":
		return "arn:" + partition + ":ec2:" + region + ":" + accountID + ":instance/" + name
	case "AWS::EC2::SecurityGroup":
		return "arn:" + partition + ":ec2:" + region + ":" + accountID + ":security-group/" + name
	case "AWS::EC2::VPC":
		return "arn:" + partition + ":ec2:" + region + ":" + accountID + ":vpc/" + name
	case "AWS::EC2::Subnet":
		return "arn:" + partition + ":ec2:" + region + ":" + accountID + ":subnet/" + name
	}
	if accountID == "" || region == "" {
		return ""
	}
	switch strings.TrimSpace(cloudTrailType) {
	case "AWS::DynamoDB::Table":
		return "arn:" + partition + ":dynamodb:" + region + ":" + accountID + ":table/" + name
	case "AWS::Lambda::Function":
		return "arn:" + partition + ":lambda:" + region + ":" + accountID + ":function:" + name
	case "AWS::SNS::Topic":
		return "arn:" + partition + ":sns:" + region + ":" + accountID + ":" + name
	default:
		return ""
	}
}

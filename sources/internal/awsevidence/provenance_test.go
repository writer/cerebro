package awsevidence

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
)

func TestAddCloudTrailAttributesSkipsReadEventsAndBoundsResources(t *testing.T) {
	resources := make([]map[string]any, 0, 15)
	for index := 0; index < 15; index++ {
		resources = append(resources, map[string]any{"ARN": fmt.Sprintf("arn:aws:sqs:us-east-1:111122223333:queue-%d", index), "type": "AWS::SQS::Queue"})
	}
	write, _ := json.Marshal(map[string]any{"eventName": "SetQueueAttributes", "readOnly": false, "resources": resources, "userAgent": strings.Repeat("x", 400), "sourceIPAddress": "sqs.amazonaws.com", "sessionCredentialFromConsole": "true"})
	attributes := map[string]string{}
	AddCloudTrailAttributes(attributes, string(write))
	var changed []ChangedResource
	if err := json.Unmarshal([]byte(attributes["changed_resources"]), &changed); err != nil || len(changed) != maxCloudTrailChangedResources {
		t.Fatalf("changed_resources = %q (%v)", attributes["changed_resources"], err)
	}
	if changed[0].Type != "AWS::SQS::Queue" || len(attributes["user_agent"]) != maxCloudTrailUserAgentLength {
		t.Fatalf("unexpected attributes %#v", attributes)
	}
	if attributes["source_ip_class"] != "aws_internal" || attributes["session_from_console"] != "true" {
		t.Fatalf("unexpected identity facts %#v", attributes)
	}
	if _, ok := attributes["source_ip"]; ok {
		t.Fatal("raw source IP must not be added by provenance enrichment")
	}

	read, _ := json.Marshal(map[string]any{"eventName": "GetQueueAttributes", "readOnly": true, "resources": resources[:1]})
	attributes = map[string]string{}
	AddCloudTrailAttributes(attributes, string(read))
	if _, ok := attributes["changed_resources"]; ok || attributes["read_only"] != "true" {
		t.Fatalf("read events must not emit changed resources: %#v", attributes)
	}
	AddCloudTrailAttributes(attributes, "not-json")
}

func TestAddCloudTrailAttributesFallsBackToLookupResource(t *testing.T) {
	raw, _ := json.Marshal(map[string]any{"eventName": "PutBucketTagging"})
	attributes := map[string]string{"resource_type": "AWS::S3::Bucket", "resource_id": "example-bucket"}
	AddCloudTrailAttributes(attributes, string(raw))
	if attributes["changed_resources"] != `[{"type":"AWS::S3::Bucket","id":"example-bucket"}]` {
		t.Fatalf("changed_resources = %q", attributes["changed_resources"])
	}
}

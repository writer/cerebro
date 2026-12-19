package aws

import (
	"reflect"
	"testing"

	awssdk "github.com/aws/aws-sdk-go-v2/aws"
	ecstypes "github.com/aws/aws-sdk-go-v2/service/ecs/types"
)

func TestECSTaskContainerImageDigestRefs(t *testing.T) {
	registry := "123456789012.dkr.ecr.us-east-1.amazonaws.com"
	containers := []ecstypes.Container{
		{Image: awssdk.String(registry + "/orders:latest"), ImageDigest: awssdk.String("sha256:aaa")},
		{Image: awssdk.String(registry + "/sidecar@sha256:bbb"), ImageDigest: awssdk.String("sha256:bbb")},
		{Image: awssdk.String("localhost:5000/tools"), ImageDigest: awssdk.String("sha256:ccc")},
		{Image: awssdk.String(registry + "/pending:1")},
		{ImageDigest: awssdk.String("sha256:ddd")},
	}
	got := ecsTaskContainerImageDigestRefs(containers)
	want := []string{
		registry + "/orders@sha256:aaa",
		registry + "/sidecar@sha256:bbb",
		"localhost:5000/tools@sha256:ccc",
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("ecsTaskContainerImageDigestRefs() = %#v, want %#v", got, want)
	}
}

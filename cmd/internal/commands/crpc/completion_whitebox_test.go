package crpc

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/types/descriptorpb"

	"github.com/sosheskaz/swys/internal/protoschema"
)

func TestSchemaCandidatesValidateOnlyMatchingMethods(t *testing.T) {
	t.Parallel()
	service := &descriptorpb.ServiceDescriptorProto{Name: new("Store")}
	for _, name := range []string{"List", "Get", "Update"} {
		service.Method = append(service.Method, &descriptorpb.MethodDescriptorProto{
			Name: new(name), InputType: new(".Request"), OutputType: new(".Request"),
		})
	}
	schema, err := protoschema.New(&descriptorpb.FileDescriptorSet{File: []*descriptorpb.FileDescriptorProto{{
		Name: new("store.proto"), Syntax: new("proto3"),
		MessageType: []*descriptorpb.DescriptorProto{{Name: new("Request")}},
		Service:     []*descriptorpb.ServiceDescriptorProto{service},
	}}})
	require.NoError(t, err)

	var validated []string
	schemaCandidates(schema, "Store/G", completeMethod, func(name string) bool {
		validated = append(validated, name)
		return true
	})
	assert.Equal(t, []string{"Store/Get"}, validated)
}

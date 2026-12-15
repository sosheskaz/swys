package protoschema

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	reflectionv1 "google.golang.org/grpc/reflection/grpc_reflection_v1"
	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/descriptorpb"
)

func TestDescriptorLimitsPrecedeUnmarshal(t *testing.T) {
	t.Parallel()
	root := &descriptorpb.FileDescriptorProto{Name: new("root.proto"), Dependency: []string{"types.proto"}}
	types := &descriptorpb.FileDescriptorProto{Name: new("types.proto")}
	set := &descriptorpb.FileDescriptorSet{File: []*descriptorpb.FileDescriptorProto{root, types}}
	wire, err := proto.Marshal(set)
	require.NoError(t, err)

	decoder := NewDecoder()
	decoder.maxFiles = 1
	local := &descriptorpb.FileDescriptorSet{File: []*descriptorpb.FileDescriptorProto{types}}
	require.ErrorIs(t, decoder.unmarshalSet(wire, local), ErrLimit)
	assert.Equal(t, []*descriptorpb.FileDescriptorProto{types}, local.File, "check the count before decoding into the destination")
}

func TestReflectedImportsShareTheDescriptorFileBudget(t *testing.T) {
	t.Parallel()
	root := &descriptorpb.FileDescriptorProto{Name: new("root.proto"), Dependency: []string{"types.proto"}}
	types := &descriptorpb.FileDescriptorProto{Name: new("types.proto")}
	decoder := NewDecoder()
	decoder.maxFiles = 2
	reply := &reflectionv1.ServerReflectionResponse{}
	envelope := func(files ...*descriptorpb.FileDescriptorProto) []byte {
		t.Helper()
		var raw [][]byte
		for _, file := range files {
			data, marshalErr := proto.Marshal(file)
			require.NoError(t, marshalErr)
			raw = append(raw, data)
		}
		message := &reflectionv1.ServerReflectionResponse{MessageResponse: &reflectionv1.ServerReflectionResponse_FileDescriptorResponse{
			FileDescriptorResponse: &reflectionv1.FileDescriptorResponse{FileDescriptorProto: raw},
		}}
		data, marshalErr := proto.Marshal(message)
		require.NoError(t, marshalErr)
		return data
	}
	require.NoError(t, decoder.UnmarshalReflection(envelope(root), reply))
	require.NoError(t, decoder.UnmarshalReflection(envelope(types, root), reply), "a server may repeat a file while returning an import")
	previous := proto.Clone(reply)
	extra := &descriptorpb.FileDescriptorProto{Name: new("third.proto")}
	require.ErrorIs(t, decoder.UnmarshalReflection(envelope(extra), reply), ErrLimit)
	assert.True(t, proto.Equal(previous, reply), "a rejected import must leave the response untouched")
	// Repeated occurrences of the same message-valued oneof merge. Every
	// encoded file counts within the reply, even if the names repeat.
	split := append(envelope(root), envelope(root, root)...)
	require.ErrorIs(t, decoder.UnmarshalReflection(split, reply), ErrLimit)
	assert.True(t, proto.Equal(previous, reply))

	list, err := proto.Marshal(&reflectionv1.ServerReflectionResponse{MessageResponse: &reflectionv1.ServerReflectionResponse_ListServicesResponse{
		ListServicesResponse: &reflectionv1.ListServiceResponse{},
	}})
	require.NoError(t, err)
	decoder.maxDepth = 1
	extra.MessageType = []*descriptorpb.DescriptorProto{{Name: new("Unused"), NestedType: []*descriptorpb.DescriptorProto{{Name: new("Child")}}}}
	require.NoError(t, decoder.UnmarshalReflection(append(envelope(extra), list...), reply), "a later oneof variant replaces the file response")
	assert.NotNil(t, reply.GetListServicesResponse())
}

func TestDescriptorNestingChecksDeclaredMessagesBeforeUnmarshal(t *testing.T) {
	t.Parallel()
	decoder := NewDecoder()
	decoder.maxDepth = 1
	parent := &descriptorpb.DescriptorProto{Name: new("Parent"), Field: []*descriptorpb.FieldDescriptorProto{{
		Name: new("text"), Number: new(int32(1)), Type: descriptorpb.FieldDescriptorProto_TYPE_STRING.Enum(),
		Options: &descriptorpb.FieldOptions{Deprecated: new(false)},
	}}}
	set := &descriptorpb.FileDescriptorSet{File: []*descriptorpb.FileDescriptorProto{{
		Name: new("types.proto"), MessageType: []*descriptorpb.DescriptorProto{parent},
	}}}
	// A field with a different wire type is an unknown field, even when its
	// number matches the file list.
	set.ProtoReflect().SetUnknown(protowire.AppendVarint(protowire.AppendTag(nil, 1, protowire.VarintType), 0))
	wire, err := proto.Marshal(set)
	require.NoError(t, err)
	got := new(descriptorpb.FileDescriptorSet)
	require.NoError(t, decoder.unmarshalSet(wire, got), "fields and their options do not consume declared message levels")
	assert.True(t, proto.Equal(set, got))

	previous := proto.Clone(got)
	parent.NestedType = []*descriptorpb.DescriptorProto{{Name: new("Child")}}
	wire, err = proto.Marshal(set)
	require.NoError(t, err)
	require.ErrorIs(t, decoder.unmarshalSet(wire, got), ErrLimit)
	assert.True(t, proto.Equal(previous, got), "check declared message depth before building the message tree")
}

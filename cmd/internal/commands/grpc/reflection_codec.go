package grpc

import (
	"errors"

	"google.golang.org/grpc/encoding"
	grpcproto "google.golang.org/grpc/encoding/proto"
	"google.golang.org/grpc/mem"
	"google.golang.org/protobuf/proto"

	"github.com/sosheskaz/swys/internal/protoschema"
)

// reflectionCodec is scoped to one reflection stream. Application messages
// continue to use the connection's ordinary codec.
type reflectionCodec struct {
	encoding.CodecV2
	limitErr error
}

func newReflectionCodec() *reflectionCodec {
	return &reflectionCodec{CodecV2: encoding.GetCodecV2(grpcproto.Name)}
}

// Name preserves the default application/grpc content type when ForceCodecV2
// selects this codec for reflection.
func (*reflectionCodec) Name() string { return "" }

// Unmarshal checks the bounded response before the protobuf decoder reads it.
func (codec *reflectionCodec) Unmarshal(data mem.BufferSlice, target any) error {
	message, ok := target.(proto.Message)
	if !ok {
		return codec.CodecV2.Unmarshal(data, target) //nolint:wrapcheck // use the underlying codec's type error
	}
	buf := data.MaterializeToBuffer(mem.DefaultBufferPool())
	defer buf.Free()
	err := protoschema.NewDecoder().UnmarshalReflection(buf.ReadOnlyData(), message)
	if errors.Is(err, protoschema.ErrLimit) {
		// gRPC renders codec errors into an Internal status and drops the cause.
		// Recv on this same stream restores the local schema error identity.
		codec.limitErr = err
	}
	return err
}

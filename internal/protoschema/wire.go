package protoschema

import (
	"fmt"
	"maps"

	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/descriptorpb"
)

// Decoder checks schema limits on the wire. One reflection lookup shares a
// decoder across the initial symbol request and its import requests.
type Decoder struct {
	names    map[string]struct{}
	maxFiles int
	maxDepth int
}

// NewDecoder returns the descriptor decoder for a new lookup.
func NewDecoder() *Decoder {
	return &Decoder{maxFiles: MaxFiles, maxDepth: MaxDepth}
}

func (d *Decoder) unmarshalSet(data []byte, set *descriptorpb.FileDescriptorSet) error {
	batch := fileBatch{limit: d.maxFiles}
	if err := visitBytes(data, batch.collect); err != nil {
		return err
	}
	if err := d.checkFiles(batch.files, nil); err != nil {
		return err
	}
	return proto.Unmarshal(data, set) //nolint:wrapcheck // Read supplies the operation
}

// UnmarshalReflection decodes one v1 or v1alpha ServerReflectionResponse.
func (d *Decoder) UnmarshalReflection(data []byte, response proto.Message) error {
	batch := fileBatch{limit: d.maxFiles}
	// Both versions use field 4 for FileDescriptorResponse. Multiple wire
	// occurrences of the same message-valued oneof can merge into one reply.
	err := visitBytes(data, func(number protowire.Number, value []byte) error {
		switch number { //nolint:exhaustive // these are wire field numbers, including unknown fields
		case 4:
			return visitBytes(value, batch.collect)
		case 5, 6, 7:
			// Another response variant replaces any previous file response.
			batch.files = batch.files[:0]
		}
		return nil
	})
	if err != nil {
		return err
	}
	names := make(map[string]struct{})
	if err := d.checkFiles(batch.files, names); err != nil {
		return err
	}
	if err := proto.Unmarshal(data, response); err != nil {
		return fmt.Errorf("decode reflection response: %w", err)
	}
	if d.names == nil {
		d.names = names
	} else {
		maps.Copy(d.names, names)
	}
	return nil
}

type fileBatch struct {
	files [][]byte
	count int
	limit int
}

func (batch *fileBatch) collect(number protowire.Number, file []byte) error {
	// FileDescriptorSet.file and FileDescriptorResponse.file_descriptor_proto
	// are both repeated length-delimited fields numbered 1.
	if number != 1 {
		return nil
	}
	batch.count++
	if batch.count > batch.limit {
		return fmt.Errorf("%w: descriptor file count exceeds %d", ErrLimit, batch.limit)
	}
	// Keep only a bounded slice of references into the original wire input.
	batch.files = append(batch.files, file)
	return nil
}

func (d *Decoder) checkFiles(files [][]byte, newNames map[string]struct{}) error {
	for _, file := range files {
		name, err := d.checkFile(file)
		if err != nil {
			return err
		}
		if _, seen := d.names[string(name)]; !seen && newNames != nil {
			newNames[string(name)] = struct{}{}
		}
	}
	if len(d.names)+len(newNames) > d.maxFiles {
		return fmt.Errorf("%w: reflected schema exceeds %d files", ErrLimit, d.maxFiles)
	}
	return nil
}

func (d *Decoder) checkFile(file []byte) ([]byte, error) {
	var name []byte
	err := visitBytes(file, func(field protowire.Number, value []byte) error {
		switch field { //nolint:exhaustive // only the filename and declared messages are relevant to limits
		case 1: // FileDescriptorProto.name, a singular string
			name = value
		case 4: // FileDescriptorProto.message_type
			return d.checkMessage(value, 1)
		}
		return nil
	})
	return name, err
}

func (d *Decoder) checkMessage(message []byte, depth int) error {
	if depth > d.maxDepth {
		return fmt.Errorf("%w: message nesting exceeds %d", ErrLimit, d.maxDepth)
	}
	return visitBytes(message, func(field protowire.Number, value []byte) error {
		if field == 3 { // DescriptorProto.nested_type
			return d.checkMessage(value, depth+1)
		}
		return nil
	})
}

// visitBytes borrows length-delimited payloads and skips other wire types,
// including unknown groups. Native unmarshaling preserves unknown fields,
// defaults, and extension handling after this structural preflight.
func visitBytes(data []byte, visit func(protowire.Number, []byte) error) error {
	for len(data) != 0 {
		number, typ, n := protowire.ConsumeTag(data)
		if n < 0 {
			return fmt.Errorf("descriptor field tag: %w", protowire.ParseError(n))
		}
		data = data[n:]
		if typ == protowire.BytesType {
			value, size := protowire.ConsumeBytes(data)
			if size < 0 {
				return fmt.Errorf("descriptor field: %w", protowire.ParseError(size))
			}
			if err := visit(number, value); err != nil {
				return err
			}
			data = data[size:]
		} else {
			size := protowire.ConsumeFieldValue(number, typ, data)
			if size < 0 {
				return fmt.Errorf("descriptor field: %w", protowire.ParseError(size))
			}
			data = data[size:]
		}
	}
	return nil
}

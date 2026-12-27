package settings

import (
	"fmt"
	"strconv"

	"github.com/sosheskaz/swys/internal/httpclient"
)

const (
	globalFormat        = "global.format"
	globalEncoding      = "global.encoding"
	globalInputEncoding = "global.input-encoding"
	globalVerbose       = "global.verbose"
	// NetworkHTTP selects the HTTP protocol for compatible clients.
	NetworkHTTP = "network.http"
	// NetworkHTTP3Hint controls direct DNS queries for HTTP and Connect only.
	NetworkHTTP3Hint      = "network.http3-dns-hint"
	networkQUICPacketSize = "network." + QUICPacketSizeFlag
	networkTimeout        = "network.timeout"
	networkConnect        = "network.connect-timeout"
	// RPCMessageSize is the shared upper bound on the size of one RPC message.
	RPCMessageSize = "rpc.max-message-size"
)

// These rules contain only immutable metadata. Values and flag pointers
// belong to the individual command tree.
type sharedSetting struct {
	kind string
	rule Rule
}

var sharedDefaults = map[string]*sharedSetting{
	globalFormat: {kind: stringKind, rule: Rule{
		Choices:     []string{"text", "plain", "json"},
		Description: "Default format for structured reports and RPC discovery. Leaves HTTP bodies and RPC payloads unchanged.",
	}},
	globalEncoding: {kind: stringKind, rule: Rule{
		Name: encodingFlag, Description: "Encode complete command output, including files and formatted reports.",
	}},
	globalInputEncoding: {kind: stringKind, rule: Rule{
		Name: "input-encoding", Description: "Decode the main input stream. Separate certificate and key encodings are unaffected.",
	}},
	globalVerbose:    {kind: boolKind, rule: Rule{Description: "Write verbose diagnostics to stderr for commands supporting --verbose."}},
	NetworkHTTP3Hint: {kind: boolKind, rule: Rule{Description: "Allow direct HTTPS record queries in fullauto for HTTP and Connect RPC only."}},
	NetworkHTTP:      {kind: stringKind, rule: Rule{Choices: httpclient.Modes(), Description: "Default HTTP version for commands using HTTP transport."}},
	networkTimeout:   {kind: durationKind, rule: Rule{Description: "Default timeout for HTTP requests, DNS lookups and RPC operations (0 disables)."}},
	networkConnect:   {kind: durationKind, rule: Rule{Description: "Default timeout for outbound connection setup and TLS handshakes (0 disables)."}},
	networkQUICPacketSize: {kind: intKind, rule: Rule{
		Description: "Initial outbound QUIC UDP payload in bytes (1200–1452). Does not enable QUIC.",
		Validate:    validatePacketSizeSetting,
	}},
	RPCMessageSize: {kind: intKind, rule: Rule{
		Description: "Maximum size in bytes of a gRPC protobuf message or a Connect RPC JSON message.",
		Validate: func(value string) error {
			n, err := strconv.Atoi(value)
			if err != nil || !ValidRPCMessageSize(n) {
				return fmt.Errorf("%w: expected a positive message size that allows a safe JSON limit", errInvalid)
			}
			return nil
		},
	}},
}

func sharedBinding(key string) binding {
	return binding{key: key, rule: &sharedDefaults[key].rule}
}

// ValidRPCMessageSize allows for the gRPC client's expanded JSON input limit.
func ValidRPCMessageSize(size int) bool {
	return size > 0 && size <= int(^uint(0)>>1)/4
}

# Discover and call a gRPC service

For a remote call, put the endpoint first. With no target, SwYS lists services using server reflection. A reflected service name that is not a valid protobuf full name fails the listing.

**--format plain** keeps the text representation without generated ANSI controls. Text discovery lists stay one name per line, and descriptor and invocation output retain protobuf text syntax. **--style auto|rich|plain** controls human text and verbose diagnostics; plain format takes precedence. Invocation still defaults to protobuf JSON. Styling never changes JSON or encoded payload framing. JSON and protobuf text output write raw C1 and bidirectional formatting controls in strings as \u escapes; decoding yields the original values.

Use **swys config set grpc.timeout 30s** to set the overall timeout or
**SWYS_GRPC_TIMEOUT** to override it. A configured **grpc.format** applies
to discovery and calls. **global.format** applies only to discovery.
Templates always use JSON. **rpc.max-message-size** sets the shared per-message
limit in bytes. Use **grpc.max-message-size** for a gRPC-specific default.

## Discover the service

Use one boolean flag to choose what to do with the positional target.
**--list** lists services or the methods of a service. **--describe** accepts
a symbol, SERVICE/METHOD or /SERVICE/METHOD. **--template** prints a unary
request. Put the flag before or after the target. To migrate from
--describe=SYMBOL, pass SYMBOL separately and keep HOST:PORT first.
Omit request data and input flags during discovery.

The endpoint must be reachable and expose gRPC reflection. Replace api.example.test:443 and the example.v1 symbols below with your endpoint and its schema.

```sh
swys grpc api.example.test:443
swys grpc api.example.test:443 --list example.v1.EchoService
swys grpc api.example.test:443 --describe example.v1.EchoRequest
```

Without a discovery flag, a method target invokes the RPC. An explicit
--list=false leaves the mode unchanged.

## Invoke one unary method

Name the method as SERVICE/METHOD and provide one protobuf JSON request through stdin, an input file, or **--data**. The example assumes a unary Echo method whose request and response contain a text field; use fields from your service's request schema.

```sh
swys grpc api.example.test:443 example.v1.EchoService/Echo \
  -d '{"text":"hello"}'
```

Send request metadata with **--header** (**-H**) as name: value, repeating it for additional values. Reflection requests carry the same metadata. Names are case-insensitive and sent in lowercase, and values of names ending in -bin are base64-decoded before sending.

```sh
swys grpc api.example.test:443 example.v1.EchoService/Echo \
  -d '{"text":"hello"}' -H "x-request-id: demo-1"
```

To extract the response text, install jq and compose the same invocation:

```sh
swys grpc api.example.test:443 example.v1.EchoService/Echo -d '{"text":"hello"}' | jq -r '.text'
```

Responses are protobuf JSON followed by a newline by default. Use --format text
for protobuf text. Both formats use the selected schema to resolve Any values
and protobuf extensions in the response. SwYS invokes unary methods and can
list or describe streaming methods.

Discovery defaults to text. Use the format flag with json for JSON lists or descriptors. The encoding flag transforms the complete stdout result, including its trailing newline. For example, base64 encoding applies to the whole protobuf JSON or text response. Verbose diagnostics remain on stderr outside the encoder.

## Build a request from the schema

**--template** SERVICE/METHOD prints an editable protobuf JSON request for a unary method without invoking it. Edit the file, then send it:

```sh
swys grpc api.example.test:443 example.v1.EchoService/Echo --template -o request.json
swys grpc api.example.test:443 example.v1.EchoService/Echo -i request.json
```

Templates show field defaults, empty lists and maps, and nested messages. They leave oneof choices unselected and do not invent IDs or other business values; a template is a starting point, not a promise that the service accepts those values. Templates are always protobuf JSON, so the format flag accepts only json. With **--protoset**, templates work offline.

With shell completion installed, press Tab after **-d** once the method is named to insert its compact template, escaped for your shell, with raw C1 and bidirectional formatting controls written as \u escapes like JSON output. Press Tab before typing a quote: fish also completes after an opening quote, but bash and zsh do not. Completion offers templates up to 2 KiB, none while a TLS or credential file comes from stdin, and never invokes the method.

## Authenticate

--auth-bearer-file, --auth-bearer-env, and --auth-bearer send a bearer token as authorization metadata on reflection and the call. The matching --auth-basic forms take USER:PASSWORD. Prefer the file and environment forms; literal values are visible to other local users in process listings and shell history. One trailing line ending is removed from a credential file.

```sh
swys grpc api.example.test:443 example.v1.EchoService/Echo \
  -d '{"text":"hello"}' --auth-bearer-env TOKEN
```

These flags own authorization metadata and conflict with an authorization --header. With **--plaintext**, credentials also need **--insecure-cleartext-auth** or the **--insecure** umbrella. Reflection completion sends the same credential but stays quiet when its file is stdin or not a regular file.

## Use TLS or an offline protoset

TLS certificate and hostname verification are enabled by default. Use **--ca**, **--servername**, or **--cert** with **--key** for private services; those credential files must already exist. Use **--plaintext** only for an explicitly cleartext HTTP/2 endpoint; it conflicts with effective TLS options. **--insecure-no-verify** lets the call proceed when the certificate or hostname fails verification, and **--verbose** still reports the result, including against **--ca**. **--insecure** enables every insecure carve-out, including credentials over **--plaintext**. An insecure flag with no effect, such as **--insecure-no-verify** with **--plaintext**, is accepted.

The protoset flag replaces reflection. Service listing, description, and templates then use the supplied FileDescriptorSet without connecting to the endpoint. Invoking a method still connects after SwYS resolves the schema and validates the request.

With protoc installed and your service schema available as service.proto, build a descriptor set including imported schemas:

```sh
protoc --include_imports --descriptor_set_out=service.protoset service.proto
swys grpc --protoset service.protoset
swys grpc --protoset service.protoset --describe example.v1.EchoRequest
```

## Decode TLS credentials independently

--ca-encoding, --cert-encoding, and --key-encoding select independent outer decoding for --ca, --cert, and --key and default to raw. They decode credential bytes before parsing; request JSON and the whole-output --encoding remain separate. Explicit companion flags require their source and conflict with --plaintext.

With a local TLS gRPC service running and encoded credentials:

```sh
swys grpc localhost:9443 example.v1.EchoService/Echo -d '{"text":"hello"}' \
  --ca ca.pem.b64 --ca-encoding base64 --cert client.pem.hex --cert-encoding hex --key client-key.pem
```

The --ca option requires a nonempty path. An exact - selects original stdin for one credential, and ./- names a file. Invocation owns non-terminal stdin implicitly, and --input - owns it explicitly. Use a literal --data request or an input file to release stdin for credentials. Implicit terminal input defaults to an empty object; discovery has no request stdin. Multiple stdin owners fail before reads or connections. Reflection completion stays quiet when any credential selects stdin.

With **--protoset** and a discovery flag, a single argument is always the
target. To list all services offline, use **swys grpc --protoset FILE**.
With two arguments, HOST:PORT still comes first.
Authentication flags require an endpoint. Completion can suggest message, enum, and declared nested types from the local set. Live reflection completion lists services and resolves descriptors only for a selected service prefix; it does not crawl every service to discover unrelated type names. Completion contacts the endpoint or suggests schema names only when the completed command passes the option checks SwYS runs before connecting. Offline suggestions check credential files, and for a method invocation TLS files, without reading them, so a credential variable or file content that the command later rejects can still get suggestions. Protoset discovery ignores TLS files, as the command does.

## Understand input, limits, and remote effects

Implicit terminal stdin and empty input mean an empty JSON object; use **--input -** to read a request explicitly from a terminal. **--data** and **--input** are mutually exclusive and require a method selector. SwYS collects request input before connecting or starting the overall timeout. SwYS's standard signal handling cancels input collection, including an opened FIFO, and later network work. Unknown fields and trailing JSON values are rejected before invocation.

Reflection v1 is preferred and falls back to v1alpha only when the server reports Unimplemented. A service list may be empty. A different kind of reply to a listing request is a reflection error.

The RPC message limit applies to invoked request and response protobuf messages. Local and reflected schemas allow 16 MiB of descriptors, 1,024 files, and 100 levels of declared messages, including the top-level message. SwYS checks the file count and nesting before decoding the descriptors. After request input, including FIFO input, is collected, one overall --timeout (-t) covers reading a local protoset, connection setup, reflection, and invocation. It defaults to ten seconds; zero disables it. Use an external process timeout when input collection must share the same fixed deadline as network work.

Verbose reflection diagnostics include response headers immediately. Reflection trailers are available only after a receive error ends the stream; a successful reflection response does not wait for the server to close the stream, so trailers are unavailable in that case.

SwYS disables service-config retries and adds no application retry loop. The gRPC library may transparently retry only when it can determine that the server did not process the RPC. After invocation begins, a timeout, lost response, cancellation, or local output failure does not prove the server did not execute the method; there is no exactly-once guarantee.

Unsupported output encodings and invalid --mode values are rejected before reading request input or contacting the server. The --mode flag requires a regular output file and cannot be used with --output -.

SwYS prepares and serializes the result before opening an output file. Once the output is opened, a write or close failure may leave it empty or partial even though remote execution already occurred.

For all flags and defaults, use the generated reference:

```sh
swys grpc --help
```

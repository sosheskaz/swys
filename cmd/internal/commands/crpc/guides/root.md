# Connect RPC

Call a Connect RPC service with JSON. connectrpc is an alias for crpc.
Ordinary requests do not require reflection or a protobuf schema.

**global.format** applies to discovery. Use **crpc.format** to choose a
compatible format for calls or templates. Streaming responses still use JSONL.

Most examples call Connect's public Eliza demo at demo.connectrpc.com, which
needs network access. Replace it with your own service's URL and methods.

## Basic usage

```sh
swys crpc https://demo.connectrpc.com/connectrpc.eliza.v1.ElizaService/Say -d '{"sentence":"hello"}'
swys crpc https://demo.connectrpc.com connectrpc.eliza.v1.ElizaService/Say -d '{"sentence":"hello"}'
```

Schemeless addresses use HTTPS. Use http:// explicitly for cleartext local
services. SwYS does not follow redirects or retry calls.

## Select an HTTP version

By default, **--http auto** negotiates HTTP/2 or HTTP/1.1 over HTTPS.
Cleartext calls use HTTP/1.1 except for bidirectional streaming and reflection,
which require HTTP/2 or HTTP/3 and use HTTP/2 directly on cleartext connections.

Use **--http 1.1**, **--http 2**, or **--http 3** to require that version for
both reflection and the call. HTTP/3 requires direct HTTPS over QUIC. For a
service that accepts cleartext HTTP/2 on localhost, try

```sh
swys crpc http://localhost:8080/example.v1.EchoService/Echo --http 2 -d '{}'
```

If **--http 3** fails, use **swys cert connect --quic HOST:PORT** with
the service host and port to test the **h3** handshake without sending
a reflection request or invoking a method.

With **--http fullauto**, direct HTTPS races QUIC and TCP handshakes, then
sends the RPC over the winner. Both handshakes can present a client certificate.
Reflection and invocation negotiate separately. A server can accept HTTP/3
and still reject a particular RPC. SwYS reports the error without replaying
the call. Proxied requests stay on TCP. Use **network.http** for a shared
default or **crpc.http** to override it for Connect RPC.

For **fullauto**, opt in to **--http3-dns-hint** to give QUIC up to 100 ms
to connect first when a DNS HTTPS record advertises h3. This extra query
goes directly to configured DNS servers and may bypass split DNS or VPN policy.
In the config file, **crpc.http3-dns-hint** overrides **network.http3-dns-hint**.
**SWYS_NETWORK_HTTP3_DNS_HINT** takes precedence over both file settings.
Set **SWYS_CRPC_HTTP3_DNS_HINT=false** to opt out for Connect RPC.
Pass **--http3-dns-hint=false** to suppress the lookup once.

For **--http 3** or **--http fullauto**, the first QUIC datagram carries
1200 bytes of UDP payload by default to fit more network paths. Use
**--quic-initial-packet-size 1252** to test a larger starting size (1200–1452
bytes) for both reflection and calls. Allow space for UDP and IP headers.
A large override can prevent the handshake. Path MTU discovery can increase
the size later. **crpc.quic-initial-packet-size** overrides the shared
**network.quic-initial-packet-size** setting for Connect RPC. The flag
requires direct HTTPS. Cleartext and proxied routes ignore the settings.

## Work with files and pipelines

The last example requires jq.

```sh
printf '%s' '{"sentence":"hello"}' > request.json
swys crpc demo.connectrpc.com/connectrpc.eliza.v1.ElizaService/Say -i request.json -o response.json
printf '%s' '{"sentence":"hello"}' | swys crpc demo.connectrpc.com/connectrpc.eliza.v1.ElizaService/Say
swys crpc demo.connectrpc.com/connectrpc.eliza.v1.ElizaService/Say -d '{"sentence":"hello"}' | jq -r .sentence
```

-d/--data takes one JSON value. Otherwise the command reads piped stdin, or
uses {} when no input is available. -i/--input - explicitly reads stdin,
including a terminal; --stdin never sends {} without reading stdin. Empty
explicit data or files are invalid JSON. --input-encoding decodes request
bytes; -e/--encoding independently encodes the JSON response.

## Stream messages

Use --stream server for one request and many responses, --stream client for
many requests and one response, or --stream bidi for both. Without --stream,
the command makes a unary call. Eliza's Introduce method streams several
responses, and Converse answers each message of a bidirectional stream:

```sh
swys crpc demo.connectrpc.com/connectrpc.eliza.v1.ElizaService/Introduce --stream server -d '{"name":"Ada"}'
printf '%s\n' '{"sentence":"hello"}' '{"sentence":"I feel fine"}' > requests.jsonl
swys crpc demo.connectrpc.com/connectrpc.eliza.v1.ElizaService/Converse --stream bidi -i requests.jsonl | jq --unbuffered -r .sentence
```

The demo has no client-streaming method. With a local service offering one
and an events.jsonl file:

```sh
swys crpc http://localhost:8080/example.v1.Events/Upload --stream client -i events.jsonl -o summary.json
```

Multiple-message input and output use JSON Lines: one complete JSON value per
line. Blank input lines are ignored, CRLF is accepted, and the last message
need not end with a newline. -d supplies exactly one message even when its
JSON spans lines. An empty client or bidi input sends zero messages.

Sending finishes at input EOF while responses continue. The server's
final status ends the call even if input remains open. Responses already
written by a server or bidi stream remain on stdout if a later message or
final status fails; stderr and the exit status report the error. Client streams
write their single response only after successful final status.

## Discover a schema

A bare origin lists services. A literal trailing slash marks a routed base
URL. Choose one boolean flag before or after the positional target.
**--list** lists services or the methods of a service. **--describe** accepts
a symbol, SERVICE/METHOD or /SERVICE/METHOD. Both treat the URL as a base.
**--template** accepts a procedure URL or a separate method. Omit request
flags during discovery.

Keep the URL first and pass the target separately. For example, replace
--list=SERVICE with --list SERVICE after the URL. Without a protoset,
**swys crpc --list SERVICE** treats SERVICE as the URL and attempts reflection.
The old order **--list SERVICE HOST** sends the lookup to SERVICE.

For remote **--list** and **--describe** with --auth-*, --cert or --header,
put an explicit **https://** or **http://** URL first. This also applies to
Tab completion. Sending --auth-* credentials over http:// still requires
--insecure-cleartext-auth or --insecure.

The following commands require a reachable server with Connect reflection.

```sh
swys crpc demo.connectrpc.com
swys crpc demo.connectrpc.com --list connectrpc.eliza.v1.ElizaService
swys crpc demo.connectrpc.com --describe connectrpc.eliza.v1.SayRequest --format json -o request-type.json
```

For a service routed under a path, or with your own descriptor set:

```sh
swys crpc https://api.example.com/rpc/ --list example.v1.EchoService
swys crpc --protoset api.protoset --list example.v1.EchoService
```

--protoset loads a binary FileDescriptorSet, including imports, without
reflection. With a discovery flag and --protoset, a single argument is always
the target. Pass SERVICE/METHOD instead of a procedure URL for an offline
template. With two arguments the first is the URL. Authentication flags
require a URL. Discovery defaults to text.
--format plain uses the same undecorated list/protobuf layout, and --format
json emits a JSON list or protobuf descriptor.
Descriptor and template strings, including templates completed after -d, write
raw C1 and bidirectional formatting controls as \u escapes in both JSON and
protobuf text; decoding yields the original values.

Use --reflect to obtain the selected method's schema before calling it, or
--protoset to use a local schema. Both validate the request's protobuf JSON
shape and infer unary/server/client/bidi cardinality. An explicitly conflicting
--stream is an error; explicit schema failures never fall back to schema-free
invocation. Ordinary calls without these flags still need no schema.

```sh
swys crpc demo.connectrpc.com connectrpc.eliza.v1.ElizaService/Say --reflect -d '{"sentence":"hello"}'
swys crpc http://localhost:8080/example.v1.Events/Watch --protoset api.protoset -d '{"topic":"deployments"}'
```

Reflection uses the Connect protocol, like calls. It queries the standard
reflection service v1,
and retries once with v1alpha when v1 reports Unimplemented in the reflection
reply or the stream status. A symbol lookup fetches the requested symbol and
its imports. Connect-Go servers accept these requests. For gRPC-only servers,
use swys grpc instead.
--reflection-timeout defaults to 10 seconds for the whole lookup, including
stream completion; it is separate from the invocation timeout. Schemas have
independent limits of 16 MiB of descriptors, 1,024 files, and 100 levels of
declared messages, including the top-level message. The file count includes
imports across reflection replies. SwYS checks file counts and nesting before
decoding the descriptors. --max-message-size controls RPC payloads only.

## Build a request from the schema

--template SERVICE/METHOD prints editable protobuf JSON without calling the
method. Reflection supplies the schema:

```sh
swys crpc demo.connectrpc.com connectrpc.eliza.v1.ElizaService/Say --template -o request.json
swys crpc demo.connectrpc.com connectrpc.eliza.v1.ElizaService/Say --reflect -i request.json -o response.json
```

Edit request.json before sending it. With your own descriptor set, build the
template offline:

```sh
swys crpc --protoset api.protoset --template example.v1.EchoService/Echo -o request.json
```

Templates show field defaults, empty lists/maps, and nested objects. They
leave oneof choices unselected and do not invent IDs or other business values.
Recursive references and messages beyond four object levels remain null.
Expansion is bounded to 4,096 fields; a template is a starting point, not a
promise that the service accepts those values. --format jsonl puts the template
on one line for a streaming request file.

With shell completion installed, use the base-URL-plus-method form and press
Tab after the service prefix, then after SERVICE/ to see methods with request,
response, and streaming descriptions. For example, Tab after
swys crpc demo.connectrpc.com connectrpc.eliza.v1.ElizaService/ lists Say,
Introduce, and Converse. Once the method is named, press Tab after -d to insert
its compact template, such as {"sentence":""}, escaped for your shell; this
reflects on demand without --reflect. Press Tab before typing a quote: fish also
completes after an opening quote, but bash and zsh do not. Templates over 2 KiB
are not offered; use --template instead. No template is offered while a TLS or
credential file comes from stdin. --list, --describe, and --template
also complete schema symbols. See swys help completion for shell setup.

Completion uses --protoset when supplied; otherwise it queries reflection with
a hard two-second cap and honors shorter connection/reflection timeouts. It
reuses TLS, header, and address-override flags. Remote completion honors
the HTTP version and initial QUIC packet size from flags or configuration,
so pressing Tab can open a QUIC connection. Completion skips DNS hints even
when requested. It never invokes application methods, reads stdin or FIFOs, or
writes output files. It suggests schema names
or contacts the server only when the command would accept the line with a valid
value in place of the word being completed. Unavailable reflection returns no
suggestions. It does not crawl all service schemas or persist them.

## Authentication and diagnostics

```sh
swys crpc api.example.com/example.v1.EchoService/Echo --auth-bearer-env TOKEN -d '{}' -v
swys crpc api.example.com/example.v1.EchoService/Echo --auth-basic-file credentials.txt -d '{}'
swys crpc api.example.com/example.v1.EchoService/Echo --cert client.pem -k client.key -d '{}'
swys crpc api.example.com/example.v1.EchoService/Echo --resolve api.example.com:443:127.0.0.1 -d '{}'
```

--auth-bearer-file, --auth-bearer-env, and --auth-bearer send the token alone
as Authorization: Bearer; the matching --auth-basic forms take USER:PASSWORD.
Prefer files or variables because literal values appear in process listings
and shell history. These flags own the Authorization header, apply to
reflection and completion, and conflict with an Authorization --header.
Using --auth-* over http:// requires --insecure-cleartext-auth or --insecure.

--insecure-no-verify lets a call proceed when the certificate or hostname
fails verification; -v still reports the result. --insecure enables every
insecure carve-out. --ca requires a nonempty trust bundle path or - for stdin.
Custom CAs replace system roots unless --system-ca is supplied. TLS artifacts
have independent --ca-encoding, --cert-encoding, and --key-encoding flags;
only one payload or artifact can own stdin. --resolve changes the connection
address while preserving the URL's host and TLS identity. Standard HTTP proxy
environment variables apply. SwYS verifies an HTTPS proxy's hostname with system
roots. Service trust overrides and client certificates apply only to the service.

The response JSON goes to stdout. Raw C1 and bidirectional formatting
controls in its strings are written as \u escapes, so the decoded JSON is
unchanged. -v/--verbose writes RPC status, response metadata, and transport
details to stderr separately for reflection and the call. RPC and protocol failures exit nonzero. Request validation
and unary failures preserve existing output files.

A streaming call opens -o when the first response is ready and writes each
response as it arrives. A later failure leaves those responses in the file.
A successful stream with no responses creates an empty file or empties the
existing file.

SwYS checks the destination type before calling the service. When it opens
the output, it also checks that the file differs from the request file before
changing permissions or contents. The server may already have processed the
request when an output error occurs. Check the result before retrying a call
that changes server state.

## Limits and timeouts

Use **swys config set crpc.timeout 30s** to set the invocation timeout
or **SWYS_CRPC_TIMEOUT** to override it. Discovery uses the separate
**crpc.reflection-timeout** for reflection. A configured **crpc.format**
applies only when the selected operation supports it.

-c/--connect-timeout allows 10 seconds for connection and TLS setup.
-t/--timeout bounds the entire RPC after single-request input collection.
For client and bidi streams, it includes pauses between input messages.
During a streaming call on Unix, this deadline or command cancellation also
interrupts a blocked open or write on a named output pipe.

-w/--wait applies only to waiting for the server after sending finishes.
One deadline covers response headers, messages, and final RPC status.
Incoming messages do not restart the timer. Both --timeout and --wait
default to unlimited. A zero duration disables a timeout, and the earliest
applicable deadline wins. Signals can interrupt single-request input collection.

--max-message-size limits each uncompressed JSON message to 16 MiB by default.
Set **rpc.max-message-size** in bytes to share a limit with gRPC or
**crpc.max-message-size** to choose a Connect RPC default.
It does not convert large integers to floating-point values or require a JSON
object: the server determines the request's protobuf JSON shape.

For the complete flag reference:

```sh
swys crpc --help
```

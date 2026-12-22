# Listen for one network exchange

Open a local endpoint, handle one stream connection or UDP request and
response, then exit. TCP is the default. Select UDP with --udp (-u), TLS
with --tls (-T), or experimental QUIC with --quic.

**--style auto|rich|plain** controls verbose diagnostics on stderr. Auto uses restrained styles on supported terminals; plain emits no generated ANSI controls. TCP and UDP events stay compact, and TLS details are grouped. Payload bytes on stdout are unchanged.

Use **swys config set net.listen.connect-timeout 30s** to bound listener setup
independently of outbound connections. A configured **net.listen.wait**
applies to TCP, TLS and QUIC.

## Choose a protocol

- **tcp** accepts one unencrypted byte stream.
- **udp** receives one request datagram and sends one response datagram.
- **tls** accepts one encrypted stream using a required certificate and private key.
- **quic** (experimental) accepts one encrypted stream over UDP and also
  requires a certificate and private key.

## TCP stream

Start the listener in the first terminal:

```sh
printf 'hello from server\n' | swys net listen localhost:9000
```

Connect from the second terminal:

```sh
printf 'hello from client\n' | swys net connect localhost:9000
```

Input EOF half-closes sending by default, and response draining is unlimited. Peer EOF waits for unfinished local input by default. --duplex=false exits on peer EOF and may discard unsent input. --recv-only (-r) leaves the write half open and drains the peer without reading stdin or sending a response.

A positive --wait (-w) limits TCP and TLS draining after input EOF. With --recv-only, the limit starts when the stream is ready to receive. Expiry closes the connection and returns an error with received output preserved. Zero waits until peer EOF. Omit the host to listen on all available local IPv4 and IPv6 addresses, or bind to a specific interface to limit exposure.

## UDP datagram

Start the listener in the first terminal:

```sh
printf 'ready' | swys net listen --udp localhost:9000
```

Then send a request from the second terminal:

```sh
printf 'hello' | swys net connect --udp localhost:9000
```

SwYS writes the first received request datagram, then reads all decoded input as one response datagram to that peer, including an empty response. Input must reach EOF before sending. --connect-timeout bounds bind resolution and waiting for the first datagram; zero waits indefinitely. UDP listen does not accept --wait, --close-write, --duplex, or --recv-only.

When listening on all addresses, SwYS replies to a unicast request from the local address the peer contacted on Linux, macOS, FreeBSD, and Windows. Broadcast and multicast requests receive a reply from a local unicast address.

On Windows, use a loopback address assigned to the loopback interface. Windows can deliver a request to an unassigned address in 127.0.0.0/8 and reject that address as the reply source.

## TLS stream

In a fresh local directory, create a server certificate and matching private key for localhost. These are disposable local test credentials; no trust store is modified.

```sh
swys cert keygen -o server-key.pem
swys cert create --key server-key.pem --dns localhost -o server-cert.pem
```

Start the listener in the first terminal:

```sh
printf 'ready\n' | swys net listen --tls localhost:9443 --cert server-cert.pem --key server-key.pem
```

Connect from the second terminal, trusting the test certificate explicitly:

```sh
printf 'hello\n' | swys net connect --tls localhost:9443 --ca server-cert.pem
```

TLS listener mode requires --cert and --key. Supplying --ca requires a verified client certificate. Pass a nonempty CA bundle path or - for stdin. Add --system-ca to trust system roots alongside that bundle. --alpn advertises application protocols without transforming payload bytes. TLS uses the TCP stream lifecycle and may use --recv-only. Listener setup waits indefinitely by default; a positive --connect-timeout (-c) bounds bind, accept, and handshake setup.

SwYS loads and validates local TLS CA and identity files before opening the output destination or reading payload bytes. Local credential failures leave an existing output file unchanged. Later network, handshake, or stream failures may leave partial output.

## QUIC stream (experimental)

Use the localhost certificate and key from the TLS example above. In the
first terminal, start a listener that prints the received bytes without
reading stdin.

```sh
swys net listen --quic localhost:9443 --recv-only --cert server-cert.pem --key server-key.pem
```

From a second terminal in the same directory, trust that certificate and
send a message.

```sh
printf 'hello over QUIC\n' | swys net connect --quic localhost:9443 --ca server-cert.pem
```

The listener prints the message. Omit **--recv-only** to send data back on
the same stream. As with TLS, **--ca** requires a verified client certificate.
Both ends negotiate **swys-raw/1** by default. Set **--alpn** explicitly to
agree on another name. QUIC ignores **net.listen.alpn** and adds no framing
to your bytes.

As an experimental feature, **--quic** may change incompatibly in any
release. Certificate verification and output protections match TLS.

Unlike **--tls**, **--quic** keeps listening after a failed handshake. Use
**--verbose** to see TLS alerts such as an ALPN mismatch or a missing client
certificate. The listener waits for a bidirectional stream, so a connection
discarded during an address race does not claim the exchange. The stream
becomes visible when the client sends bytes or reaches input EOF.
**--connect-timeout** covers setup through that point.

The listener ends its response only after it reads the client's EOF and
finishes any local input. It then waits for the client to close the
connection cleanly. A positive **--wait** limits both draining and waiting
for that close. The timer starts at local input EOF, or when the stream opens
with **--recv-only**. If the client's final close packet gets lost, the
listener can time out even after all bytes arrived. A clean close does not
guarantee that the peer saved the data to disk. QUIC does not accept
--duplex or --close-write.

## Decode credentials separately from payload

--ca-encoding, --cert-encoding, and --key-encoding independently decode outer
TLS source bytes and default to raw. --input-encoding decodes outgoing
payload bytes. --encoding encodes received output. Explicit companion flags
require their corresponding source and either --tls or --quic.

An exact - selects original stdin for one credential; ./- names a file. Listeners normally own stdin for outgoing payload, including with --duplex=false. --input with a file or --recv-only releases it for one credential. Multiple stdin owners fail before reads or binding.

With a certificate for localhost and its matching Base64-encoded private key, receive one TLS stream without sending payload:

```sh
swys net listen --tls localhost:9443 --recv-only \
  --cert server-cert.pem --key - --key-encoding base64 < server-key.pem.b64
```

## Next steps

```sh
swys help cert create
swys help net connect
swys net listen --help
```

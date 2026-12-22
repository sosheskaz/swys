# Exchange raw bytes

Use the network family when you want to send or receive application bytes yourself. For an HTTP request, start with the HTTP command. To inspect a TLS server's certificates, use certificate connect.

## Choose an operation

Run swys net for the operation reference.

- **connect** contacts a remote endpoint and exchanges bytes.
- **listen** accepts one connection, or one UDP request and response.

TCP is the default. TLS and experimental **--quic** encrypt the stream and
verify the server by default. UDP sends and receives one datagram in each
direction. For a QUIC transfer between two terminals, see **swys help net listen**.

## Try a local TCP exchange in two terminals

First terminal:

```sh
printf 'hello from server\n' | swys net listen localhost:9000
```

Second terminal:

```sh
printf 'hello from client\n' | swys net connect localhost:9000
```

Input EOF half-closes each outgoing stream by default, and each command drains its peer until EOF. Sending and receiving are independent by default, so peer EOF does not discard unfinished local input. Explicit --duplex=false restores early exit on peer EOF and can discard outgoing data that has not yet been sent. Use --close-write=false when input EOF must leave the outgoing side open.

## Encrypt an exchange between two machines

On the sending machine, create a key in a fresh local directory:

```sh
swys aes keygen -o aes.key
```

Securely copy the same aes.key to the receiving machine before continuing. Keep this key private; generating a different key on the receiver will not decrypt the message. SwYS must be installed on both machines, and TCP port 4444 on the receiver must be reachable from the sender.

On the receiving machine, start the receive-only listener and decrypt its output. This binds all available local IPv4 and IPv6 addresses; specify a local interface address to limit the bind:

```sh
swys net listen :4444 -r | swys aes decrypt -k aes.key
```

Then, on the sending machine, encrypt the message and connect to the receiver. Replace receiver.example with the receiving machine's reachable hostname or IP address:

```sh
printf 'hello, world\n' | swys aes encrypt -k aes.key | swys net connect receiver.example:4444
```

The receiving machine prints hello, world and both pipelines exit after the exchange.

## Next steps

```sh
swys help net connect
swys help net listen
swys net --help
```

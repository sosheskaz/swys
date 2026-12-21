package http_test

import (
	"context"
	"errors"
	"net"
	"net/http"
	"os"
	"os/exec"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/net/dns/dnsmessage"
)

func TestHTTPResolverDialsStayOutOfTrace(t *testing.T) {
	t.Parallel()

	// Keep the Go resolver and proxy settings local to this client.
	if os.Getenv("SWYS_TEST_HTTP_DNS") == "" {
		child := exec.CommandContext(t.Context(), os.Args[0], "-test.run=^"+t.Name()+"$")
		child.Env = append(os.Environ(), "SWYS_TEST_HTTP_DNS=1", "NO_PROXY=*", "no_proxy=*")
		output, err := child.CombinedOutput()
		require.NoError(t, err, "client: %s", output)
		return
	}

	dns := startHTTPTestDNS(t)
	net.DefaultResolver = &net.Resolver{
		PreferGo: true,
		Dial: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "udp", dns)
		},
	}
	address, identity := startHTTP3Server(t, func(w http.ResponseWriter, r *http.Request) {
		writeHTTPTestString(t, w, r.Proto)
	})
	_, port, err := net.SplitHostPort(address)
	require.NoError(t, err)
	// The absolute single-label name avoids search suffixes and extra hint queries.
	host := net.JoinHostPort("swys-trace-test.", port)
	for _, mode := range []string{"3", "fullauto"} {
		body, trace, err := executeRootStreams(t, "http", host, "--http", mode,
			"--ca", identity.caCert, "--servername", "localhost", "--trace", "--timeout", "5s")
		require.NoError(t, err, "mode %s, trace: %s", mode, trace)
		assert.Equal(t, "HTTP/3.0", body)
		assert.Regexp(t, `(?m)^\s*dns\s+\S+`, trace)
		assert.NotContains(t, trace, dns, "mode %s", mode)
		assert.Regexp(t, `(?m)^\s*attempt\s+udp .*selected$`, trace)
		assert.Equal(t, 1, strings.Count(trace, "udp "+address+","), "trace: %s", trace)
	}
}

// Answer A queries with loopback and return an empty answer for AAAA.
func startHTTPTestDNS(t *testing.T) string {
	t.Helper()
	socket, err := (&net.ListenConfig{}).ListenPacket(t.Context(), "udp4", "127.0.0.1:0")
	require.NoError(t, err)
	done := make(chan struct{})
	t.Cleanup(func() {
		assert.NoError(t, socket.Close())
		<-done
	})
	go func() {
		defer close(done)
		var packet [1500]byte
		for {
			n, peer, err := socket.ReadFrom(packet[:])
			if errors.Is(err, net.ErrClosed) {
				return
			}
			var msg dnsmessage.Message
			if !assert.NoError(t, err) || !assert.NoError(t, msg.Unpack(packet[:n])) || !assert.Len(t, msg.Questions, 1) {
				return
			}
			msg.Response, msg.RecursionAvailable = true, true
			q := msg.Questions[0]
			if q.Type == dnsmessage.TypeA {
				msg.Answers = []dnsmessage.Resource{{
					Header: dnsmessage.ResourceHeader{Name: q.Name, Class: q.Class, Type: q.Type},
					Body:   &dnsmessage.AResource{A: [4]byte{127, 0, 0, 1}},
				}}
			}
			reply, err := msg.Pack()
			if !assert.NoError(t, err) {
				return
			}
			if _, err := socket.WriteTo(reply, peer); !assert.NoError(t, err) {
				return
			}
		}
	}()
	return socket.LocalAddr().String()
}

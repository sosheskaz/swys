package dnsquery

import (
	"encoding/binary"
	"net/netip"
	"testing"

	externalDNS "codeberg.org/miekg/dns"
	"codeberg.org/miekg/dns/rdata"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/net/dns/dnsmessage"
)

// codeberg.org/miekg/dns has changed the Msg.Data layout within v0.x. This canary
// names that cause directly; if it fails, update packWire, unpackWire and dataWire
// together, then rely on the transport and fixture tests to confirm the rest.
func TestLibraryMsgDataHoldsLengthPrefixedMessage(t *testing.T) {
	t.Parallel()

	query := externalDNS.NewMsg("golden.example.", externalDNS.TypeA)
	query.ID = 0x1234
	require.NoError(t, query.Pack())
	require.GreaterOrEqual(t, len(query.Data), externalDNS.MsgPrefixSize)
	assert.Equal(t, len(query.Data)-externalDNS.MsgPrefixSize, int(binary.BigEndian.Uint16(query.Data)),
		"Msg.Data no longer starts with the message length")
	assertGoldenQuery(t, query.Data[externalDNS.MsgPrefixSize:])
}

func TestWireHelpersExchangeBareMessages(t *testing.T) {
	t.Parallel()

	t.Run("pack", func(t *testing.T) {
		t.Parallel()
		query := externalDNS.NewMsg("golden.example.", externalDNS.TypeA)
		query.ID = 0x1234
		wire, err := packWire(query, "golden query")
		require.NoError(t, err)
		assertGoldenQuery(t, wire)
	})
	t.Run("unpack", func(t *testing.T) {
		t.Parallel()
		message, err := unpackWire(goldenAnswer(t), "golden answer")
		require.NoError(t, err)
		assert.Equal(t, uint16(0x1234), message.ID)
		assert.True(t, message.Response)
		require.Len(t, message.Question, 1)
		assert.Equal(t, "golden.example.", message.Question[0].Header().Name)
		assert.Equal(t, externalDNS.TypeA, externalDNS.RRToType(message.Question[0]))
		require.Len(t, message.Answer, 1)
		assert.Equal(t, &externalDNS.A{
			Hdr: externalDNS.Header{Name: "golden.example.", Class: externalDNS.ClassINET, TTL: 30},
			A:   rdata.A{Addr: netip.MustParseAddr("192.0.2.7")},
		}, message.Answer[0])
		wire, ok := dataWire(message.Data)
		require.True(t, ok, "unpacked Data must keep a consistent prefix for question validation")
		assert.Equal(t, goldenAnswer(t), wire)
	})
	t.Run("unpack rejects oversized", func(t *testing.T) {
		t.Parallel()
		_, err := unpackWire(make([]byte, externalDNS.MaxMsgSize+1), "oversized response")
		require.ErrorIs(t, err, ErrResponseMismatch)
	})
}

func TestDataWireRejectsInconsistentLengthPrefix(t *testing.T) {
	t.Parallel()

	for _, test := range []struct {
		name string
		data []byte
		ok   bool
	}{
		{name: "empty", data: []byte{}},
		{name: "partial prefix", data: []byte{0}},
		{name: "prefix only", data: []byte{0, 0}, ok: true},
		{name: "consistent", data: []byte{0, 2, 0xab, 0xcd}, ok: true},
		{name: "longer than prefix", data: []byte{0, 1, 0xab, 0xcd}},
		{name: "shorter than prefix", data: []byte{0, 3, 0xab, 0xcd}},
		{name: "bare message", data: goldenAnswer(t)},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			wire, ok := dataWire(test.data)
			assert.Equal(t, test.ok, ok)
			if test.ok {
				assert.Equal(t, test.data[externalDNS.MsgPrefixSize:], wire)
			}
		})
	}
}

func assertGoldenQuery(t *testing.T, wire []byte) {
	t.Helper()
	var parser dnsmessage.Parser
	header, err := parser.Start(wire)
	require.NoError(t, err, "bare query must parse independently of the client library")
	assert.Equal(t, uint16(0x1234), header.ID)
	assert.False(t, header.Response)
	question, err := parser.Question()
	require.NoError(t, err)
	assert.Equal(t, "golden.example.", question.Name.String())
	assert.Equal(t, dnsmessage.TypeA, question.Type)
	assert.Equal(t, dnsmessage.ClassINET, question.Class)
}

// goldenAnswer is encoded without the client library so it cannot share a
// layout assumption with the code under test.
func goldenAnswer(t *testing.T) []byte {
	t.Helper()
	name := dnsmessage.MustNewName("golden.example.")
	builder := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: 0x1234, Response: true, RecursionDesired: true})
	require.NoError(t, builder.StartQuestions())
	require.NoError(t, builder.Question(dnsmessage.Question{Name: name, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET}))
	require.NoError(t, builder.StartAnswers())
	require.NoError(t, builder.AResource(
		dnsmessage.ResourceHeader{Name: name, Class: dnsmessage.ClassINET, TTL: 30},
		dnsmessage.AResource{A: [4]byte{192, 0, 2, 7}},
	))
	wire, err := builder.Finish()
	require.NoError(t, err)
	return wire
}

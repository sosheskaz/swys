package dnsquery

import (
	"context"
	"fmt"
	"slices"

	externalDNS "codeberg.org/miekg/dns"
	"codeberg.org/miekg/dns/dnsutil"
	"codeberg.org/miekg/dns/svcb"
	"codeberg.org/miekg/dns/svcb/svcbutil"

	"github.com/sosheskaz/swys/internal/httpclient"
)

// HTTP3Hint returns an optional lookup for the HTTPS transport's origin.
// The caller's payload, including any DNS question in it, is never consulted.
func HTTP3Hint(enabled bool, deps Dependencies) httpclient.HintLookup {
	if !enabled {
		return nil
	}
	return func(ctx context.Context, host string, port uint16) (bool, error) {
		return AdvertisesHTTP3(ctx, host, port, deps)
	}
}

// AdvertisesHTTP3 reports whether a DNS HTTPS record advertises h3 at the
// original host and port. This is a timing hint only. It never follows aliases,
// substitutes addresses, or authorizes a different connection endpoint.
func AdvertisesHTTP3(ctx context.Context, host string, port uint16, deps Dependencies) (bool, error) {
	if host == "" || port == 0 {
		return false, ErrInvalidRequest
	}
	host = dnsutil.Fqdn(host)
	name := host
	if port != 443 {
		name = fmt.Sprintf("_%d._https.%s", port, host)
	}
	request := Request{Resolver: ResolverDirect, Lookup: host, Name: name, Type: externalDNS.TypeHTTPS}
	reply, err := queryDirect(ctx, &request, deps)
	if err != nil {
		return false, err
	}
	if reply.message.Truncated || reply.message.Rcode != externalDNS.RcodeSuccess {
		return false, nil
	}
	var advertised bool
	for _, answer := range reply.message.Answer {
		rr, ok := answer.(*externalDNS.HTTPS)
		if !ok || rr.Hdr.Class != externalDNS.ClassINET || !externalDNS.EqualName(rr.Hdr.Name, name) {
			continue
		}
		if rr.Priority == 0 {
			// AliasMode takes precedence over ServiceMode in a mixed set.
			return false, nil
		}
		if rr.Target == "." || externalDNS.EqualName(rr.Target, host) {
			advertised = advertised || supportsHTTP3(rr.Value, port)
		}
	}
	return advertised, nil
}

func supportsHTTP3(params []svcb.Pair, port uint16) bool {
	var mandatory []uint16
	var h3 bool
	var prev uint16
	for i, param := range params {
		key := svcbutil.PairToKey(param)
		if i > 0 && key <= prev {
			return false
		}
		prev = key
		switch p := param.(type) {
		case *svcb.MANDATORY:
			mandatory = p.Key
			if len(mandatory) == 0 {
				return false
			}
		case *svcb.ALPN:
			h3 = slices.Contains(p.Alpn, "h3") && !slices.Contains(p.Alpn, "")
		case *svcb.PORT:
			if p.Port != port {
				return false
			}
		}
	}
	return h3 && mandatorySupported(mandatory, params)
}

// For a same-endpoint hint, only alpn, no-default-alpn and port are understood.
func mandatorySupported(keys []uint16, params []svcb.Pair) bool {
	var prev uint16
	for _, key := range keys {
		present := slices.ContainsFunc(params, func(p svcb.Pair) bool { return svcbutil.PairToKey(p) == key })
		if key <= prev || key > svcb.KeyPort || !present {
			return false
		}
		prev = key
	}
	return true
}

//go:build !windows

package net_test

import (
	"net"
	"runtime"
	"testing"

	"github.com/stretchr/testify/require"
)

func wildcardUDPTestAddresses(t *testing.T) (net.IP, net.IP) {
	t.Helper()
	source := net.IPv4(127, 0, 0, 1)
	switch runtime.GOOS {
	case "linux":
		return source, net.IPv4(127, 0, 0, 2)
	case "darwin", "freebsd":
		// BSDs ordinarily assign only 127.0.0.1 to loopback.
		addresses, err := net.InterfaceAddrs()
		require.NoError(t, err)
		for _, address := range addresses {
			if ip, ok := address.(*net.IPNet); ok && ip.IP.To4() != nil && ip.IP.IsGlobalUnicast() {
				return source, ip.IP
			}
		}
		t.Skip("requires a second local IPv4 address")
	default:
		t.Skip("UDP reply source selection is unavailable on this platform")
	}
	return nil, nil
}

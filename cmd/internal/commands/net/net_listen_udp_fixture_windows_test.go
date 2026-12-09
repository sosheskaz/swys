package net_test

import (
	"errors"
	"net"
	"os"
	"testing"
	"time"
	"unsafe"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/windows"
)

func wildcardUDPTestAddresses(t *testing.T) (net.IP, net.IP) {
	t.Helper()
	primary := [4]byte{127, 0, 0, 1}
	alias := [4]byte{127, 0, 0, 2}
	provision := os.Getenv("SWYS_TEST_WINDOWS_UDP_ASSIGNED_LOOPBACK") == "1"
	var iface windows.MibIfRow2
	require.NoError(t, windows.GetBestInterfaceEx(&windows.SockaddrInet4{Addr: primary}, &iface.InterfaceIndex))
	require.NoError(t, windows.GetIfEntry2Ex(windows.MibIfEntryNormalWithoutStatistics, &iface))
	require.EqualValues(t, windows.IF_TYPE_SOFTWARE_LOOPBACK, iface.Type, "interface for 127.0.0.1")
	require.NotZero(t, iface.InterfaceLuid)

	var table *windows.MibUnicastIpAddressTable
	require.NoError(t, windows.GetUnicastIpAddressTable(windows.AF_INET, &table))
	defer windows.FreeMibTable(unsafe.Pointer(table))
	var source, destination net.IP
	for _, row := range unsafe.Slice(&table.Table[0], table.NumEntries) {
		// The AF_INET table contains SOCKADDR_IN in each SOCKADDR_INET union.
		ip := (*windows.RawSockaddrInet4)(unsafe.Pointer(&row.Address)).Addr
		if ip == primary || (provision && ip == alias) {
			require.Equal(t, iface.InterfaceLuid, row.InterfaceLuid, "%s must belong to the software loopback", net.IP(ip[:]))
			require.EqualValues(t, windows.IpDadStatePreferred, row.DadState, "%s must be Preferred", net.IP(ip[:]))
		}
		if row.InterfaceLuid != iface.InterfaceLuid || row.DadState != windows.IpDadStatePreferred {
			continue
		}
		if ip == primary {
			require.Nil(t, source, "duplicate primary loopback address")
			source = ip[:]
		} else if ip == alias || (!provision && ip[0] == 127 && destination == nil) {
			if provision {
				require.Nil(t, destination, "duplicate assigned 127.0.0.2")
			}
			destination = ip[:]
		}
	}
	require.NotNil(t, source, "127.0.0.1 must be assigned to the software loopback")
	if destination != nil {
		t.Logf("Using assigned %s and %s on loopback interface %d", source, destination, iface.InterfaceIndex)
		return source, destination
	}
	if !provision {
		t.Skip("requires two assigned IPv4 addresses on the software loopback interface")
	}

	// The native IP Helper API creates a transient address without configuring DHCP.
	// https://learn.microsoft.com/windows/win32/api/netioapi/nf-netioapi-createunicastipaddressentry
	dll := windows.NewLazySystemDLL("iphlpapi.dll")
	var entry windows.MibUnicastIpAddressRow
	call := func(name string) uintptr {
		// Initialize returns void. Create and delete return NETIO_STATUS directly.
		status, _, _ := dll.NewProc(name).Call(uintptr(unsafe.Pointer(&entry))) //nolint:errcheck // These APIs do not use GetLastError.
		return status
	}
	call("InitializeUnicastIpAddressEntry")
	entry.InterfaceLuid = iface.InterfaceLuid
	*(*windows.RawSockaddrInet4)(unsafe.Pointer(&entry.Address)) = windows.RawSockaddrInet4{Family: windows.AF_INET, Addr: alias}
	entry.OnLinkPrefixLength = 32
	entry.SkipAsSource = 1
	status := call("CreateUnicastIpAddressEntry")
	require.Zero(t, status, "CreateUnicastIpAddressEntry: %v", windows.Errno(status))
	var createdAt windows.Filetime
	t.Cleanup(func() {
		current := entry
		err := windows.GetUnicastIpAddressEntry(&current)
		if errors.Is(err, windows.ERROR_NOT_FOUND) {
			t.Log("127.0.0.2 is already absent from the software loopback")
			return
		}
		require.NoError(t, err)
		if createdAt != (windows.Filetime{}) {
			require.Equal(t, createdAt, current.CreationTimeStamp, "refusing to remove a replacement address")
		} else {
			require.Equal(t, entry.OnLinkPrefixLength, current.OnLinkPrefixLength)
			require.Equal(t, entry.SkipAsSource, current.SkipAsSource)
		}
		deleteStatus := call("DeleteUnicastIpAddressEntry")
		assert.Zero(t, deleteStatus, "DeleteUnicastIpAddressEntry: %v", windows.Errno(deleteStatus))
		if assert.ErrorIs(t, windows.GetUnicastIpAddressEntry(&current), windows.ERROR_NOT_FOUND, "verify address removal") {
			t.Log("Verified removal of 127.0.0.2 from the software loopback")
		}
	})
	deadline := time.Now().Add(10 * time.Second)
	for {
		current := entry
		require.NoError(t, windows.GetUnicastIpAddressEntry(&current))
		if createdAt == (windows.Filetime{}) {
			createdAt = current.CreationTimeStamp
		}
		if current.DadState == windows.IpDadStatePreferred {
			require.Equal(t, entry.OnLinkPrefixLength, current.OnLinkPrefixLength)
			require.Equal(t, entry.SkipAsSource, current.SkipAsSource)
			t.Logf("Assigned Preferred 127.0.0.2/32 on loopback interface %d", iface.InterfaceIndex)
			return source, alias[:]
		}
		require.EqualValues(t, windows.IpDadStateTentative, current.DadState, "address failed duplicate address detection")
		require.True(t, time.Now().Before(deadline), "127.0.0.2/32 did not become Preferred")
		time.Sleep(250 * time.Millisecond)
	}
}

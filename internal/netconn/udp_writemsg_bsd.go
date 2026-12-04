//go:build darwin || freebsd

package netconn

import (
	"encoding/binary"
	"errors"
	"fmt"
	"math"
	"net"
	"os"
	"strconv"
	"unsafe"

	"golang.org/x/sys/unix"
)

func writeUDPReply(connection *net.UDPConn, payload []byte, peer UDPReplyAddr) (int, error) {
	if len(payload) > 0 {
		n, _, err := connection.WriteMsgUDP(payload, peer.control, peer.Remote)
		if err != nil {
			return n, fmt.Errorf("write addressed UDP reply: %w", err)
		}
		return n, nil
	}
	// On BSD, WriteMsgUDP and unix.SendmsgN insert a payload byte when
	// sending ancillary data alone. Keep the datagram's iovec empty.
	raw, err := connection.SyscallConn()
	if err != nil {
		return 0, fmt.Errorf("access UDP socket: %w", err)
	}
	msg := unix.Msghdr{Iov: &unix.Iovec{}, Iovlen: 1}
	if err := setUDPReplyDestination(&msg, peer.Remote); err != nil {
		return 0, err
	}
	msg.Control = unsafe.SliceData(peer.control)
	msg.SetControllen(len(peer.control))
	var sendErr error
	pollErr := raw.Write(func(fd uintptr) bool {
		for {
			_, _, errno := unix.Syscall(udpSendmsgTrap, fd, uintptr(unsafe.Pointer(&msg)), 0)
			if errno == unix.EINTR {
				continue
			}
			if errno == unix.EAGAIN {
				return false
			}
			if errno != 0 {
				sendErr = os.NewSyscallError("sendmsg", errno)
			}
			return true
		}
	})
	return 0, errors.Join(pollErr, sendErr)
}

func setUDPReplyDestination(msg *unix.Msghdr, remote *net.UDPAddr) error {
	peer := remote.AddrPort()
	var port [2]byte
	binary.BigEndian.PutUint16(port[:], peer.Port())
	networkPort := binary.NativeEndian.Uint16(port[:])
	// ReadMsgUDP retains IPv4-mapped addresses on dual-stack sockets.
	if peer.Addr().Is4() {
		address := &unix.RawSockaddrInet4{
			Len: unix.SizeofSockaddrInet4, Family: unix.AF_INET, Port: networkPort, Addr: peer.Addr().As4(),
		}
		msg.Name = (*byte)(unsafe.Pointer(address))
		msg.Namelen = unix.SizeofSockaddrInet4
		return nil
	}
	address := &unix.RawSockaddrInet6{
		Len: unix.SizeofSockaddrInet6, Family: unix.AF_INET6, Port: networkPort, Addr: peer.Addr().As16(),
	}
	msg.Name = (*byte)(unsafe.Pointer(address))
	msg.Namelen = unix.SizeofSockaddrInet6
	if remote.Zone == "" {
		return nil
	}
	if index, err := strconv.ParseUint(remote.Zone, 10, 32); err == nil {
		address.Scope_id = uint32(index)
		return nil
	}
	iface, err := net.InterfaceByName(remote.Zone)
	if err != nil {
		return fmt.Errorf("resolve UDP peer interface: %w", err)
	}
	if iface.Index <= 0 || int64(iface.Index) > math.MaxUint32 {
		return fmt.Errorf("UDP peer interface index %d: %w", iface.Index, unix.EINVAL)
	}
	address.Scope_id = uint32(iface.Index)
	return nil
}

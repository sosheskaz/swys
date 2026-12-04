//go:build !darwin && !freebsd

package netconn

import (
	"fmt"
	"net"
	"runtime"
)

func writeUDPReply(connection *net.UDPConn, payload []byte, peer UDPReplyAddr) (int, error) {
	n, _, err := connection.WriteMsgUDP(payload, peer.control, peer.Remote)
	if err != nil {
		return n, fmt.Errorf("write addressed UDP reply: %w", err)
	}
	// Go 1.27.4 passes no byte-count pointer to WSASendMsg. When Winsock
	// completes synchronously, WriteMsgUDP can report zero for an accepted
	// datagram. UDP submits the entire message atomically.
	if runtime.GOOS == "windows" && n == 0 {
		return len(payload), nil
	}
	return n, nil
}

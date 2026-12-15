//go:build !darwin && !freebsd && !windows

package netconn

import (
	"fmt"
	"net"
)

func writeUDPReply(connection *net.UDPConn, payload []byte, peer UDPReplyAddr) (int, error) {
	n, _, err := connection.WriteMsgUDP(payload, peer.control, peer.Remote)
	if err != nil {
		return n, fmt.Errorf("write addressed UDP reply: %w", err)
	}
	return n, nil
}

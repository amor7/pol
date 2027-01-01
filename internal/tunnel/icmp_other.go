//go:build !linux

package tunnel

import (
	"context"
	"errors"
	"log/slog"
	"net"
)

var errICMPLinux = errors.New("icmp runs on Linux only")

// ICMPSupported says whether icmp can run here.
func ICMPSupported() error { return errICMPLinux }

// ListenICMP listens for icmp mode; Linux only.
func ListenICMP(string, string) (net.PacketConn, error) { return nil, errICMPLinux }

// NewICMPClient is the icmp mode's relay side; Linux only.
func NewICMPClient(_, secret string, log *slog.Logger) *KCPClient {
	return newKCPClient("icmp", secret, ProfileICMP, log, func(context.Context) (net.PacketConn, net.Addr, error) {
		return nil, nil, errICMPLinux
	})
}

package tunnel

import (
	"context"
	"encoding/binary"
	"log/slog"
	"math/rand/v2"
	"net"
	"slices"
	"strings"
	"time"
)

// The frag mode: tls mode whose first message, the ClientHello, goes out in
// pieces. Filters that cut connections by the website they name read that
// name from the ClientHello; here it is cut in the middle of the name, into
// several TLS records, each in a TCP segment of its own with a pause
// between them. A filter that looks at single packets, or does not put
// records back together, finds no name. Any TLS server does put them
// together, so the server needs nothing new.

const (
	fragPieceMin = 40
	fragPieceMax = 400
	fragPauseMax = 12 * time.Millisecond
)

// fragConn cuts up the first write on a connection if it is a ClientHello.
type fragConn struct {
	net.Conn
	sent bool
}

func (f *fragConn) Write(p []byte) (int, error) {
	if f.sent {
		return f.Conn.Write(p)
	}
	f.sent = true
	recs := fragHello(p)
	if recs == nil {
		return f.Conn.Write(p)
	}
	for i, r := range recs {
		if i > 0 {
			time.Sleep(2*time.Millisecond + rand.N(fragPauseMax-2*time.Millisecond))
		}
		if _, err := f.Conn.Write(r); err != nil {
			return 0, err
		}
	}
	return len(p), nil
}

func (f *fragConn) CloseWrite() error { return closeWrite(f.Conn) }

// fragHello cuts the ClientHello record at the start of p into several
// records, one cut inside the server name; what follows the record comes
// last, unchanged. It is nil if p is not one.
func fragHello(p []byte) [][]byte {
	if len(p) < 9 || p[0] != recHandsh || p[5] != 1 {
		return nil
	}
	n := 5 + int(binary.BigEndian.Uint16(p[3:]))
	if n > len(p) {
		return nil
	}
	body := p[5:n]
	// The first piece is small, so even the hello's start is not whole.
	cuts := []int{len(body)}
	for i := 1 + rand.IntN(fragPieceMin); i < len(body); i += fragPieceMin + rand.IntN(fragPieceMax-fragPieceMin) {
		cuts = append(cuts, i)
	}
	if name := helloSNI(p[:n]); len(name) > 1 {
		if at := indexFold(body, name); at >= 0 {
			cuts = append(cuts, at+len(name)/3+max(1, rand.IntN(len(name)/3+1))) // about its middle
		}
	}
	slices.Sort(cuts)
	cuts = slices.Compact(cuts)
	var out [][]byte
	from := 0
	for _, c := range cuts {
		rec := append([]byte{p[0], p[1], p[2], 0, 0}, body[from:c]...)
		binary.BigEndian.PutUint16(rec[3:], uint16(c-from))
		out = append(out, rec)
		from = c
	}
	if n < len(p) {
		out = append(out, p[n:])
	}
	return out
}

// indexFold finds name in b whatever its case, or returns -1.
func indexFold(b []byte, name string) int {
	for i := 0; i+len(name) <= len(b); i++ {
		if strings.EqualFold(string(b[i:i+len(name)]), name) {
			return i
		}
	}
	return -1
}

// NewFragClient is the frag mode: a TLS connection per stream, as in tls.
func NewFragClient(server, fingerprint, secret, sni string, warm int, log *slog.Logger) *LineDialer {
	name := PickSNI(sni, secret, "")
	return newLineDialer("frag", secret, warm, log, func(ctx context.Context) (net.Conn, error) {
		c, err := chromeDialVia(ctx, server, name, fingerprint, nil, func(c net.Conn) net.Conn { return &fragConn{Conn: c} })
		if err != nil {
			return nil, err
		}
		return c, nil
	})
}

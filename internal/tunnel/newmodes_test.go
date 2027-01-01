package tunnel

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/binary"
	"io"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/amor7/pol/internal/certs"
)

// The pieces of a cut-up ClientHello are whole TLS records, none shows the
// server name, and together they are the original.
func TestFragHidesTheName(t *testing.T) {
	addr, hello := helloCatcher(t)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	_, _ = chromeDial(ctx, addr, "www.Example.org", "", nil)
	p := <-hello
	for range 20000 {
		recs := fragHello(p)
		if len(recs) < 3 {
			t.Fatalf("only %d pieces", len(recs))
		}
		var whole []byte
		for _, r := range recs {
			if r[0] != recHandsh || int(binary.BigEndian.Uint16(r[3:])) != len(r)-5 || len(r) == 5 {
				t.Fatal("a piece is not a TLS record")
			}
			if strings.Contains(strings.ToLower(string(r[5:])), "ww.example.org") {
				t.Fatal("a piece shows the whole name")
			}
			whole = append(whole, r[5:]...)
		}
		if !bytes.Equal(whole, p[5:]) {
			t.Fatal("the pieces do not add up to the hello")
		}
	}
	if fragHello([]byte("GET / HTTP/1.1\r\n\r\n")) != nil {
		t.Fatal("cut up something that is not a hello")
	}
}

// Any TLS server takes the pieces, not only pol's.
func TestFragWithAPlainTLSServer(t *testing.T) {
	cert, err := certs.Load(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	l, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{cert}})
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	go func() {
		c, err := l.Accept()
		if err == nil {
			_, _ = io.Copy(c, c)
		}
	}()
	c, err := chromeDialVia(context.Background(), l.Addr().String(), "www.example.org", certs.Fingerprint(cert), nil, func(c net.Conn) net.Conn { return &fragConn{Conn: c} })
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_, _ = c.Write([]byte("hi"))
	b := make([]byte, 2)
	if _, err := io.ReadFull(c, b); err != nil || string(b) != "hi" {
		t.Fatalf("%q %v", b, err)
	}
}

func TestICMPPackets(t *testing.T) {
	up, down := icmpTag("s", "up"), icmpTag("s", "down")
	m := icmpEcho(icmpRequest, 7, 9, up, []byte("odd"))
	if icmpChecksum(m) != 0 {
		t.Fatal("the checksum does not check out")
	}
	id, seq, data, ok := icmpParse(m, icmpRequest, up)
	if !ok || id != 7 || seq != 9 || string(data) != "odd" {
		t.Fatalf("%d %d %q %v", id, seq, data, ok)
	}
	// The kernel's copy of a request, and strangers' pings, are not pol's.
	m[0] = icmpReply
	if _, _, _, ok := icmpParse(m, icmpReply, down); ok {
		t.Fatal("took the kernel's echo for the server's answer")
	}
	if _, _, _, ok := icmpParse(make([]byte, 64), icmpReply, down); ok {
		t.Fatal("took a stranger's ping")
	}
}

// Turbo raises its pace by what is lost, up to a quarter, and lets it down
// again once the losses are over.
func TestTurboPace(t *testing.T) {
	f := newFixedRate(80) // 10 MB/s
	for sec := range int64(3) {
		f.count(sec, 90, 10)
	}
	if p := f.pace() / 1e7; p < 1.10 || p > 1.12 {
		t.Fatalf("10%% lost: pace x%.2f", p)
	}
	f.count(3, 0, 1000)
	if p := f.pace() / 1e7; p < 1.249 || p > 1.251 {
		t.Fatalf("most lost: pace x%.2f", p)
	}
	for sec := int64(4); sec < 10; sec++ {
		f.count(sec, 100, 0)
	}
	if p := f.pace() / 1e7; p != 1 {
		t.Fatalf("nothing lost: pace x%.2f", p)
	}
}

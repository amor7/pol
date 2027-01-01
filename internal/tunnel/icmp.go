package tunnel

import (
	"crypto/sha256"
	"encoding/binary"
)

// The icmp mode: KCP's packets inside pings. The relay sends echo requests,
// the server echo replies, as many as it has data for. It is for the days
// when TCP and UDP are cut or crushed but ping still answers.
//
// Each packet starts with a tag made from the secret, one for each
// direction. It tells pol's pings from everyone else's before any
// decryption, and the server's replies from the copies of the relay's own
// requests that the server's kernel sends back, as it does for any ping.

// ProfileICMP is icmp mode's use of KCP: some spare data, as networks drop
// pings first, and a small window, as they also count them.
var ProfileICMP = KCPProfile{Data: 10, Parity: 2, Window: 512}

const (
	icmpReply   = 0
	icmpRequest = 8
	icmpHeader  = 8
	icmpTagLen  = 4
)

func icmpTag(secret, dir string) [icmpTagLen]byte {
	h := sha256.Sum256([]byte("pol icmp " + dir + " " + secret))
	return [icmpTagLen]byte(h[:icmpTagLen])
}

// icmpEcho builds an echo message carrying payload after tag.
func icmpEcho(typ byte, id, seq uint16, tag [icmpTagLen]byte, payload []byte) []byte {
	b := make([]byte, icmpHeader+icmpTagLen+len(payload))
	b[0] = typ
	binary.BigEndian.PutUint16(b[4:], id)
	binary.BigEndian.PutUint16(b[6:], seq)
	copy(b[icmpHeader:], tag[:])
	copy(b[icmpHeader+icmpTagLen:], payload)
	binary.BigEndian.PutUint16(b[2:], icmpChecksum(b))
	return b
}

// icmpParse is the reverse: ok is false for anything that is not an echo
// message of this type with this tag.
func icmpParse(b []byte, typ byte, tag [icmpTagLen]byte) (id, seq uint16, payload []byte, ok bool) {
	if len(b) <= icmpHeader+icmpTagLen || b[0] != typ || b[1] != 0 || [icmpTagLen]byte(b[icmpHeader:icmpHeader+icmpTagLen]) != tag {
		return 0, 0, nil, false
	}
	return binary.BigEndian.Uint16(b[4:]), binary.BigEndian.Uint16(b[6:]), b[icmpHeader+icmpTagLen:], true
}

func icmpChecksum(b []byte) uint16 {
	var sum uint32
	for i := 0; i+1 < len(b); i += 2 {
		sum += uint32(b[i])<<8 | uint32(b[i+1])
	}
	if len(b)%2 == 1 {
		sum += uint32(b[len(b)-1]) << 8
	}
	for sum>>16 != 0 {
		sum = sum&0xffff + sum>>16
	}
	return ^uint16(sum)
}

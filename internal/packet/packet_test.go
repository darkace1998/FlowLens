package packet

import (
	"encoding/binary"
	"testing"

	"github.com/darkace1998/FlowLens/internal/model"
)

func ipv4Frame(proto byte, fragOffset uint16, options int, l4 []byte) []byte {
	ihl := 20 + options
	ip := make([]byte, ihl, ihl+len(l4))
	ip[0] = 0x40 | byte(ihl/4)
	ip[1] = 0x2E
	binary.BigEndian.PutUint16(ip[2:], uint16(ihl+len(l4)))
	binary.BigEndian.PutUint16(ip[6:], fragOffset)
	ip[8] = 63
	ip[9] = proto
	copy(ip[12:], []byte{10, 0, 0, 1})
	copy(ip[16:], []byte{10, 0, 0, 2})
	eth := make([]byte, 14, 14+len(ip)+len(l4))
	eth[12], eth[13] = 0x08, 0x00
	return append(append(eth, ip...), l4...)
}

func ipv6Frame(next byte, payload []byte) []byte {
	ip := make([]byte, 40)
	binary.BigEndian.PutUint32(ip, 6<<28|0x2E<<20|0x12345)
	binary.BigEndian.PutUint16(ip[4:], uint16(len(payload)))
	ip[6], ip[7] = next, 64
	ip[23], ip[39] = 1, 2
	eth := make([]byte, 14, 14+len(ip)+len(payload))
	eth[12], eth[13] = 0x86, 0xDD
	return append(append(eth, ip...), payload...)
}

func TestDecodeIPv4Fields(t *testing.T) {
	tcp := make([]byte, 32)
	binary.BigEndian.PutUint16(tcp[0:], 1234)
	binary.BigEndian.PutUint16(tcp[2:], 443)
	binary.BigEndian.PutUint32(tcp[4:], 100)
	binary.BigEndian.PutUint32(tcp[8:], 200)
	tcp[12], tcp[13] = 0x80, 0x18
	binary.BigEndian.PutUint16(tcp[14:], 501)

	f, ok := Decode(ipv4Frame(6, 0, 4, tcp))
	if !ok {
		t.Fatal("not decoded")
	}
	if f.TTL != 63 || f.ToS != 0x2E || f.IPHeaderLength != 24 || f.IPTotalLength != 56 || f.Bytes != 56 {
		t.Errorf("IP header: %+v", f)
	}
	if f.SrcPort != 1234 || f.DstPort != 443 || f.TCPSeqNum != 100 || f.TCPAckNum != 200 ||
		f.TCPHeaderLength != 32 || f.TCPFlags != 0x18 || f.TCPWindowSize != 501 {
		t.Errorf("TCP header: %+v", f)
	}
}

func TestDecodeICMP(t *testing.T) {
	f, _ := Decode(ipv4Frame(1, 0, 0, []byte{3, 1, 0, 0}))
	if f.ICMPType != 3 || f.ICMPCode != 1 {
		t.Errorf("ICMP = %d/%d, want 3/1", f.ICMPType, f.ICMPCode)
	}
	f, _ = Decode(ipv6Frame(58, []byte{135, 0, 0, 0}))
	if f.ICMPType != 135 || f.IPv6FlowLabel != 0x12345 || f.ToS != 0x2E {
		t.Errorf("ICMPv6 type=%d label=%x tos=%x", f.ICMPType, f.IPv6FlowLabel, f.ToS)
	}
}

// Later fragments contain payload where a header would be.
func TestDecodeIgnoresPortsInLaterFragments(t *testing.T) {
	payload := []byte{0x12, 0x34, 0x56, 0x78, 0, 8, 0, 0}
	f, ok := Decode(ipv4Frame(17, 185, 0, payload))
	if !ok || f.Protocol != model.ProtoUDP || f.SrcPort != 0 || f.DstPort != 0 {
		t.Errorf("IPv4 fragment: ok=%v %d→%d", ok, f.SrcPort, f.DstPort)
	}
	frag := append([]byte{17, 0, 0x05, 0xC8, 0, 0, 0, 1}, payload...)
	f, ok = Decode(ipv6Frame(44, frag))
	if !ok || f.Protocol != model.ProtoUDP || f.SrcPort != 0 || f.DstPort != 0 {
		t.Errorf("IPv6 fragment: ok=%v proto=%d %d→%d", ok, f.Protocol, f.SrcPort, f.DstPort)
	}
}

// Segmentation offload leaves the IP length empty on locally captured packets.
func TestDecodeZeroTotalLength(t *testing.T) {
	frame := ipv4Frame(17, 0, 0, make([]byte, 100))
	frame[16], frame[17] = 0, 0
	if f, _ := Decode(frame); f.Bytes != 120 {
		t.Errorf("Bytes = %d, want 120", f.Bytes)
	}
}

func FuzzDecode(f *testing.F) {
	f.Add(ipv4Frame(6, 0, 0, make([]byte, 20)))
	f.Add(ipv6Frame(0, []byte{44, 0, 0, 0, 0, 0, 0, 0, 6, 0, 0, 0, 0, 0, 0, 0}))
	f.Fuzz(func(t *testing.T, data []byte) {
		Decode(data) // must never panic
	})
}

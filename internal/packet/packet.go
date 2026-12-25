// Package packet decodes raw Ethernet frames into model.Flow records. It is
// shared by the live/PCAP capture path and the sFlow raw-header decoder so both
// report the same fields for the same packet.
package packet

import (
	"encoding/binary"
	"net"

	"github.com/darkace1998/FlowLens/internal/model"
)

// Header sizes and field widths.
const (
	EthernetHeaderSize = 14
	macLen             = 6
	vlanTagSize        = 4
	vlanIDMask         = 0x0FFF

	tcpFlagsMinLen = 14 // bytes needed to reach the TCP flags byte
	tcpWindowEnd   = 16 // bytes needed to reach the end of the window field

	fragOffsetMask = 0x1FFF // IPv4 fragment offset (13 bits)
)

// EtherTypeQinQ is the 802.1ad service tag EtherType.
const EtherTypeQinQ = 0x88A8

// IP protocol / IPv6 next-header numbers (IANA).
const (
	protoIPv6HopByHop = 0
	protoICMP         = 1
	protoIGMP         = 2
	protoTCP          = 6
	protoUDP          = 17
	protoIPv6Routing  = 43
	protoIPv6Fragment = 44
	protoIPv6AH       = 51
	protoICMPv6       = 58
	protoIPv6DestOpts = 60
)

// Network locates the network-layer header inside a frame.
type Network struct {
	EtherType uint16 // innermost EtherType
	VLAN      uint16 // innermost VLAN ID (0 = untagged)
	Offset    int    // offset of the network-layer header
}

// ParseEthernet unwraps the Ethernet header and any stacked 802.1Q/802.1ad
// tags. ok is false when the frame is truncated.
func ParseEthernet(data []byte) (n Network, ok bool) {
	if len(data) < EthernetHeaderSize {
		return n, false
	}
	n.EtherType = binary.BigEndian.Uint16(data[12:14])
	n.Offset = EthernetHeaderSize
	for n.EtherType == model.EtherTypeVLAN || n.EtherType == EtherTypeQinQ {
		if len(data) < n.Offset+vlanTagSize {
			return n, false
		}
		n.VLAN = binary.BigEndian.Uint16(data[n.Offset:]) & vlanIDMask
		n.EtherType = binary.BigEndian.Uint16(data[n.Offset+2:])
		n.Offset += vlanTagSize
	}
	return n, true
}

// Decode parses an Ethernet frame carrying IPv4 or IPv6. Bytes is set to the IP
// packet length and Packets to 1. Timestamp, exporter and classification are
// left to the caller. The returned flow does not alias data.
func Decode(data []byte) (model.Flow, bool) {
	n, ok := ParseEthernet(data)
	if !ok {
		return model.Flow{}, false
	}

	var f model.Flow
	switch n.EtherType {
	case model.EtherTypeIPv4:
		ok = decodeIPv4(data[n.Offset:], &f)
	case model.EtherTypeIPv6:
		ok = decodeIPv6(data[n.Offset:], &f)
	default:
		return model.Flow{}, false
	}
	if !ok {
		return model.Flow{}, false
	}

	f.DstMAC = net.HardwareAddr(clone(data[0:macLen]))
	f.SrcMAC = net.HardwareAddr(clone(data[macLen : 2*macLen]))
	f.VLAN = n.VLAN
	f.EtherType = n.EtherType
	f.Packets = 1
	f.IsMulticast = f.DstAddr.IsMulticast()
	return f, true
}

func clone(b []byte) []byte {
	return append([]byte(nil), b...)
}

func decodeIPv4(data []byte, f *model.Flow) bool {
	if len(data) < model.IPv4MinHeaderSize {
		return false
	}
	ihl := int(data[0]&0x0f) * 4
	if ihl < model.IPv4MinHeaderSize || len(data) < ihl {
		return false
	}

	totalLen := int(binary.BigEndian.Uint16(data[2:4]))
	if totalLen == 0 {
		// Segmentation offload leaves the length field empty on locally
		// captured packets; fall back to what was actually seen.
		totalLen = len(data)
	}
	f.ToS = data[1]
	f.TTL = data[8]
	f.Protocol = data[9]
	f.SrcAddr = net.IP(clone(data[12:16]))
	f.DstAddr = net.IP(clone(data[16:20]))
	f.Bytes = uint64(totalLen)
	f.IPTotalLength = clampUint16(totalLen)
	f.IPHeaderLength = uint8(ihl)

	if IPv4FirstFragment(data) {
		decodeL4(f.Protocol, data[ihl:], f)
	}
	return true
}

func decodeIPv6(data []byte, f *model.Flow) bool {
	if len(data) < model.IPv6HeaderSize {
		return false
	}
	totalLen := model.IPv6HeaderSize + int(binary.BigEndian.Uint16(data[4:6]))
	if totalLen == model.IPv6HeaderSize {
		totalLen = len(data) // empty payload length: jumbogram or offload
	}
	vtf := binary.BigEndian.Uint32(data[0:4])
	f.ToS = uint8(vtf >> 20)
	f.IPv6FlowLabel = vtf & 0xFFFFF
	f.TTL = data[7] // hop limit
	f.SrcAddr = net.IP(clone(data[8:24]))
	f.DstAddr = net.IP(clone(data[24:40]))
	f.Bytes = uint64(totalLen)
	f.IPTotalLength = clampUint16(totalLen)

	l4 := WalkIPv6(data)
	f.Protocol = l4.Protocol
	if !l4.OK {
		f.IPHeaderLength = model.IPv6HeaderSize
		return true // addresses and size are still valid
	}
	if l4.Offset <= 255 {
		f.IPHeaderLength = uint8(l4.Offset)
	}
	if l4.FirstFragment {
		decodeL4(l4.Protocol, data[l4.Offset:], f)
	}
	return true
}

// decodeL4 fills transport-layer fields from as many header bytes as were
// captured.
func decodeL4(proto uint8, l4 []byte, f *model.Flow) {
	switch proto {
	case protoTCP:
		if len(l4) >= 4 {
			f.SrcPort = binary.BigEndian.Uint16(l4[0:2])
			f.DstPort = binary.BigEndian.Uint16(l4[2:4])
		}
		if len(l4) >= tcpFlagsMinLen {
			f.TCPSeqNum = binary.BigEndian.Uint32(l4[4:8])
			f.TCPAckNum = binary.BigEndian.Uint32(l4[8:12])
			f.TCPHeaderLength = (l4[12] >> 4) * 4
			f.TCPFlags = l4[13]
		}
		if len(l4) >= tcpWindowEnd {
			f.TCPWindowSize = binary.BigEndian.Uint16(l4[14:16])
		}
	case protoUDP:
		if len(l4) >= 4 {
			f.SrcPort = binary.BigEndian.Uint16(l4[0:2])
			f.DstPort = binary.BigEndian.Uint16(l4[2:4])
		}
		if len(l4) >= 6 {
			f.UDPLength = binary.BigEndian.Uint16(l4[4:6])
		}
	case protoICMP, protoICMPv6:
		if len(l4) >= 2 {
			f.ICMPType = l4[0]
			f.ICMPCode = l4[1]
		}
	case protoIGMP:
		if len(l4) >= 1 {
			f.IGMPType = l4[0]
		}
	}
}

// IPv4FirstFragment reports whether an IPv4 packet is unfragmented or the first
// fragment, i.e. whether its payload starts with an L4 header. ip must hold at
// least a minimal IPv4 header.
func IPv4FirstFragment(ip []byte) bool {
	return binary.BigEndian.Uint16(ip[6:8])&fragOffsetMask == 0
}

// L4Location is the result of walking an IPv6 extension-header chain.
type L4Location struct {
	Protocol      uint8 // L4 protocol, or the last header reached when !OK
	Offset        int   // offset of the L4 header from the IPv6 header
	FirstFragment bool  // false for fragments that carry no L4 header
	OK            bool  // false when the chain is truncated
}

// WalkIPv6 follows IPv6 extension headers to the L4 header. ip starts at the
// IPv6 header and must hold at least 40 bytes.
func WalkIPv6(ip []byte) L4Location {
	loc := L4Location{Protocol: ip[6], Offset: model.IPv6HeaderSize, FirstFragment: true}
	for {
		var hdrLen int
		switch loc.Protocol {
		case protoIPv6HopByHop, protoIPv6Routing, protoIPv6DestOpts:
			if len(ip) < loc.Offset+2 {
				return loc
			}
			hdrLen = (int(ip[loc.Offset+1]) + 1) * 8
		case protoIPv6Fragment:
			hdrLen = 8
		case protoIPv6AH:
			if len(ip) < loc.Offset+2 {
				return loc
			}
			hdrLen = (int(ip[loc.Offset+1]) + 2) * 4
		default:
			loc.OK = true
			return loc
		}
		if len(ip) < loc.Offset+hdrLen {
			return loc
		}
		if loc.Protocol == protoIPv6Fragment &&
			binary.BigEndian.Uint16(ip[loc.Offset+2:])>>3 != 0 {
			// Non-first fragment: what follows is payload, not headers.
			loc.Protocol = ip[loc.Offset]
			loc.Offset += hdrLen
			loc.FirstFragment = false
			loc.OK = true
			return loc
		}
		next := ip[loc.Offset]
		loc.Offset += hdrLen
		loc.Protocol = next
	}
}

func clampUint16(v int) uint16 {
	if v > 0xFFFF {
		return 0xFFFF
	}
	return uint16(v)
}

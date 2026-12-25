package model

import (
	"fmt"
	"net"
	"strings"
	"time"
)

// Network protocol constants used across packet parsing and flow analysis.
const (
	// EtherType values (IEEE 802.3).
	EtherTypeIPv4 = 0x0800
	EtherTypeIPv6 = 0x86DD
	EtherTypeARP  = 0x0806
	EtherTypeVLAN = 0x8100 // 802.1Q VLAN tag
	EtherTypeMPLS = 0x8847
	EtherTypeLLDP = 0x88CC

	// IP protocol numbers (IANA).
	ProtoICMP = 1
	ProtoTCP  = 6
	ProtoUDP  = 17

	// IP header sizes.
	IPv4MinHeaderSize       = 20                                   // Minimum IPv4 header (no options)
	IPv6HeaderSize          = 40                                   // Fixed IPv6 header size
	TCPMinHeaderSize        = 20                                   // Minimum TCP header (no options)
	MinIPv4AndTCPHeaderSize = IPv4MinHeaderSize + TCPMinHeaderSize // 40 bytes
	MinIPv6AndTCPHeaderSize = IPv6HeaderSize + TCPMinHeaderSize    // 60 bytes
)

// Flow represents a unified flow record decoded from any NetFlow/IPFIX version.
type Flow struct {
	Timestamp       time.Time
	SrcAddr         net.IP
	DstAddr         net.IP
	SrcPort         uint16
	DstPort         uint16
	Protocol        uint8 // TCP=6, UDP=17, ICMP=1, etc.
	Bytes           uint64
	Packets         uint64
	TCPFlags        uint8
	ToS             uint8
	InputIface      uint32
	OutputIface     uint32
	SrcAS           uint32
	DstAS           uint32
	Duration        time.Duration
	ExporterIP      net.IP  // which device sent this flow
	AppProto        string  // L7 application protocol (e.g. "HTTP", "DNS")
	AppCat          string  // traffic category (e.g. "Web", "Email")
	RTTMicros       int64   // round-trip time in microseconds (0 = unknown)
	ThroughputBPS   float64 // throughput in bits per second (0 = unknown)
	Retransmissions uint32  // TCP retransmission count (derived from TCP sequence numbers in packet captures)
	OutOfOrder      uint32  // TCP out-of-order segment count
	PacketLoss      uint32  // estimated packet loss count
	JitterMicros    int64   // inter-packet jitter in microseconds (from IPFIX IEs 385–387)
	MOS             float32 // Mean Opinion Score (1.0–4.41, 0 = not computed)

	// Layer-2 fields
	SrcMAC    net.HardwareAddr // source MAC address (6 bytes)
	DstMAC    net.HardwareAddr // destination MAC address (6 bytes)
	VLAN      uint16           // 802.1Q VLAN ID (0 = untagged)
	EtherType uint16           // Ethernet type field (0x0800=IPv4, 0x86DD=IPv6, etc.)

	// TCP sequence tracking (from captured packets, or exporters that send IE 184)
	TCPSeqNum uint32 // TCP sequence number (used for retransmission detection)

	// NAT fields (RFC 8158 for IPFIX, vendor-specific for NetFlow v9)
	NatSrcAddr net.IP // Translated source IP address by NAT
	NatDstAddr net.IP // Translated destination IP address by NAT
	NatSrcPort uint16 // Translated source port number by NAT
	NatDstPort uint16 // Translated destination port number by NAT
	NatEvents  uint32 // NAT event type (IANA natEvent registry, RFC 8158)

	// IPv6-specific fields
	IPv6FlowLabel uint32 // Label field from IPv6 header, used to classify flows

	// Network addressing fields
	SrcMask     uint8 // Network mask for source address (useful for summarization)
	DstMask     uint8 // Network mask for destination address (useful for summarization)
	IsMulticast bool  // Indicates whether the flow is multicast

	// ICMP protocol fields
	ICMPType uint8 // Type of ICMP message (e.g., Echo Request, Echo Reply, Destination Unreachable)
	ICMPCode uint8 // ICMP code for error messaging and operational information

	// IP header details
	IPTotalLength  uint16 // Length of the IP packet in bytes
	IPHeaderLength uint8  // Length of the IP header
	TTL            uint8  // Time To Live for the packet

	// UDP-specific fields
	UDPLength uint16 // Length of the UDP payload

	// IGMP protocol fields
	IGMPType uint8 // Type of IGMP operation

	// Routing fields
	Gateway net.IP // IP address of the gateway through which the flow was routed

	// Timing fields
	SysInitTime time.Time // System initialization time, can be used for timing analysis

	// TCP details
	TCPAckNum     uint32 // Acknowledgment number in a TCP connection
	TCPWindowSize uint16 // Window size in a TCP connection, indicating the scale of received data buffering

	// TCPHeaderLength is the TCP header length in bytes including options. It is
	// only known when the packet itself was decoded (0 = unknown) and is not stored.
	TCPHeaderLength uint8
}

// CalcThroughput computes and stores ThroughputBPS from Bytes and Duration.
// It should be called after all flow fields are set.
func (f *Flow) CalcThroughput() {
	if f.Duration > 0 {
		f.ThroughputBPS = float64(f.Bytes) * 8 / f.Duration.Seconds()
	}
}

// RetransmissionRate returns the ratio of retransmitted packets to total packets.
// Returns 0 if there are no packets or no retransmissions.
func (f *Flow) RetransmissionRate() float64 {
	if f.Packets == 0 || f.Retransmissions == 0 {
		return 0
	}
	return float64(f.Retransmissions) / float64(f.Packets) * 100
}

// PacketLossRate returns the estimated packet loss rate as a percentage.
func (f *Flow) PacketLossRate() float64 {
	if f.Packets == 0 || f.PacketLoss == 0 {
		return 0
	}
	total := f.Packets + uint64(f.PacketLoss)
	return float64(f.PacketLoss) / float64(total) * 100
}

// IsVoIP returns true if the flow is likely VoIP/RTP traffic based on port
// heuristics: UDP in the common RTP range (10000–20000) or SIP (5060/5061).
func (f *Flow) IsVoIP() bool {
	if f.Protocol != 17 { // UDP only
		return false
	}
	// SIP signaling ports are explicitly VoIP.
	if f.SrcPort == 5060 || f.SrcPort == 5061 || f.DstPort == 5060 || f.DstPort == 5061 {
		return true
	}
	// Exclude well-known service ports (below 1024). When one side uses a
	// well-known port (e.g. DNS/53, NTP/123, DHCP/67-68, SNMP/161) the
	// other side's ephemeral port may fall in the RTP range but the flow
	// is clearly not VoIP/RTP.
	if f.SrcPort < 1024 || f.DstPort < 1024 {
		return false
	}
	port := f.DstPort
	if f.SrcPort >= 10000 && f.SrcPort <= 20000 {
		port = f.SrcPort
	}
	return port >= 10000 && port <= 20000
}

// CalcMOS estimates a Mean Opinion Score using a simplified ITU-T G.107
// E-model. Inputs: jitter (microseconds), RTT (microseconds), packet loss (%).
// Returns a value between 1.0 and 4.41 (max for a G.711 codec path).
func CalcMOS(jitterUs int64, rttUs int64, lossPercent float64) float32 {
	// R-value computation (simplified E-model).
	r := 93.2 // base R-value for G.711

	// Delay impairment (Id): effective one-way delay includes codec delay
	// (≈10ms), one-way network delay (RTT/2), and jitter buffer (≈2× jitter).
	codecDelay := 10.0
	oneWayMs := float64(rttUs) / 2000.0
	jitterBufMs := float64(jitterUs) / 500.0 // 2×jitter in ms
	totalDelay := codecDelay + oneWayMs + jitterBufMs

	// ITU-T G.107 §A.1: delay impairment factor Id.
	if totalDelay > 177.3 {
		id := 0.024*totalDelay + 0.11*(totalDelay-177.3)
		r -= id
	} else {
		r -= 0.024 * totalDelay
	}

	// Equipment impairment for loss (Ie-eff).
	// Using the ITU G.107 simplified formula with loss sensitivity.
	if lossPercent > 0 {
		burstR := 1.0 // burst ratio for random loss
		ieLoss := 30.0 * (1.0 - 1.0/(1.0+lossPercent*burstR/4.0))
		r -= ieLoss // loss reduces R
	}

	// Clamp R to [0, 93.2].
	if r < 0 {
		r = 0
	}
	if r > 93.2 {
		r = 93.2
	}

	// Convert R-value to MOS using the ITU formula.
	mos := 1.0 + 0.035*r + r*(r-60)*(100-r)*7e-6
	if mos < 1.0 {
		mos = 1.0
	}
	if mos > 4.41 {
		mos = 4.41
	}
	return float32(mos)
}

// FlowKey returns a canonical 5-tuple key for flow stitching (always lower IP first).
func FlowKey(srcIP, dstIP net.IP, srcPort, dstPort uint16, proto uint8) string {
	s := SafeIPString(srcIP)
	d := SafeIPString(dstIP)
	// Canonical ordering: lower IP first, break ties on port.
	if s > d || (s == d && srcPort > dstPort) {
		s, d = d, s
		srcPort, dstPort = dstPort, srcPort
	}
	return fmt.Sprintf("%s:%d-%s:%d/%d", s, srcPort, d, dstPort, proto)
}

// StitchFlows performs bidirectional flow correlation on a slice of flows.
// For each pair sharing a 5-tuple reversal it estimates RTT from the timestamp
// difference and computes throughput. Flows are modified in place.
func StitchFlows(flows []Flow) {
	type stitchEntry struct {
		idx       int
		timestamp time.Time
		srcKey    string // original (non-canonical) src:srcPort for direction check
	}
	seen := make(map[string]*stitchEntry, len(flows))

	for i := range flows {
		f := &flows[i]
		// Always compute throughput.
		f.CalcThroughput()

		key := FlowKey(f.SrcAddr, f.DstAddr, f.SrcPort, f.DstPort, f.Protocol)
		srcKey := fmt.Sprintf("%s:%d", SafeIPString(f.SrcAddr), f.SrcPort)
		if prev, ok := seen[key]; ok {
			// Only estimate RTT between flows in opposite directions.
			if srcKey != prev.srcKey {
				delta := f.Timestamp.Sub(prev.timestamp)
				if delta < 0 {
					delta = -delta
				}
				rttMicros := delta.Microseconds()
				if rttMicros > 0 && f.RTTMicros == 0 {
					f.RTTMicros = rttMicros
				}
				if rttMicros > 0 && flows[prev.idx].RTTMicros == 0 {
					flows[prev.idx].RTTMicros = rttMicros
				}
			}
			// Update entry to latest.
			prev.idx = i
			prev.timestamp = f.Timestamp
			prev.srcKey = srcKey
		} else {
			seen[key] = &stitchEntry{idx: i, timestamp: f.Timestamp, srcKey: srcKey}
		}
	}
}

// DetectRetransmissions analyzes per-packet TCP flows (as produced by PCAP
// decoding where Packets == 1 and TCPSeqNum is populated) and sets the
// Retransmissions field to 1 on flows whose sequence number has already been
// seen for the same directed connection. Flows are modified in place.
func DetectRetransmissions(flows []Flow) {
	const (
		tcpFlagFIN = 0x01
		tcpFlagSYN = 0x02
	)

	type connKey struct {
		src, dst         string
		srcPort, dstPort uint16
	}
	type seqState struct {
		maxEnd uint32 // highest sequence number (exclusive end) seen
		synSeq uint32 // initial sequence number of the current connection
		hasSYN bool
	}
	conns := make(map[connKey]*seqState)

	for i := range flows {
		f := &flows[i]
		if f.Protocol != ProtoTCP {
			continue
		}
		ck := connKey{
			src: SafeIPString(f.SrcAddr), dst: SafeIPString(f.DstAddr),
			srcPort: f.SrcPort, dstPort: f.DstPort,
		}

		// Sequence space covered by this segment. SYN and FIN each consume one
		// sequence number; a pure ACK consumes none.
		segLen := tcpPayloadLen(f)
		if f.TCPFlags&tcpFlagSYN != 0 {
			segLen++
		}
		if f.TCPFlags&tcpFlagFIN != 0 {
			segLen++
		}
		seqEnd := f.TCPSeqNum + segLen // wraps modulo 2^32, as TCP does

		isSYN := f.TCPFlags&tcpFlagSYN != 0
		st, ok := conns[ck]
		// A SYN with a different initial sequence number means the port pair was
		// reused for a new connection, so the old state no longer applies.
		if !ok || (isSYN && (!st.hasSYN || st.synSeq != f.TCPSeqNum)) {
			conns[ck] = &seqState{maxEnd: seqEnd, synSeq: f.TCPSeqNum, hasSYN: isSYN}
			continue
		}

		if segLen > 0 && seqLess(f.TCPSeqNum, st.maxEnd) {
			f.Retransmissions = 1
		}
		if seqLess(st.maxEnd, seqEnd) {
			st.maxEnd = seqEnd
		}
	}
}

// seqLess reports whether TCP sequence number a precedes b, using RFC 1982
// serial-number arithmetic so comparisons survive 32-bit wraparound.
func seqLess(a, b uint32) bool {
	return int32(a-b) < 0
}

// tcpPayloadLen returns the TCP payload size of a single-packet flow, whose
// Bytes field holds the IP packet length. Real header lengths are used when the
// decoder recorded them; otherwise minimum header sizes are assumed.
func tcpPayloadLen(f *Flow) uint32 {
	ipHdr := uint64(f.IPHeaderLength)
	if ipHdr == 0 {
		ipHdr = IPv4MinHeaderSize
		if f.EtherType == EtherTypeIPv6 {
			ipHdr = IPv6HeaderSize
		}
	}
	tcpHdr := uint64(f.TCPHeaderLength)
	if tcpHdr == 0 {
		tcpHdr = TCPMinHeaderSize
	}
	if f.Bytes <= ipHdr+tcpHdr {
		return 0
	}
	return uint32(f.Bytes - ipHdr - tcpHdr)
}

// Classify populates AppProto and AppCat using port-based heuristic detection,
// computes ThroughputBPS, and estimates MOS for VoIP flows.
// It should be called after all other flow fields have been set.
func (f *Flow) Classify() {
	f.AppProto = AppProtocol(f.Protocol, f.SrcPort, f.DstPort)
	f.AppCat = AppCategory(f.AppProto)
	f.CalcThroughput()
	// Estimate MOS for VoIP flows that don't already have one.
	if f.MOS == 0 && f.IsVoIP() {
		f.MOS = CalcMOS(f.JitterMicros, f.RTTMicros, f.PacketLossRate())
	}
}

// ProtocolName returns a human-readable name for common IP protocol numbers.
func ProtocolName(proto uint8) string {
	switch proto {
	case 1:
		return "ICMP"
	case 6:
		return "TCP"
	case 17:
		return "UDP"
	case 47:
		return "GRE"
	case 50:
		return "ESP"
	case 58:
		return "ICMPv6"
	default:
		return fmt.Sprintf("Proto(%d)", proto)
	}
}

// String returns a brief summary of the flow record.
func (f Flow) String() string {
	return fmt.Sprintf("%s %s:%d → %s:%d %s %d bytes %d pkts",
		f.Timestamp.Format(time.RFC3339),
		f.SrcAddr, f.SrcPort,
		f.DstAddr, f.DstPort,
		ProtocolName(f.Protocol),
		f.Bytes, f.Packets,
	)
}

// SafeIPString converts a net.IP to string, returning "0.0.0.0" for nil IPs.
func SafeIPString(ip net.IP) string {
	if ip == nil {
		return "0.0.0.0"
	}
	return ip.String()
}

// AppProtocol returns a human-readable Layer-7 application protocol name
// based on well-known port numbers and the L4 protocol. When the port is
// not recognized, it returns "Other".
func AppProtocol(proto uint8, srcPort, dstPort uint16) string {
	// Use the lower (well-known) port as the indicator.
	port := dstPort
	if srcPort < dstPort {
		port = srcPort
	}

	switch {
	// DNS
	case port == 53:
		return "DNS"
	// HTTP
	case port == 80 || port == 8080 || port == 8000:
		return "HTTP"
	// HTTPS / TLS
	case port == 443 || port == 8443:
		return "HTTPS"
	// SSH
	case port == 22:
		return "SSH"
	// FTP
	case port == 20 || port == 21:
		return "FTP"
	// SMTP
	case port == 25 || port == 587 || port == 465:
		return "SMTP"
	// IMAP
	case port == 143 || port == 993:
		return "IMAP"
	// POP3
	case port == 110 || port == 995:
		return "POP3"
	// Telnet
	case port == 23:
		return "Telnet"
	// RDP
	case port == 3389:
		return "RDP"
	// MySQL
	case port == 3306:
		return "MySQL"
	// PostgreSQL
	case port == 5432:
		return "PostgreSQL"
	// Redis
	case port == 6379:
		return "Redis"
	// MongoDB
	case port == 27017:
		return "MongoDB"
	// NTP
	case port == 123:
		return "NTP"
	// SNMP
	case port == 161 || port == 162:
		return "SNMP"
	// LDAP
	case port == 389 || port == 636:
		return "LDAP"
	// Syslog
	case port == 514:
		return "Syslog"
	// DHCP
	case port == 67 || port == 68:
		return "DHCP"
	// NetFlow / IPFIX
	case port == 2055 || port == 4739 || port == 9996:
		return "NetFlow"
	// SMB
	case port == 445 || port == 139:
		return "SMB"
	// SIP (VoIP signaling)
	case port == 5060 || port == 5061:
		return "SIP"
	// ICMP family
	case proto == 1 || proto == 58:
		return "ICMP"
	default:
		return "Other"
	}
}

// AppCategory returns a traffic category for the given L7 application protocol.
func AppCategory(appProto string) string {
	switch appProto {
	case "HTTP", "HTTPS":
		return "Web"
	case "DNS", "NTP", "DHCP", "SNMP", "Syslog", "NetFlow":
		return "Network Services"
	case "SSH", "Telnet", "RDP", "SMB":
		return "Remote Access"
	case "SMTP", "IMAP", "POP3":
		return "Email"
	case "MySQL", "PostgreSQL", "Redis", "MongoDB":
		return "Database"
	case "FTP":
		return "File Transfer"
	case "LDAP":
		return "Directory"
	case "SIP":
		return "Multimedia"
	case "ICMP":
		return "Network Services"
	default:
		return "Other"
	}
}

// wellKnownAS maps common AS numbers to their organization names.
var wellKnownAS = map[uint32]string{
	0:      "Private/Unknown",
	13335:  "Cloudflare",
	15169:  "Google",
	16509:  "Amazon (AWS)",
	8075:   "Microsoft",
	32934:  "Facebook (Meta)",
	20940:  "Akamai",
	14618:  "Amazon",
	16591:  "Google Cloud",
	36459:  "GitHub",
	54113:  "Fastly",
	13414:  "Twitter (X)",
	2906:   "Netflix",
	714:    "Apple",
	46489:  "Twitch",
	36183:  "Akamai",
	19551:  "Incapsula",
	14061:  "DigitalOcean",
	63949:  "Linode (Akamai)",
	24940:  "Hetzner",
	16276:  "OVH",
	396982: "Google Cloud",
	8068:   "Microsoft (Azure)",
	8069:   "Microsoft (Azure)",
	3320:   "Deutsche Telekom",
	3356:   "Lumen/CenturyLink",
	6939:   "Hurricane Electric",
	174:    "Cogent",
	1299:   "Arelion (Telia)",
	2914:   "NTT",
	6461:   "Zayo",
	7018:   "AT&T",
	701:    "Verizon",
	7922:   "Comcast",
	22773:  "Cox",
	20115:  "Charter",
	6167:   "Verizon Business",
	209:    "CenturyLink",
	3257:   "GTT",
	4134:   "ChinaNet",
	4837:   "China Unicom",
	4808:   "China Unicom",
	9808:   "China Mobile",
	17676:  "SoftBank",
	2516:   "KDDI",
	4766:   "Korea Telecom",
	9318:   "SK Broadband",
	4755:   "Tata Communications",
	9498:   "Bharti Airtel",
	18881:  "Telefônica Brasil",
	28573:  "Claro Brasil",
	12322:  "Free (France)",
	5410:   "Bouygues Telecom",
	15557:  "SFR (France)",
	6805:   "Telefónica Germany",
	12876:  "Scaleway",
	197540: "Netcup",
	47541:  "Vkontakte",
	13238:  "Yandex",
}

// ASName returns a human-readable organization name for common AS numbers.
// If the AS number is not in the well-known list, it returns "AS<number>".
func ASName(asn uint32) string {
	if name, ok := wellKnownAS[asn]; ok {
		return name
	}
	return fmt.Sprintf("AS%d", asn)
}

// InterfaceName returns a human-readable name for an interface index using the
// provided ifIndex→name mapping. If the index is not in the map, it returns
// "if<index>" (e.g. "if3").
func InterfaceName(ifIndex uint32, names map[string]string) string {
	if names != nil {
		key := fmt.Sprintf("%d", ifIndex)
		if name, ok := names[key]; ok {
			return name
		}
	}
	if ifIndex == 0 {
		return "—"
	}
	return fmt.Sprintf("if%d", ifIndex)
}

// FormatMAC returns a human-readable MAC address string, or "—" if empty/nil.
func FormatMAC(mac net.HardwareAddr) string {
	if len(mac) == 0 {
		return "—"
	}
	return mac.String()
}

// FormatTCPFlags returns a human-readable representation of TCP flags.
// For example, a SYN+ACK packet (0x12) returns "SYN ACK".
// Returns "—" when flags are zero.
func FormatTCPFlags(flags uint8) string {
	if flags == 0 {
		return "—"
	}
	type flagDef struct {
		mask uint8
		name string
	}
	defs := []flagDef{
		{0x01, "FIN"},
		{0x02, "SYN"},
		{0x04, "RST"},
		{0x08, "PSH"},
		{0x10, "ACK"},
		{0x20, "URG"},
		{0x40, "ECE"},
		{0x80, "CWR"},
	}
	var parts []string
	for _, d := range defs {
		if flags&d.mask != 0 {
			parts = append(parts, d.name)
		}
	}
	return strings.Join(parts, " ")
}

// FormatEtherType returns a human-readable name for common EtherType values.
func FormatEtherType(et uint16) string {
	switch et {
	case EtherTypeIPv4:
		return "IPv4"
	case EtherTypeIPv6:
		return "IPv6"
	case EtherTypeARP:
		return "ARP"
	case EtherTypeVLAN:
		return "802.1Q"
	case EtherTypeMPLS:
		return "MPLS"
	case EtherTypeLLDP:
		return "LLDP"
	case 0:
		return "—"
	default:
		return fmt.Sprintf("0x%04X", et)
	}
}

// natEventNames maps the IANA natEvent registry (RFC 8158 §4.3) to names. The
// values are an enumeration, not a bitmask.
var natEventNames = map[uint32]string{
	1:  "Create",
	2:  "Delete",
	3:  "Addresses Exhausted",
	4:  "NAT44 Session Create",
	5:  "NAT44 Session Delete",
	6:  "NAT64 Session Create",
	7:  "NAT64 Session Delete",
	8:  "NAT44 BIB Create",
	9:  "NAT44 BIB Delete",
	10: "NAT64 BIB Create",
	11: "NAT64 BIB Delete",
	12: "Ports Exhausted",
	13: "Quota Exceeded",
	14: "Address Binding Create",
	15: "Address Binding Delete",
	16: "Port Block Allocation",
	17: "Port Block De-allocation",
	18: "Threshold Reached",
}

// FormatNATEvents returns a human-readable name for a natEvent value.
func FormatNATEvents(event uint32) string {
	if event == 0 {
		return "—"
	}
	if name, ok := natEventNames[event]; ok {
		return name
	}
	return fmt.Sprintf("Event(%d)", event)
}

// FormatICMPType returns a human-readable name for ICMP type.
func FormatICMPType(t uint8) string {
	switch t {
	case 0:
		return "Echo Reply"
	case 3:
		return "Destination Unreachable"
	case 4:
		return "Source Quench"
	case 5:
		return "Redirect"
	case 8:
		return "Echo Request"
	case 11:
		return "Time Exceeded"
	case 12:
		return "Parameter Problem"
	case 13:
		return "Timestamp Request"
	case 14:
		return "Timestamp Reply"
	case 15:
		return "Information Request"
	case 16:
		return "Information Reply"
	case 128:
		return "Echo Request (v6)"
	case 129:
		return "Echo Reply (v6)"
	case 133:
		return "Router Solicitation"
	case 134:
		return "Router Advertisement"
	case 135:
		return "Neighbor Solicitation"
	case 136:
		return "Neighbor Advertisement"
	default:
		return fmt.Sprintf("Type(%d)", t)
	}
}

// FormatICMPCode returns a human-readable name for ICMP code given its type.
func FormatICMPCode(t, code uint8) string {
	if code == 0 {
		return "—"
	}

	switch t {
	case 3: // Destination Unreachable
		switch code {
		case 1:
			return "Host Unreachable"
		case 2:
			return "Protocol Unreachable"
		case 3:
			return "Port Unreachable"
		case 4:
			return "Fragmentation Needed"
		case 5:
			return "Source Route Failed"
		default:
			return fmt.Sprintf("Code(%d)", code)
		}
	case 5: // Redirect
		switch code {
		case 1:
			return "Host Redirect"
		case 2:
			return "ToS and Net Redirect"
		case 3:
			return "ToS and Host Redirect"
		default:
			return fmt.Sprintf("Code(%d)", code)
		}
	case 11: // Time Exceeded
		switch code {
		case 1:
			return "Fragment Reassembly Time Exceeded"
		default:
			return fmt.Sprintf("Code(%d)", code)
		}
	default:
		return fmt.Sprintf("Code(%d)", code)
	}
}

// FormatIGMPType returns a human-readable name for IGMP type.
func FormatIGMPType(t uint8) string {
	switch t {
	case 0x11:
		return "Membership Query"
	case 0x12:
		return "Version 1 Membership Report"
	case 0x16:
		return "Version 2 Membership Report"
	case 0x17:
		return "Leave Group"
	case 0x22:
		return "Version 3 Membership Report"
	default:
		if t == 0 {
			return "—"
		}
		return fmt.Sprintf("Type(0x%02X)", t)
	}
}

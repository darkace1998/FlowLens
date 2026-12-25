package collector

import (
	"container/list"
	"encoding/binary"
	"net"
	"sync"
	"time"

	"github.com/darkace1998/FlowLens/internal/model"
)

// Information Element IDs from the IANA IPFIX registry
// (https://www.iana.org/assignments/ipfix). NetFlow v9 field types share the
// same numbering for every element used here, so both decoders use this table.
const (
	ieOctetDeltaCount            = 1
	iePacketDeltaCount           = 2
	ieProtocolIdentifier         = 4
	ieIPClassOfService           = 5
	ieTCPControlBits             = 6
	ieSourceTransportPort        = 7
	ieSourceIPv4Address          = 8
	ieSourceIPv4PrefixLength     = 9
	ieIngressInterface           = 10
	ieDestinationTransportPort   = 11
	ieDestinationIPv4Address     = 12
	ieDestinationIPv4PrefixLen   = 13
	ieEgressInterface            = 14
	ieIPNextHopIPv4Address       = 15
	ieBgpSourceAsNumber          = 16
	ieBgpDestinationAsNumber     = 17
	ieFlowEndSysUpTime           = 21
	ieFlowStartSysUpTime         = 22
	ieSourceIPv6Address          = 27
	ieDestinationIPv6Address     = 28
	ieSourceIPv6PrefixLength     = 29
	ieDestinationIPv6PrefixLen   = 30
	ieFlowLabelIPv6              = 31
	ieICMPTypeCodeIPv4           = 32 // type*256 + code
	ieIGMPType                   = 33
	ieSamplingInterval           = 34
	ieMinimumTTL                 = 52
	ieSourceMacAddress           = 56
	ieVlanID                     = 58
	ieIPNextHopIPv6Address       = 62
	ieDestinationMacAddress      = 80
	ieOctetTotalCount            = 85
	iePacketTotalCount           = 86
	ieICMPTypeCodeIPv6           = 139 // type*256 + code
	ieFlowStartSeconds           = 150
	ieFlowEndSeconds             = 151
	ieFlowStartMilliseconds      = 152
	ieFlowEndMilliseconds        = 153
	ieFlowStartMicroseconds      = 154 // NTP timestamp format
	ieFlowEndMicroseconds        = 155 // NTP timestamp format
	ieFlowStartNanoseconds       = 156 // NTP timestamp format
	ieFlowEndNanoseconds         = 157 // NTP timestamp format
	ieSystemInitTimeMilliseconds = 160
	ieFlowDurationMilliseconds   = 161
	ieFlowDurationMicroseconds   = 162
	ieICMPTypeIPv4               = 176
	ieICMPCodeIPv4               = 177
	ieICMPTypeIPv6               = 178
	ieICMPCodeIPv6               = 179
	ieTCPSequenceNumber          = 184
	ieTCPAcknowledgementNumber   = 185
	ieTCPWindowSize              = 186
	ieIPHeaderLength             = 189
	ieTotalLengthIPv4            = 190
	ieIPTTL                      = 192
	ieUDPMessageLength           = 205
	ieIsMulticast                = 206
	ieIPTotalLength              = 224
	iePostNATSourceIPv4Address   = 225
	iePostNATDestIPv4Address     = 226
	iePostNAPTSourcePort         = 227
	iePostNAPTDestinationPort    = 228
	ieNatEvent                   = 230
	ieInitiatorOctets            = 231
	ieResponderOctets            = 232
	iePostNATSourceIPv6Address   = 281
	iePostNATDestIPv6Address     = 282
	ieInitiatorPackets           = 298
	ieResponderPackets           = 299
	ieObservationTimeSeconds     = 322
	ieObservationTimeMillisecs   = 323
	ieJitterMilliseconds         = 385 // rfc3550JitterMilliseconds
	ieJitterMicroseconds         = 386 // rfc3550JitterMicroseconds
	ieJitterNanoseconds          = 387 // rfc3550JitterNanoseconds

	// There is no standard element for TCP retransmission, out-of-order or loss
	// counts. Those come from packet captures and the heuristic analyzer.
)

const (
	// variableLength marks a template field whose length is carried in-band.
	variableLength = 65535

	// Bounds on template state. Template contents come from unauthenticated
	// UDP, so memory use must not depend on what a sender chooses to announce.
	maxTemplates      = 4096
	maxTemplateFields = 1024

	// maxFlowDuration is a sanity limit; longer durations mean the exporter's
	// start or end timestamp was unset or corrupt.
	maxFlowDuration = 366 * 24 * time.Hour
)

// templateField describes one field in a NetFlow v9 or IPFIX template record.
type templateField struct {
	ID            uint16
	Length        uint16
	EnterpriseNum uint32
	IsEnterprise  bool
}

// flowTemplate is a parsed data-record template.
type flowTemplate struct {
	Fields []templateField
	// NATEventOnly is true for NAT-logging templates (RFC 8158): they carry
	// natEvent and no traffic counters, so their records are not flows.
	NATEventOnly bool
}

// newFlowTemplate builds a template and derives its record semantics.
func newFlowTemplate(fields []templateField) *flowTemplate {
	var natEvent, counters bool
	for _, f := range fields {
		if f.IsEnterprise {
			continue
		}
		switch f.ID {
		case ieNatEvent:
			natEvent = true
		case ieOctetDeltaCount, iePacketDeltaCount, ieOctetTotalCount, iePacketTotalCount,
			ieInitiatorOctets, ieResponderOctets, ieInitiatorPackets, ieResponderPackets:
			counters = true
		}
	}
	return &flowTemplate{Fields: fields, NATEventOnly: natEvent && !counters}
}

// templateKey identifies a template. Template IDs are only unique per exporter
// and observation domain (v9: source ID), so all three are part of the key.
type templateKey struct {
	Exporter   [16]byte
	DomainID   uint32
	TemplateID uint16
}

func newTemplateKey(exporter net.IP, domainID uint32, templateID uint16) templateKey {
	k := templateKey{DomainID: domainID, TemplateID: templateID}
	copy(k.Exporter[:], exporter.To16())
	return k
}

type templateEntry struct {
	key  templateKey
	tmpl *flowTemplate
}

// TemplateCache stores NetFlow v9 or IPFIX templates. It holds a bounded number
// of entries; when full, the template that was announced longest ago is dropped
// (exporters re-announce templates periodically over UDP).
type TemplateCache struct {
	mu      sync.RWMutex
	entries map[templateKey]*list.Element
	order   *list.List // front = most recently announced
}

// NewTemplateCache creates an empty template cache.
func NewTemplateCache() *TemplateCache {
	return &TemplateCache{
		entries: make(map[templateKey]*list.Element),
		order:   list.New(),
	}
}

// entryOf returns the entry held by an element of TemplateCache.order, which
// contains nothing else.
func entryOf(el *list.Element) *templateEntry {
	e, _ := el.Value.(*templateEntry)
	return e
}

func (c *TemplateCache) get(key templateKey) *flowTemplate {
	c.mu.RLock()
	defer c.mu.RUnlock()
	if el, ok := c.entries[key]; ok {
		return entryOf(el).tmpl
	}
	return nil
}

func (c *TemplateCache) set(key templateKey, tmpl *flowTemplate) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if el, ok := c.entries[key]; ok {
		entryOf(el).tmpl = tmpl
		c.order.MoveToFront(el)
		return
	}
	c.entries[key] = c.order.PushFront(&templateEntry{key: key, tmpl: tmpl})
	if c.order.Len() > maxTemplates {
		oldest := c.order.Back()
		c.order.Remove(oldest)
		delete(c.entries, entryOf(oldest).key)
	}
}

func (c *TemplateCache) remove(key templateKey) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if el, ok := c.entries[key]; ok {
		c.order.Remove(el)
		delete(c.entries, key)
	}
}

// store saves a parsed template, treating an empty one as a withdrawal.
func (c *TemplateCache) store(key templateKey, fields []templateField) {
	switch {
	case len(fields) == 0:
		c.remove(key)
	case len(fields) <= maxTemplateFields:
		c.set(key, newFlowTemplate(fields))
	}
}

// exportHeader carries the packet-level context needed to decode data records.
type exportHeader struct {
	exporterIP net.IP
	exportTime time.Time
	sysUptime  uint32 // milliseconds since boot at export time (v9 only)
	hasUptime  bool
}

// decodeDataRecords decodes every complete record in a data (flow) set.
func decodeDataRecords(data []byte, tmpl *flowTemplate, hdr exportHeader) []model.Flow {
	if tmpl == nil || tmpl.NATEventOnly {
		return nil
	}

	var flows []model.Flow //nolint:prealloc // record size may be variable
	for len(data) > 0 {
		rec := flowRecord{flow: model.Flow{ExporterIP: hdr.exporterIP}}
		n, ok := rec.decode(data, tmpl)
		if !ok || n == 0 {
			break // trailing padding or a zero-length template
		}
		data = data[n:]
		flows = append(flows, rec.finish(hdr))
	}
	return flows
}

// Precision ranks for timestamps; the most precise value available wins.
const (
	precisionNone = iota
	precisionObservation
	precisionSeconds
	precisionMillis
	precisionSubMilli
)

// recordTime is a timestamp together with how precisely it was reported.
type recordTime struct {
	t         time.Time
	precision int
}

func (rt *recordTime) set(t time.Time, precision int) {
	if precision > rt.precision {
		rt.t, rt.precision = t, precision
	}
}

// counter is an optional counter value.
type counter struct {
	value uint64
	set   bool
}

func (c *counter) put(v uint64) { c.value, c.set = v, true }

// add accumulates v, saturating instead of wrapping.
func (c *counter) add(v uint64) {
	c.set = true
	if c.value+v < c.value {
		c.value = ^uint64(0)
		return
	}
	c.value += v
}

// firstSet returns the first counter that was present, or 0.
func firstSet(counters ...counter) uint64 {
	for _, c := range counters {
		if c.set {
			return c.value
		}
	}
	return 0
}

// flowRecord accumulates the fields of one data record.
type flowRecord struct {
	flow model.Flow

	start, end                          recordTime
	upStart, upEnd                      counter
	duration                            time.Duration
	bytesDelta, bytesTotal, bytesBiflow counter
	pktsDelta, pktsTotal, pktsBiflow    counter
	samplingInterval                    uint32
	hasTTL, hasICMPDetail               bool
}

// decode reads one record and returns the bytes consumed. ok is false when data
// ends before the record is complete.
func (r *flowRecord) decode(data []byte, tmpl *flowTemplate) (n int, ok bool) {
	for _, field := range tmpl.Fields {
		length := int(field.Length)
		if field.Length == variableLength {
			// RFC 7011 §7: one length byte, or 255 followed by two.
			if n >= len(data) {
				return 0, false
			}
			length = int(data[n])
			n++
			if length == 255 {
				if n+2 > len(data) {
					return 0, false
				}
				length = int(binary.BigEndian.Uint16(data[n:]))
				n += 2
			}
		}
		if n+length > len(data) {
			return 0, false
		}
		if !field.IsEnterprise {
			r.apply(field.ID, data[n:n+length])
		}
		n += length
	}
	return n, true
}

// apply maps a single field value onto the record. Values of an unexpected
// length are ignored; integers may use reduced-size encoding (RFC 7011 §6.2).
func (r *flowRecord) apply(id uint16, data []byte) {
	if len(data) == 0 {
		return
	}
	f := &r.flow
	switch id {
	// Addressing
	case ieSourceIPv4Address:
		setIP(&f.SrcAddr, data, net.IPv4len)
	case ieDestinationIPv4Address:
		setIP(&f.DstAddr, data, net.IPv4len)
	case ieSourceIPv6Address:
		setIP(&f.SrcAddr, data, net.IPv6len)
	case ieDestinationIPv6Address:
		setIP(&f.DstAddr, data, net.IPv6len)
	case ieSourceTransportPort:
		f.SrcPort = uint16(readUintN(data))
	case ieDestinationTransportPort:
		f.DstPort = uint16(readUintN(data))
	case ieProtocolIdentifier:
		f.Protocol = uint8(readUintN(data))
	case ieSourceIPv4PrefixLength, ieSourceIPv6PrefixLength:
		// Dual-stack templates send both; the unused one is zero.
		if v := uint8(readUintN(data)); v != 0 {
			f.SrcMask = v
		}
	case ieDestinationIPv4PrefixLen, ieDestinationIPv6PrefixLen:
		if v := uint8(readUintN(data)); v != 0 {
			f.DstMask = v
		}
	case ieIPNextHopIPv4Address:
		setIP(&f.Gateway, data, net.IPv4len)
	case ieIPNextHopIPv6Address:
		setIP(&f.Gateway, data, net.IPv6len)
	case ieBgpSourceAsNumber:
		f.SrcAS = uint32(readUintN(data))
	case ieBgpDestinationAsNumber:
		f.DstAS = uint32(readUintN(data))
	case ieIngressInterface:
		f.InputIface = uint32(readUintN(data))
	case ieEgressInterface:
		f.OutputIface = uint32(readUintN(data))
	case ieIsMulticast:
		f.IsMulticast = data[len(data)-1] != 0

	// Counters
	case ieOctetDeltaCount:
		r.bytesDelta.put(readUintN(data))
	case iePacketDeltaCount:
		r.pktsDelta.put(readUintN(data))
	case ieOctetTotalCount:
		r.bytesTotal.put(readUintN(data))
	case iePacketTotalCount:
		r.pktsTotal.put(readUintN(data))
	case ieInitiatorOctets, ieResponderOctets:
		r.bytesBiflow.add(readUintN(data))
	case ieInitiatorPackets, ieResponderPackets:
		r.pktsBiflow.add(readUintN(data))
	case ieSamplingInterval:
		r.samplingInterval = uint32(readUintN(data))

	// Timing
	case ieFlowStartSysUpTime:
		r.upStart.put(readUintN(data))
	case ieFlowEndSysUpTime:
		r.upEnd.put(readUintN(data))
	case ieFlowStartSeconds:
		r.start.set(time.Unix(int64(uint32(readUintN(data))), 0), precisionSeconds)
	case ieFlowEndSeconds:
		r.end.set(time.Unix(int64(uint32(readUintN(data))), 0), precisionSeconds)
	case ieFlowStartMilliseconds:
		r.start.set(time.UnixMilli(int64(readUintN(data))), precisionMillis)
	case ieFlowEndMilliseconds:
		r.end.set(time.UnixMilli(int64(readUintN(data))), precisionMillis)
	case ieFlowStartMicroseconds, ieFlowStartNanoseconds:
		if len(data) == 8 {
			r.start.set(ntpTime(data), precisionSubMilli)
		}
	case ieFlowEndMicroseconds, ieFlowEndNanoseconds:
		if len(data) == 8 {
			r.end.set(ntpTime(data), precisionSubMilli)
		}
	case ieObservationTimeSeconds:
		t := time.Unix(int64(uint32(readUintN(data))), 0)
		r.start.set(t, precisionObservation)
		r.end.set(t, precisionObservation)
	case ieObservationTimeMillisecs:
		t := time.UnixMilli(int64(readUintN(data)))
		r.start.set(t, precisionObservation)
		r.end.set(t, precisionObservation)
	case ieFlowDurationMilliseconds:
		r.duration = time.Duration(uint32(readUintN(data))) * time.Millisecond
	case ieFlowDurationMicroseconds:
		r.duration = time.Duration(uint32(readUintN(data))) * time.Microsecond
	case ieSystemInitTimeMilliseconds:
		f.SysInitTime = time.UnixMilli(int64(readUintN(data)))

	// IP header
	case ieIPClassOfService:
		f.ToS = uint8(readUintN(data))
	case ieFlowLabelIPv6:
		f.IPv6FlowLabel = uint32(readUintN(data)) & 0xFFFFF
	case ieIPTTL:
		f.TTL = uint8(readUintN(data))
		r.hasTTL = true
	case ieMinimumTTL:
		if !r.hasTTL {
			f.TTL = uint8(readUintN(data))
		}
	case ieIPHeaderLength:
		f.IPHeaderLength = uint8(readUintN(data))
	case ieTotalLengthIPv4, ieIPTotalLength:
		if v := readUintN(data); v > 0xFFFF {
			f.IPTotalLength = 0xFFFF
		} else if v != 0 {
			f.IPTotalLength = uint16(v)
		}

	// Transport headers
	case ieTCPControlBits:
		f.TCPFlags = data[len(data)-1] // 1 or 2 bytes; the low byte has the flags
	case ieTCPSequenceNumber:
		f.TCPSeqNum = uint32(readUintN(data))
	case ieTCPAcknowledgementNumber:
		f.TCPAckNum = uint32(readUintN(data))
	case ieTCPWindowSize:
		f.TCPWindowSize = uint16(readUintN(data))
	case ieUDPMessageLength:
		f.UDPLength = uint16(readUintN(data))
	case ieICMPTypeCodeIPv4, ieICMPTypeCodeIPv6:
		if v := uint16(readUintN(data)); v != 0 && !r.hasICMPDetail {
			f.ICMPType, f.ICMPCode = uint8(v>>8), uint8(v)
		}
	case ieICMPTypeIPv4, ieICMPTypeIPv6:
		f.ICMPType = uint8(readUintN(data))
		r.hasICMPDetail = true
	case ieICMPCodeIPv4, ieICMPCodeIPv6:
		f.ICMPCode = uint8(readUintN(data))
		r.hasICMPDetail = true
	case ieIGMPType:
		f.IGMPType = uint8(readUintN(data))
	case ieJitterMilliseconds:
		f.JitterMicros = int64(uint32(readUintN(data))) * 1000
	case ieJitterMicroseconds:
		f.JitterMicros = int64(uint32(readUintN(data)))
	case ieJitterNanoseconds:
		f.JitterMicros = int64(uint32(readUintN(data))) / 1000

	// Layer 2
	case ieSourceMacAddress:
		setMAC(&f.SrcMAC, data)
	case ieDestinationMacAddress:
		setMAC(&f.DstMAC, data)
	case ieVlanID:
		f.VLAN = uint16(readUintN(data))

	// NAT (RFC 8158)
	case iePostNATSourceIPv4Address:
		setIP(&f.NatSrcAddr, data, net.IPv4len)
	case iePostNATDestIPv4Address:
		setIP(&f.NatDstAddr, data, net.IPv4len)
	case iePostNATSourceIPv6Address:
		setIP(&f.NatSrcAddr, data, net.IPv6len)
	case iePostNATDestIPv6Address:
		setIP(&f.NatDstAddr, data, net.IPv6len)
	case iePostNAPTSourcePort:
		f.NatSrcPort = uint16(readUintN(data))
	case iePostNAPTDestinationPort:
		f.NatDstPort = uint16(readUintN(data))
	case ieNatEvent:
		f.NatEvents = uint32(readUintN(data))
	}
}

// finish resolves counters and timing once every field has been read.
func (r *flowRecord) finish(hdr exportHeader) model.Flow {
	f := &r.flow

	// Counter precedence avoids double counting when an exporter sends the same
	// traffic in several representations.
	f.Bytes = firstSet(r.bytesDelta, r.bytesTotal, r.bytesBiflow)
	f.Packets = firstSet(r.pktsDelta, r.pktsTotal, r.pktsBiflow)
	scaleSampled(f, r.samplingInterval)

	var upDuration time.Duration
	if r.upStart.set && r.upEnd.set {
		upDuration, _ = uptimeDelta(uint32(r.upEnd.value), uint32(r.upStart.value))
	}

	// Duration, most precise source first.
	switch {
	case r.start.precision > precisionObservation && r.end.precision > precisionObservation:
		f.Duration = saneDuration(r.end.t.Sub(r.start.t))
	case r.duration > 0:
		f.Duration = saneDuration(r.duration)
	default:
		f.Duration = saneDuration(upDuration)
	}

	// The timestamp is the flow end time when the exporter reports one.
	f.Timestamp = hdr.exportTime
	if r.end.precision != precisionNone {
		f.Timestamp = r.end.t
	} else if r.upEnd.set {
		if hdr.hasUptime {
			if age, ok := uptimeDelta(hdr.sysUptime, uint32(r.upEnd.value)); ok {
				f.Timestamp = hdr.exportTime.Add(-age)
			}
		} else if !f.SysInitTime.IsZero() {
			f.Timestamp = f.SysInitTime.Add(time.Duration(uint32(r.upEnd.value)) * time.Millisecond)
		}
	}

	// 0.0.0.0 and :: mean "not applicable" for these optional addresses.
	for _, ip := range []*net.IP{&f.Gateway, &f.NatSrcAddr, &f.NatDstAddr} {
		if *ip != nil && ip.IsUnspecified() {
			*ip = nil
		}
	}

	f.Classify()
	return *f
}

// scaleSampled multiplies counters by the sampling interval so sampled exports
// estimate real traffic volume.
func scaleSampled(f *model.Flow, interval uint32) {
	f.Bytes = saturatingMulUint64(f.Bytes, interval)
	f.Packets = saturatingMulUint64(f.Packets, interval)
}

// uptimeDelta returns later-earlier for two 32-bit millisecond uptimes. The
// counters wrap every 49.7 days, so the subtraction is modular; a difference of
// more than half the range means the values are out of order.
func uptimeDelta(later, earlier uint32) (time.Duration, bool) {
	d := later - earlier
	if d >= 1<<31 {
		return 0, false
	}
	return time.Duration(d) * time.Millisecond, true
}

// saneDuration discards negative and implausibly long durations.
func saneDuration(d time.Duration) time.Duration {
	if d < 0 || d > maxFlowDuration {
		return 0
	}
	return d
}

// ntpTime converts a 64-bit NTP timestamp (RFC 7011 §6.1.9–6.1.10).
func ntpTime(data []byte) time.Time {
	const ntpToUnix = 2208988800 // seconds between 1900 and 1970
	sec := int64(binary.BigEndian.Uint32(data[0:4])) - ntpToUnix
	nsec := (uint64(binary.BigEndian.Uint32(data[4:8])) * uint64(time.Second)) >> 32
	return time.Unix(sec, int64(nsec))
}

// setIP copies an address of the expected length. An all-zero value never
// replaces an address that is already set: dual-stack templates carry both
// families and zero the one that does not apply.
func setIP(dst *net.IP, data []byte, length int) {
	if len(data) != length {
		return
	}
	ip := net.IP(append([]byte(nil), data...))
	if *dst != nil && ip.IsUnspecified() {
		return
	}
	*dst = ip
}

func setMAC(dst *net.HardwareAddr, data []byte) {
	if len(data) == 6 {
		*dst = net.HardwareAddr(append([]byte(nil), data...))
	}
}

// readUintN reads a big-endian unsigned integer of 0–8 bytes.
// An empty slice returns 0; slices longer than 8 bytes return 0.
func readUintN(data []byte) uint64 {
	if len(data) > 8 {
		return 0
	}
	var v uint64
	for _, b := range data {
		v = v<<8 | uint64(b)
	}
	return v
}

// saturatingMulUint64 multiplies v by m, clamping at the maximum value. A
// multiplier of 0 or 1 leaves v unchanged.
func saturatingMulUint64(v uint64, m uint32) uint64 {
	if v == 0 || m <= 1 {
		return v
	}
	if v > ^uint64(0)/uint64(m) {
		return ^uint64(0)
	}
	return v * uint64(m)
}

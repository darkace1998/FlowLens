package collector

import (
	"encoding/binary"
	"fmt"
	"net"
	"time"

	"github.com/darkace1998/FlowLens/internal/model"
	"github.com/darkace1998/FlowLens/internal/packet"
)

// sFlow v5 constants (RFC 3176 / sFlow v5 spec).
const (
	sflowVersion5                  = 5
	sflowDatagramMinLen            = 28 // version(4)+agentAddr(8)+subAgentID(4)+seqNo(4)+uptime(4)+numSamples(4)
	sflowSampleTypeFlow            = 1  // enterprise=0, format=1 — flow sample
	sflowSampleTypeCounter         = 2  // enterprise=0, format=2 — counter sample
	sflowSampleTypeExpandedFlow    = 3  // enterprise=0, format=3 — expanded flow sample
	sflowSampleTypeExpandedCounter = 4  // enterprise=0, format=4 — expanded counter sample
	sflowRawPacketHeader           = 1  // enterprise=0, format=1 — raw packet header record
	sflowGenericIfCounters         = 1  // enterprise=0, format=1 — generic interface counters
)

// sFlow record layout constants.
const (
	// IPv4 / IPv6 address types in sFlow agent address field.
	sflowAddrTypeIPv4 = 1
	sflowAddrTypeIPv6 = 2

	// Ethernet protocol for raw packet header.
	sflowHeaderProtocolEthernet = 1

	// sFlow raw packet header record fields.
	sflowRawHeaderMinLen = 16 // headerProtocol(4)+frameLength(4)+strippedBytes(4)+headerLength(4)

	// sFlow flow sample header sizes.
	sflowFlowSampleHeaderLen         = 32 // Standard flow sample header
	sflowExpandedFlowSampleHeaderLen = 44 // Expanded flow sample header

	// sFlow counter sample header sizes.
	sflowCounterSampleHeaderLen         = 12 // Standard counter sample header
	sflowExpandedCounterSampleHeaderLen = 16 // Expanded counter sample header

	// sFlow sample/record type header size (type + length fields).
	sflowSampleRecordHeaderLen = 8

	// sFlow enterprise/format bit masks.
	sflowFormatMask  = 0xFFF      // Bottom 12 bits for sample format
	sflowIfIndexMask = 0x3FFFFFFF // Mask to strip format bits from interface indices

	// Generic interface counters record size (sFlow v5 spec).
	sflowGenericIfCountersLen = 88
)

// sflowFormat extracts the enterprise (top 20 bits) and format (bottom 12 bits)
// from an sFlow sample/record type field.
func sflowFormat(rawType uint32) (enterprise uint32, format uint32) {
	return rawType >> 12, rawType & sflowFormatMask
}

// SFlowCounterSample represents a decoded sFlow counter sample for interface utilization.
type SFlowCounterSample struct {
	IfIndex     uint32
	IfType      uint32
	IfSpeed     uint64
	IfDirection uint32 // 0=unknown, 1=full-duplex, 2=half-duplex, 3=in, 4=out
	IfStatus    uint32 // bit0=ifAdminStatus, bit1=ifOperStatus
	InOctets    uint64
	InPackets   uint32
	InErrors    uint32
	InDrops     uint32
	OutOctets   uint64
	OutPackets  uint32
	OutErrors   uint32
	OutDrops    uint32
	AgentIP     net.IP
	Timestamp   time.Time
}

// CounterHandler is a callback for decoded sFlow counter samples.
type CounterHandler func(counters []SFlowCounterSample)

// DecodeSFlow decodes an sFlow v5 datagram and returns flow records and counter samples.
// exporterIP is the source IP of the UDP packet (the sFlow agent).
func DecodeSFlow(data []byte, exporterIP net.IP) ([]model.Flow, []SFlowCounterSample, error) {
	if len(data) < sflowDatagramMinLen {
		return nil, nil, fmt.Errorf("sflow: packet too short: %d bytes", len(data))
	}

	version := binary.BigEndian.Uint32(data[0:4])
	if version != sflowVersion5 {
		return nil, nil, fmt.Errorf("sflow: unsupported version %d (expected 5)", version)
	}

	// Agent address: type(4) + addr(4 or 16)
	addrType := binary.BigEndian.Uint32(data[4:8])
	var agentIP net.IP
	var offset int
	switch addrType {
	case sflowAddrTypeIPv4:
		if len(data) < 12+16 {
			return nil, nil, fmt.Errorf("sflow: truncated agent address")
		}
		agentIP = make(net.IP, net.IPv4len)
		copy(agentIP, data[8:12])
		offset = 12
	case sflowAddrTypeIPv6:
		if len(data) < 24+16 {
			return nil, nil, fmt.Errorf("sflow: truncated agent address")
		}
		agentIP = make(net.IP, net.IPv6len)
		copy(agentIP, data[8:24])
		offset = 24
	default:
		return nil, nil, fmt.Errorf("sflow: unknown agent address type %d", addrType)
	}

	if len(data) < offset+16 {
		return nil, nil, fmt.Errorf("sflow: truncated datagram header")
	}

	// subAgentID := binary.BigEndian.Uint32(data[offset : offset+4])
	// seqNumber  := binary.BigEndian.Uint32(data[offset+4 : offset+8])
	// sysUptime  := binary.BigEndian.Uint32(data[offset+8 : offset+12])
	numSamples := binary.BigEndian.Uint32(data[offset+12 : offset+16])
	offset += 16

	now := time.Now()

	var flows []model.Flow
	var counters []SFlowCounterSample

	for i := uint32(0); i < numSamples; i++ {
		if len(data) < offset+sflowSampleRecordHeaderLen {
			break
		}

		sampleTypeRaw := binary.BigEndian.Uint32(data[offset : offset+4])
		sampleLen := binary.BigEndian.Uint32(data[offset+4 : offset+8])
		offset += sflowSampleRecordHeaderLen

		if uint64(offset)+uint64(sampleLen) > uint64(len(data)) {
			break
		}

		sampleData := data[offset : offset+int(sampleLen)]
		offset += int(sampleLen)

		// Extract enterprise and format: enterprise = top 20 bits, format = bottom 12 bits
		enterprise, format := sflowFormat(sampleTypeRaw)

		if enterprise != 0 {
			continue // skip vendor-specific samples
		}

		switch format {
		case sflowSampleTypeFlow:
			fs := decodeSFlowFlowSample(sampleData, exporterIP, now, false)
			flows = append(flows, fs...)

		case sflowSampleTypeExpandedFlow:
			fs := decodeSFlowFlowSample(sampleData, exporterIP, now, true)
			flows = append(flows, fs...)

		case sflowSampleTypeCounter:
			cs := decodeSFlowCounterSample(sampleData, agentIP, now, false)
			counters = append(counters, cs...)

		case sflowSampleTypeExpandedCounter:
			cs := decodeSFlowCounterSample(sampleData, agentIP, now, true)
			counters = append(counters, cs...)
		}
	}

	return flows, counters, nil
}

// decodeSFlowFlowSample decodes a single sFlow flow sample (standard or expanded).
func decodeSFlowFlowSample(data []byte, exporterIP net.IP, ts time.Time, expanded bool) []model.Flow {
	// Standard flow sample header:
	//   seqNo(4) + sourceIDTypeIndex(4) + samplingRate(4) + samplePool(4) + drops(4) +
	//   input(4) + output(4) + numRecords(4) = 32 bytes
	// Expanded flow sample header:
	//   seqNo(4) + srcIDType(4) + srcIDIndex(4) + samplingRate(4) + samplePool(4) + drops(4) +
	//   inputFormat(4) + inputValue(4) + outputFormat(4) + outputValue(4) + numRecords(4) = 44 bytes

	var minLen int
	if expanded {
		minLen = sflowExpandedFlowSampleHeaderLen
	} else {
		minLen = sflowFlowSampleHeaderLen
	}

	if len(data) < minLen {
		return nil
	}

	var samplingRate uint32
	var inputIface, outputIface uint32
	var numRecords uint32
	var off int

	if expanded {
		samplingRate = binary.BigEndian.Uint32(data[12:16])
		// inputFormat := binary.BigEndian.Uint32(data[24:28])
		inputIface = binary.BigEndian.Uint32(data[28:32])
		// outputFormat := binary.BigEndian.Uint32(data[32:36])
		outputIface = binary.BigEndian.Uint32(data[36:40])
		numRecords = binary.BigEndian.Uint32(data[40:44])
		off = sflowExpandedFlowSampleHeaderLen
	} else {
		samplingRate = binary.BigEndian.Uint32(data[8:12])
		inputIface = binary.BigEndian.Uint32(data[20:24])
		outputIface = binary.BigEndian.Uint32(data[24:28])
		numRecords = binary.BigEndian.Uint32(data[28:32])
		off = sflowFlowSampleHeaderLen

		// In standard flow sample, input/output encode format in top 2 bits
		inputIface = inputIface & sflowIfIndexMask
		outputIface = outputIface & sflowIfIndexMask
	}

	// Cap the preallocation by the number of records that could actually fit
	// in the remaining data — numRecords is attacker-controlled and must not
	// drive a huge allocation.
	maxRecords := (len(data) - off) / sflowSampleRecordHeaderLen
	prealloc := maxRecords
	if int64(numRecords) < int64(maxRecords) {
		prealloc = int(numRecords)
	}
	flows := make([]model.Flow, 0, prealloc)

	for r := uint32(0); r < numRecords; r++ {
		if len(data) < off+sflowSampleRecordHeaderLen {
			break
		}

		recordTypeRaw := binary.BigEndian.Uint32(data[off : off+4])
		recordLen := binary.BigEndian.Uint32(data[off+4 : off+8])
		off += sflowSampleRecordHeaderLen

		if uint64(off)+uint64(recordLen) > uint64(len(data)) {
			break
		}

		recordData := data[off : off+int(recordLen)]
		off += int(recordLen)

		recEnterprise, recFormat := sflowFormat(recordTypeRaw)

		if recEnterprise != 0 || recFormat != sflowRawPacketHeader {
			continue
		}

		f, ok := decodeSFlowRawPacketHeader(recordData, ts)
		if !ok {
			continue
		}

		// Apply sampling rate multiplier to byte/packet counts.
		scaleSampled(&f, samplingRate)

		f.InputIface = inputIface
		f.OutputIface = outputIface
		f.ExporterIP = exporterIP
		f.Classify()

		flows = append(flows, f)
	}

	return flows
}

// decodeSFlowRawPacketHeader decodes a raw packet header record into a Flow.
func decodeSFlowRawPacketHeader(data []byte, ts time.Time) (model.Flow, bool) {
	// Raw packet header record:
	//   headerProtocol(4) + frameLength(4) + strippedBytes(4) + headerLength(4) + header(variable)
	if len(data) < sflowRawHeaderMinLen {
		return model.Flow{}, false
	}

	headerProtocol := binary.BigEndian.Uint32(data[0:4])
	frameLength := binary.BigEndian.Uint32(data[4:8])
	// strippedBytes := binary.BigEndian.Uint32(data[8:12])
	headerLen := binary.BigEndian.Uint32(data[12:16])

	if uint64(len(data)) < sflowRawHeaderMinLen+uint64(headerLen) {
		return model.Flow{}, false
	}

	headerData := data[sflowRawHeaderMinLen : sflowRawHeaderMinLen+int(headerLen)]

	if headerProtocol != sflowHeaderProtocolEthernet {
		return model.Flow{}, false
	}

	f, ok := packet.Decode(headerData)
	if !ok {
		return model.Flow{}, false
	}
	f.Timestamp = ts
	f.Bytes = uint64(frameLength) // the sampled header is truncated; use the wire length
	return f, true
}

// decodeSFlowCounterSample decodes counter records from an sFlow counter sample.
func decodeSFlowCounterSample(data []byte, agentIP net.IP, ts time.Time, expanded bool) []SFlowCounterSample {
	// Standard counter sample header:
	//   seqNo(4) + sourceIDTypeIndex(4) + numRecords(4) = 12 bytes
	// Expanded counter sample header:
	//   seqNo(4) + srcIDType(4) + srcIDIndex(4) + numRecords(4) = 16 bytes

	var minLen int
	var numRecords uint32
	var off int

	if expanded {
		minLen = sflowExpandedCounterSampleHeaderLen
		if len(data) < minLen {
			return nil
		}
		numRecords = binary.BigEndian.Uint32(data[12:16])
		off = sflowExpandedCounterSampleHeaderLen
	} else {
		minLen = sflowCounterSampleHeaderLen
		if len(data) < minLen {
			return nil
		}
		numRecords = binary.BigEndian.Uint32(data[8:12])
		off = sflowCounterSampleHeaderLen
	}

	// Cap the preallocation by the number of records that could actually fit
	// in the remaining data — numRecords is attacker-controlled.
	maxRecords := (len(data) - off) / sflowSampleRecordHeaderLen
	prealloc := maxRecords
	if int64(numRecords) < int64(maxRecords) {
		prealloc = int(numRecords)
	}
	counters := make([]SFlowCounterSample, 0, prealloc)

	for r := uint32(0); r < numRecords; r++ {
		if len(data) < off+sflowSampleRecordHeaderLen {
			break
		}

		recordTypeRaw := binary.BigEndian.Uint32(data[off : off+4])
		recordLen := binary.BigEndian.Uint32(data[off+4 : off+8])
		off += sflowSampleRecordHeaderLen

		if uint64(off)+uint64(recordLen) > uint64(len(data)) {
			break
		}

		recordData := data[off : off+int(recordLen)]
		off += int(recordLen)

		recEnterprise, recFormat := sflowFormat(recordTypeRaw)

		if recEnterprise != 0 || recFormat != sflowGenericIfCounters {
			continue
		}

		// Generic interface counters record: see sflowGenericIfCountersLen (88 bytes).
		if len(recordData) < sflowGenericIfCountersLen {
			continue
		}

		cs := SFlowCounterSample{
			IfIndex:     binary.BigEndian.Uint32(recordData[0:4]),
			IfType:      binary.BigEndian.Uint32(recordData[4:8]),
			IfSpeed:     binary.BigEndian.Uint64(recordData[8:16]),
			IfDirection: binary.BigEndian.Uint32(recordData[16:20]),
			IfStatus:    binary.BigEndian.Uint32(recordData[20:24]),
			InOctets:    binary.BigEndian.Uint64(recordData[24:32]),
			InPackets: binary.BigEndian.Uint32(recordData[32:36]) +
				binary.BigEndian.Uint32(recordData[36:40]) +
				binary.BigEndian.Uint32(recordData[40:44]),
			InDrops:   binary.BigEndian.Uint32(recordData[44:48]),
			InErrors:  binary.BigEndian.Uint32(recordData[48:52]),
			OutOctets: binary.BigEndian.Uint64(recordData[56:64]),
			OutPackets: binary.BigEndian.Uint32(recordData[64:68]) +
				binary.BigEndian.Uint32(recordData[68:72]) +
				binary.BigEndian.Uint32(recordData[72:76]),
			OutDrops:  binary.BigEndian.Uint32(recordData[76:80]),
			OutErrors: binary.BigEndian.Uint32(recordData[80:84]),
			AgentIP:   agentIP,
			Timestamp: ts,
		}

		counters = append(counters, cs)
	}

	return counters
}

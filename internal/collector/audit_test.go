package collector

import (
	"encoding/binary"
	"net"
	"strconv"
	"testing"
	"time"

	"github.com/darkace1998/FlowLens/internal/config"
	"github.com/darkace1998/FlowLens/internal/model"
)

// decodeOneIPFIX sends a single record described by (id, value) pairs.
func decodeOneIPFIX(t *testing.T, elems ...any) model.Flow {
	t.Helper()
	fields := make([]templateField, 0, len(elems)/2)
	var rec []byte
	for i := 0; i < len(elems); i += 2 {
		v := elems[i+1].([]byte)
		fields = append(fields, templateField{ID: uint16(elems[i].(int)), Length: uint16(len(v))})
		rec = append(rec, v...)
	}
	pkt := buildIPFIXPacket(1, 1700000000, buildIPFIXTemplateSet(256, fields), buildIPFIXDataSet(256, rec))
	flows, err := DecodeIPFIX(pkt, net.IPv4(10, 0, 0, 1), NewTemplateCache())
	if err != nil {
		t.Fatal(err)
	}
	if len(flows) != 1 {
		t.Fatalf("got %d flows, want 1", len(flows))
	}
	return flows[0]
}

func be32(v uint32) []byte { return binary.BigEndian.AppendUint32(nil, v) }
func be64(v uint64) []byte { return binary.BigEndian.AppendUint64(nil, v) }

// The element numbers below are literals on purpose: they pin the decoder to
// the IANA registry rather than to our own constants.
func TestInformationElementNumbers(t *testing.T) {
	f := decodeOneIPFIX(t,
		32, []byte{3, 1}, // icmpTypeCodeIPv4
		33, []byte{0x16}, // igmpType
		31, []byte{0x0A, 0xBC, 0xDE}, // flowLabelIPv6, reduced to 3 bytes
		184, be32(111), // tcpSequenceNumber
		185, be32(222), // tcpAcknowledgementNumber
		186, []byte{0x10, 0x00}, // tcpWindowSize
		189, []byte{20}, // ipHeaderLength
		192, []byte{57}, // ipTTL
		205, []byte{0, 99}, // udpMessageLength
		206, []byte{1}, // isMulticast
		224, be64(1400), // ipTotalLength
		387, be32(2_500_000), // rfc3550JitterNanoseconds
	)
	if f.ICMPType != 3 || f.ICMPCode != 1 {
		t.Errorf("ICMP = %d/%d, want 3/1", f.ICMPType, f.ICMPCode)
	}
	if f.IGMPType != 0x16 || f.IPv6FlowLabel != 0xABCDE || f.TCPSeqNum != 111 || f.TCPAckNum != 222 ||
		f.TCPWindowSize != 4096 || f.IPHeaderLength != 20 || f.TTL != 57 || f.UDPLength != 99 ||
		!f.IsMulticast || f.IPTotalLength != 1400 {
		t.Errorf("unexpected header fields: %+v", f)
	}
	if f.JitterMicros != 2500 {
		t.Errorf("JitterMicros = %d, want 2500", f.JitterMicros)
	}
}

// Elements that used to be mistaken for something else must be ignored.
func TestUnrelatedElementsAreIgnored(t *testing.T) {
	f := decodeOneIPFIX(t,
		18, []byte{192, 0, 2, 1}, // bgpNextHopIPv4Address, not a TCP ack
		19, []byte{0, 9}, // postMCastPacketDeltaCount, not a TCP window
		35, []byte{2}, // samplingAlgorithm, not an IP header length
		36, []byte{0, 60}, // flowActiveTimeout, not a UDP length
		37, []byte{0, 15}, // flowIdleTimeout, not an IGMP type
		213, []byte{1}, // exportInterface, not isMulticast
		321, be64(77), // relativeError, not retransmissions
	)
	if f.TCPAckNum != 0 || f.TCPWindowSize != 0 || f.IPHeaderLength != 0 || f.UDPLength != 0 ||
		f.IGMPType != 0 || f.IsMulticast || f.Retransmissions != 0 {
		t.Errorf("unrelated elements leaked into the flow: %+v", f)
	}
}

func TestSamplingIntervalScalesCounters(t *testing.T) {
	f := decodeOneIPFIX(t, 1, be32(1000), 2, be32(10), 34, be32(100))
	if f.Bytes != 100_000 || f.Packets != 1000 {
		t.Errorf("IPFIX: bytes=%d packets=%d, want 100000/1000", f.Bytes, f.Packets)
	}

	pkt := buildNFV5Packet(1)
	binary.BigEndian.PutUint16(pkt[22:24], 0x4000|10) // packet-interval mode, 1 in 10
	flows, err := DecodeNetFlowV5(pkt, net.IPv4(10, 0, 0, 1))
	if err != nil {
		t.Fatal(err)
	}
	if flows[0].Bytes != 150_000 || flows[0].Packets != 1000 {
		t.Errorf("v5: bytes=%d packets=%d, want 150000/1000", flows[0].Bytes, flows[0].Packets)
	}
}

// Two exporters commonly share domain 0 and template 256 with different layouts.
func TestTemplatesAreScopedToExporter(t *testing.T) {
	cache := NewTemplateCache()
	a, b := net.IPv4(10, 0, 0, 1), net.IPv4(10, 0, 0, 2)

	send := func(exporter net.IP, id uint16) {
		pkt := buildIPFIXPacket(0, 1700000000, buildIPFIXTemplateSet(256, []templateField{{ID: id, Length: 2}}))
		if _, err := DecodeIPFIX(pkt, exporter, cache); err != nil {
			t.Fatal(err)
		}
	}
	send(a, ieSourceTransportPort)
	send(b, ieDestinationTransportPort)

	flows, err := DecodeIPFIX(buildIPFIXPacket(0, 1700000000, buildIPFIXDataSet(256, []byte{0, 80})), a, cache)
	if err != nil || len(flows) != 1 {
		t.Fatalf("flows=%d err=%v", len(flows), err)
	}
	if flows[0].SrcPort != 80 || flows[0].DstPort != 0 {
		t.Errorf("exporter A decoded with exporter B's template: %d→%d", flows[0].SrcPort, flows[0].DstPort)
	}
}

func TestTemplateCacheIsBounded(t *testing.T) {
	cache := NewTemplateCache()
	fields := []templateField{{ID: ieSourceTransportPort, Length: 2}}
	keep := newTemplateKey(net.IPv4(10, 0, 0, 1), 0, 256)
	cache.store(keep, fields)
	for i := 0; i < maxTemplates*2; i++ {
		cache.store(newTemplateKey(net.IPv4(10, 0, 0, 2), uint32(i), 256), fields)
		if i%1000 == 0 {
			cache.store(keep, fields) // re-announced, as real exporters do
		}
	}
	if got := len(cache.entries); got != maxTemplates || cache.order.Len() != got {
		t.Errorf("entries=%d order=%d, want %d", got, cache.order.Len(), maxTemplates)
	}
	if cache.get(keep) == nil {
		t.Error("a regularly refreshed template was evicted")
	}
	cache.store(keep, nil)
	if cache.get(keep) != nil {
		t.Error("an empty template must withdraw the definition")
	}
}

func TestUptimeWraparound(t *testing.T) {
	pkt := buildNFV5Packet(1)
	binary.BigEndian.PutUint32(pkt[4:8], 2000)                      // uptime: wrapped 2 s ago
	binary.BigEndian.PutUint32(pkt[nfv5HeaderSize+24:], 0xFFFFFC18) // first: 1 s before the wrap
	binary.BigEndian.PutUint32(pkt[nfv5HeaderSize+28:], 1000)       // last: 1 s after the wrap
	flows, err := DecodeNetFlowV5(pkt, net.IPv4(10, 0, 0, 1))
	if err != nil {
		t.Fatal(err)
	}
	if flows[0].Duration != 2*time.Second {
		t.Errorf("Duration = %v, want 2s", flows[0].Duration)
	}
	if want := time.Unix(1700000000-1, 0); !flows[0].Timestamp.Equal(want) {
		t.Errorf("Timestamp = %v, want %v", flows[0].Timestamp, want)
	}
}

func TestIPFIXTiming(t *testing.T) {
	const ntpOffset = 2208988800
	ntp := func(unixSec, frac uint32) []byte { return append(be32(unixSec+ntpOffset), be32(frac)...) }
	f := decodeOneIPFIX(t, 154, ntp(1_600_000_000, 0), 155, ntp(1_600_000_001, 1<<31))
	if f.Duration != 1500*time.Millisecond || !f.Timestamp.Equal(time.Unix(1_600_000_001, 5e8)) {
		t.Errorf("NTP timestamps: duration=%v timestamp=%v", f.Duration, f.Timestamp)
	}

	f = decodeOneIPFIX(t, 160, be64(1_600_000_000_000), 22, be32(1000), 21, be32(4000))
	if f.Duration != 3*time.Second || !f.Timestamp.Equal(time.Unix(1_600_000_004, 0)) {
		t.Errorf("uptime + init time: duration=%v timestamp=%v", f.Duration, f.Timestamp)
	}

	// Corrupt values must not produce negative or absurd durations.
	f = decodeOneIPFIX(t, 152, be64(0), 153, be64(1<<63))
	if f.Duration != 0 {
		t.Errorf("corrupt timestamps: duration=%v, want 0", f.Duration)
	}
}

func TestPlausibleTimestamp(t *testing.T) {
	now := time.Now()
	for _, tc := range []struct {
		name string
		ts   time.Time
		kept bool
	}{
		{"recent", now.Add(-time.Minute), true},
		{"slightly ahead", now.Add(time.Minute), true},
		{"far future", now.Add(time.Hour), false},
		{"year 300000", time.UnixMilli(1 << 53), false},
		{"unset clock", time.Unix(300, 0), false},
	} {
		got := plausibleTimestamp(tc.ts, now)
		if kept := got.Equal(tc.ts); kept != tc.kept {
			t.Errorf("%s: kept=%v, want %v", tc.name, kept, tc.kept)
		}
	}
}

func TestCollectorBindAddress(t *testing.T) {
	c := New(config.CollectorConfig{BindAddress: "127.0.0.1"}, nil)
	done := make(chan error, 1)
	go func() { done <- c.Start() }()
	for i := 0; c.Addr() == nil && i < 200; i++ {
		time.Sleep(5 * time.Millisecond)
	}
	addr, ok := c.Addr().(*net.UDPAddr)
	if !ok || !addr.IP.Equal(net.IPv4(127, 0, 0, 1)) {
		t.Errorf("listening on %v, want 127.0.0.1", c.Addr())
	}
	c.Stop()
	if err := <-done; err != nil {
		t.Error(err)
	}
}

// Stop before Start must not leave listeners running.
func TestCollectorStopBeforeStart(t *testing.T) {
	c := New(config.CollectorConfig{}, nil)
	c.Stop()
	done := make(chan error, 1)
	go func() { done <- c.Start() }()
	select {
	case err := <-done:
		if err != nil {
			t.Error(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Start kept running after Stop")
	}
}

// A busy sFlow port used to be a mere warning, so counters and samples were
// silently missing.
func TestStart_SFlowPortInUse(t *testing.T) {
	busy, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer busy.Close()
	_, port, _ := net.SplitHostPort(busy.LocalAddr().String())
	p, _ := strconv.Atoi(port)
	c := New(config.CollectorConfig{BindAddress: "127.0.0.1", SFlowPort: p}, func([]model.Flow) {})
	time.AfterFunc(2*time.Second, c.Stop) // do not hang if Start succeeds
	if err := c.Start(); err == nil {
		t.Error("Start succeeded although the sFlow port is in use")
	}
}

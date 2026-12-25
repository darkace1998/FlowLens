package web

import (
	"time"

	"github.com/darkace1998/FlowLens/internal/model"
	"github.com/darkace1998/FlowLens/internal/util"
)

// SessionEntry represents a bidirectional flow session (conversation).
type SessionEntry struct {
	SrcAddr    string
	DstAddr    string
	SrcPort    uint16
	DstPort    uint16
	Protocol   string
	Proto      uint8
	Bytes      uint64
	Packets    uint64
	FlowCount  int
	BytesStr   string
	PktsStr    string
	FirstSeen  time.Time
	LastSeen   time.Time
	Duration   string
	Throughput string
	AppProto   string
	Retrans    uint32
	OOO        uint32
	Loss       uint32
	TCPFlags   string
}

// buildSessions merges the two directions of each conversation. Sessions are
// sorted by bytes, largest first.
func buildSessions(flows []model.Flow) (sessions []SessionEntry, totalBytes, totalPackets uint64) {
	type sessKey struct {
		lo, hi         string
		loPort, hiPort uint16
		proto          uint8
	}
	type sessAgg struct {
		SessionEntry
		flags uint8
	}
	agg := make(map[sessKey]*sessAgg)

	for i := range flows {
		f := &flows[i]
		src := model.SafeIPString(f.SrcAddr)
		dst := model.SafeIPString(f.DstAddr)
		k := sessKey{lo: src, hi: dst, loPort: f.SrcPort, hiPort: f.DstPort, proto: f.Protocol}
		if src > dst || (src == dst && f.SrcPort > f.DstPort) {
			k = sessKey{lo: dst, hi: src, loPort: f.DstPort, hiPort: f.SrcPort, proto: f.Protocol}
		}

		// Timestamp is the end of the flow.
		start := f.Timestamp.Add(-f.Duration)
		a, ok := agg[k]
		if !ok {
			app, _ := flowApp(f)
			a = &sessAgg{SessionEntry: SessionEntry{
				SrcAddr: src, DstAddr: dst, SrcPort: f.SrcPort, DstPort: f.DstPort,
				Proto: f.Protocol, AppProto: app, FirstSeen: start, LastSeen: f.Timestamp,
			}}
			agg[k] = a
		}
		a.Bytes += f.Bytes
		a.Packets += f.Packets
		a.FlowCount++
		a.Retrans += f.Retransmissions
		a.OOO += f.OutOfOrder
		a.Loss += f.PacketLoss
		a.flags |= f.TCPFlags
		if start.Before(a.FirstSeen) {
			a.FirstSeen = start
		}
		if f.Timestamp.After(a.LastSeen) {
			a.LastSeen = f.Timestamp
		}
	}

	sessions = make([]SessionEntry, 0, len(agg))
	for _, a := range agg {
		e := a.SessionEntry
		dur := e.LastSeen.Sub(e.FirstSeen)
		e.Protocol = model.ProtocolName(e.Proto)
		e.BytesStr = util.FormatBytes(e.Bytes)
		e.PktsStr = util.FormatCount(e.Packets)
		e.Duration = formatUptime(dur)
		if dur > 0 {
			e.Throughput = formatBPS(e.Bytes, dur)
		}
		e.TCPFlags = model.FormatTCPFlags(a.flags)
		sessions = append(sessions, e)
		totalBytes += e.Bytes
		totalPackets += e.Packets
	}
	sortByBytes(sessions, func(e SessionEntry) uint64 { return e.Bytes })
	return sessions, totalBytes, totalPackets
}

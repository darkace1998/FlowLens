package web

import (
	"net"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/darkace1998/FlowLens/internal/model"
)

// flowMatcher reports whether a flow passes one filter.
type flowMatcher func(f *model.Flow) bool

// flowFilter is a parsed set of flow-explorer filters. A flow has to pass all
// of them.
type flowFilter struct {
	params   url.Values // the filters that are set, as entered
	invalid  []string   // names of parameters whose value could not be parsed
	matchers []flowMatcher
}

// errorMessage describes invalid filter values; it is empty if there are none.
func (ff flowFilter) errorMessage() string {
	if len(ff.invalid) == 0 {
		return ""
	}
	return "Invalid filter value for: " + strings.Join(ff.invalid, ", ")
}

// hasAdvanced reports whether a filter from the form's advanced section is set.
func (ff flowFilter) hasAdvanced() bool {
	for name := range ff.params {
		switch name {
		case "ip", "src_ip", "dst_ip", "port", "protocol", "app_proto", "app_cat",
			"bytes_min", "bytes_max", "start", "end":
		default:
			return true
		}
	}
	return false
}

// newFlowFilter parses the filter parameters of a query. Unknown parameters are
// ignored. ifaceNames maps ifIndex to the configured interface names.
func newFlowFilter(q url.Values, ifaceNames map[string]string) flowFilter {
	ff := flowFilter{params: url.Values{}}

	add := func(name string, parse func(v string) (flowMatcher, bool)) {
		v := strings.TrimSpace(q.Get(name))
		if v == "" {
			return
		}
		ff.params.Set(name, v)
		if m, ok := parse(v); ok {
			ff.matchers = append(ff.matchers, m)
		} else {
			ff.invalid = append(ff.invalid, name)
		}
	}
	addIP := func(name string, match func(f *model.Flow, in func(net.IP) bool) bool) {
		add(name, func(v string) (flowMatcher, bool) {
			in, ok := parseIPFilter(v)
			return func(f *model.Flow) bool { return match(f, in) }, ok
		})
	}
	addUint := func(name string, bits int, match func(f *model.Flow, n uint64) bool) {
		add(name, func(v string) (flowMatcher, bool) {
			n, err := strconv.ParseUint(v, 10, bits)
			return func(f *model.Flow) bool { return match(f, n) }, err == nil
		})
	}
	addTime := func(name string, match func(f *model.Flow, t time.Time) bool) {
		add(name, func(v string) (flowMatcher, bool) {
			t, ok := parseTimeFilter(v)
			return func(f *model.Flow) bool { return match(f, t) }, ok
		})
	}
	addText := func(name string, field func(f *model.Flow) string) {
		add(name, func(v string) (flowMatcher, bool) {
			return func(f *model.Flow) bool { return strings.EqualFold(field(f), v) }, true
		})
	}
	addMAC := func(name string, field func(f *model.Flow) net.HardwareAddr) {
		add(name, func(v string) (flowMatcher, bool) {
			mac, err := net.ParseMAC(v)
			return func(f *model.Flow) bool { return field(f).String() == mac.String() }, err == nil
		})
	}
	addIface := func(name string, field func(f *model.Flow) uint32) {
		add(name, func(v string) (flowMatcher, bool) {
			indexes := parseInterface(v, ifaceNames)
			return func(f *model.Flow) bool { return indexes[field(f)] }, len(indexes) > 0
		})
	}

	addIP("ip", func(f *model.Flow, in func(net.IP) bool) bool { return in(f.SrcAddr) || in(f.DstAddr) })
	addIP("src_ip", func(f *model.Flow, in func(net.IP) bool) bool { return in(f.SrcAddr) })
	addIP("dst_ip", func(f *model.Flow, in func(net.IP) bool) bool { return in(f.DstAddr) })
	addIP("exporter", func(f *model.Flow, in func(net.IP) bool) bool { return in(f.ExporterIP) })
	addUint("port", 16, func(f *model.Flow, n uint64) bool { return uint64(f.SrcPort) == n || uint64(f.DstPort) == n })
	add("protocol", func(v string) (flowMatcher, bool) {
		proto, ok := parseProtocol(v)
		return func(f *model.Flow) bool { return f.Protocol == proto }, ok
	})
	addText("app_proto", func(f *model.Flow) string { app, _ := flowApp(f); return app })
	addText("app_cat", func(f *model.Flow) string { _, cat := flowApp(f); return cat })
	addTime("start", func(f *model.Flow, t time.Time) bool { return !f.Timestamp.Before(t) })
	addTime("end", func(f *model.Flow, t time.Time) bool { return !f.Timestamp.After(t) })
	addUint("bytes_min", 64, func(f *model.Flow, n uint64) bool { return f.Bytes >= n })
	addUint("bytes_max", 64, func(f *model.Flow, n uint64) bool { return f.Bytes <= n })

	add("tcp_flags", func(v string) (flowMatcher, bool) {
		flags, ok := parseTCPFlags(v)
		return func(f *model.Flow) bool { return f.TCPFlags == flags }, ok
	})
	addUint("tos", 8, func(f *model.Flow, n uint64) bool { return uint64(f.ToS) == n })
	addIface("in_iface", func(f *model.Flow) uint32 { return f.InputIface })
	addIface("out_iface", func(f *model.Flow) uint32 { return f.OutputIface })
	addUint("src_as", 32, func(f *model.Flow, n uint64) bool { return uint64(f.SrcAS) == n })
	addUint("dst_as", 32, func(f *model.Flow, n uint64) bool { return uint64(f.DstAS) == n })
	addMAC("src_mac", func(f *model.Flow) net.HardwareAddr { return f.SrcMAC })
	addMAC("dst_mac", func(f *model.Flow) net.HardwareAddr { return f.DstMAC })
	addUint("vlan", 16, func(f *model.Flow, n uint64) bool { return uint64(f.VLAN) == n })
	add("ether_type", func(v string) (flowMatcher, bool) {
		et, ok := parseEtherType(v)
		return func(f *model.Flow) bool { return f.EtherType == et }, ok
	})

	// Times are in microseconds; 63 bits because the fields are signed.
	addUint("rtt_min", 63, func(f *model.Flow, n uint64) bool { return f.RTTMicros >= int64(n) })
	addUint("rtt_max", 63, func(f *model.Flow, n uint64) bool { return f.RTTMicros <= int64(n) })
	addUint("retrans_min", 32, func(f *model.Flow, n uint64) bool { return uint64(f.Retransmissions) >= n })
	addUint("ooo_min", 32, func(f *model.Flow, n uint64) bool { return uint64(f.OutOfOrder) >= n })
	addUint("loss_min", 32, func(f *model.Flow, n uint64) bool { return uint64(f.PacketLoss) >= n })
	addUint("jitter_min", 63, func(f *model.Flow, n uint64) bool { return f.JitterMicros >= int64(n) })
	addUint("jitter_max", 63, func(f *model.Flow, n uint64) bool { return f.JitterMicros <= int64(n) })
	add("mos_min", func(v string) (flowMatcher, bool) {
		n, err := strconv.ParseFloat(v, 32)
		return func(f *model.Flow) bool { return f.MOS >= float32(n) }, err == nil
	})
	return ff
}

// filterFlows returns the flows that pass every filter. An invalid filter value
// matches nothing, so that a typo is never mistaken for "no filter".
func filterFlows(flows []model.Flow, ff flowFilter) []model.Flow {
	if len(ff.invalid) > 0 {
		return nil
	}
	if len(ff.matchers) == 0 {
		return flows
	}
	result := make([]model.Flow, 0, len(flows))
next:
	for i := range flows {
		for _, match := range ff.matchers {
			if !match(&flows[i]) {
				continue next
			}
		}
		result = append(result, flows[i])
	}
	return result
}

// flowApp returns a flow's application protocol and category, classifying it on
// the fly if that has not been done yet.
func flowApp(f *model.Flow) (app, category string) {
	if f.AppProto != "" {
		return f.AppProto, f.AppCat
	}
	app = model.AppProtocol(f.Protocol, f.SrcPort, f.DstPort)
	return app, model.AppCategory(app)
}

// parseProtocol accepts an IP protocol number or a name as shown in the UI.
func parseProtocol(s string) (uint8, bool) {
	if n, err := strconv.ParseUint(s, 10, 8); err == nil {
		return uint8(n), true
	}
	for n := range 256 {
		if strings.EqualFold(model.ProtocolName(uint8(n)), s) {
			return uint8(n), true
		}
	}
	return 0, false
}

// parseInterface resolves an interface index, a default name such as "if3" or a
// configured name to the matching indexes. The result is empty if nothing matches.
func parseInterface(s string, names map[string]string) map[uint32]bool {
	indexes := make(map[uint32]bool)
	for key, name := range names {
		if strings.EqualFold(name, s) {
			if n, err := strconv.ParseUint(key, 10, 32); err == nil {
				indexes[uint32(n)] = true
			}
		}
	}
	if len(indexes) == 0 {
		if n, err := strconv.ParseUint(strings.TrimPrefix(strings.ToLower(s), "if"), 10, 32); err == nil {
			indexes[uint32(n)] = true
		}
	}
	return indexes
}

// parseTCPFlags accepts flag names ("SYN,ACK") or a hexadecimal value ("0x12").
func parseTCPFlags(s string) (uint8, bool) {
	s = strings.ToUpper(s)
	if hex, ok := strings.CutPrefix(s, "0X"); ok {
		n, err := strconv.ParseUint(hex, 16, 8)
		return uint8(n), err == nil
	}
	bits := map[string]uint8{
		"FIN": 0x01, "SYN": 0x02, "RST": 0x04, "PSH": 0x08,
		"ACK": 0x10, "URG": 0x20, "ECE": 0x40, "CWR": 0x80,
	}
	var flags uint8
	for _, name := range strings.FieldsFunc(s, func(r rune) bool { return strings.ContainsRune(", |+", r) }) {
		bit, ok := bits[name]
		if !ok {
			return 0, false
		}
		flags |= bit
	}
	return flags, flags != 0
}

// parseEtherType parses an EtherType filter value: hex with a 0x prefix
// (e.g. "0x0800") or plain decimal (e.g. "2048").
func parseEtherType(s string) (uint16, bool) {
	base := 10
	if hex, ok := strings.CutPrefix(strings.ToLower(strings.TrimSpace(s)), "0x"); ok {
		s, base = hex, 16
	}
	n, err := strconv.ParseUint(strings.TrimSpace(s), base, 16)
	return uint16(n), err == nil
}

// parseTimeFilter parses a time-range filter value. Accepts RFC3339 as well as the
// naive formats produced by <input type="datetime-local"> ("2006-01-02T15:04[:05]"),
// which are interpreted as UTC, like every time shown in the UI.
func parseTimeFilter(s string) (time.Time, bool) {
	for _, layout := range []string{time.RFC3339, "2006-01-02T15:04:05", "2006-01-02T15:04"} {
		if t, err := time.Parse(layout, s); err == nil {
			return t, true
		}
	}
	return time.Time{}, false
}

// parseIPFilter parses an address filter: a full IP, a CIDR ("10.0.0.0/8") or a
// partial dotted quad ("10.0.1" means 10.0.1.0/24). A flow without an address is
// treated as 0.0.0.0, which is how it is displayed.
func parseIPFilter(s string) (func(net.IP) bool, bool) {
	if ip := net.ParseIP(s); ip != nil {
		return func(addr net.IP) bool { return ip.Equal(addrOrZero(addr)) }, true
	}
	_, ipNet, err := net.ParseCIDR(s)
	if err != nil {
		octets := strings.Split(strings.TrimSuffix(s, "."), ".")
		if len(octets) > 3 {
			return nil, false
		}
		bits := strconv.Itoa(len(octets) * 8)
		for len(octets) < 4 {
			octets = append(octets, "0")
		}
		if _, ipNet, err = net.ParseCIDR(strings.Join(octets, ".") + "/" + bits); err != nil {
			return nil, false
		}
	}
	return func(addr net.IP) bool { return ipNet.Contains(addrOrZero(addr)) }, true
}

func addrOrZero(ip net.IP) net.IP {
	if ip == nil {
		return net.IPv4zero
	}
	return ip
}

// matchIP reports whether ip matches a filter in parseIPFilter's format.
func matchIP(ip net.IP, filter string) bool {
	match, ok := parseIPFilter(filter)
	return ok && match(ip)
}

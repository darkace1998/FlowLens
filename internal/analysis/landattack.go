package analysis

import (
	"fmt"
	"sort"
	"time"

	"github.com/darkace1998/FlowLens/internal/config"
	"github.com/darkace1998/FlowLens/internal/logging"
	"github.com/darkace1998/FlowLens/internal/model"
	"github.com/darkace1998/FlowLens/internal/storage"
)

// LandAttackDetector identifies traffic where the source and destination
// IP addresses are identical. This is typically indicative of a spoofed
// LAND attack attempting to cause a denial of service.
type LandAttackDetector struct{}

func (LandAttackDetector) Name() string { return "LAND Attack Detector" }

// Analyze returns advisories about potential LAND attacks (src == dst).
func (LandAttackDetector) Analyze(store storage.Storage, cfg config.AnalysisConfig) []Advisory {
	flows, err := store.Recent(queryWindow(cfg), 0)
	if err != nil {
		logging.Default().Error("LandAttackDetector: failed to query flows: %v", err)
		return nil
	}
	if len(flows) == 0 {
		return nil
	}

	// Group by target IP to avoid spamming the same advisory repeatedly
	// if an attack sends multiple packets.
	type attackStats struct {
		Packets uint64
		Bytes   uint64
	}
	attacks := make(map[string]*attackStats)

	for _, f := range flows {
		// Loopback hosts legitimately talk to themselves, and unknown addresses
		// are not evidence of anything.
		if len(f.SrcAddr) == 0 || len(f.DstAddr) == 0 {
			continue
		}
		if f.SrcAddr.IsLoopback() || f.DstAddr.IsLoopback() {
			continue
		}
		if f.SrcAddr.IsUnspecified() || f.DstAddr.IsUnspecified() {
			continue
		}

		if f.SrcAddr.Equal(f.DstAddr) {
			ipStr := model.SafeIPString(f.SrcAddr)
			if s, ok := attacks[ipStr]; ok {
				s.Packets += f.Packets
				s.Bytes += f.Bytes
			} else {
				attacks[ipStr] = &attackStats{
					Packets: f.Packets,
					Bytes:   f.Bytes,
				}
			}
		}
	}

	if len(attacks) == 0 {
		return nil
	}

	ips := make([]string, 0, len(attacks))
	for ip := range attacks {
		ips = append(ips, ip)
	}
	sort.Slice(ips, func(i, j int) bool {
		return attacks[ips[i]].Packets > attacks[ips[j]].Packets
	})
	if len(ips) > 10 {
		ips = ips[:10]
	}

	now := time.Now()
	advisories := make([]Advisory, 0, len(ips))

	for _, ip := range ips {
		stats := attacks[ip]
		advisories = append(advisories, Advisory{
			Severity:  CRITICAL,
			Timestamp: now,
			Title:     fmt.Sprintf("LAND Attack Detected: %s", ip),
			Description: fmt.Sprintf(
				"%d packets (%d bytes) were detected where the source and destination IP addresses are identically %s. "+
					"This is highly indicative of a spoofed LAND attack.",
				stats.Packets, stats.Bytes, ip,
			),
			Action: "Investigate the network segment for IP spoofing. Ensure anti-spoofing (BCP38) and drop rules for same-source-destination traffic are in place.",
		})
	}

	return advisories
}

package analysis

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/darkace1998/FlowLens/internal/config"
	"github.com/darkace1998/FlowLens/internal/model"
	"github.com/darkace1998/FlowLens/internal/storage"
)

func storeWith(flows ...model.Flow) storage.Storage {
	rb := storage.NewRingBuffer(len(flows) + 1)
	_ = rb.Insert(flows)
	return rb
}

// scriptedAnalyzer returns a different result on each run.
type scriptedAnalyzer struct {
	runs [][]Advisory
	n    *int
}

func (scriptedAnalyzer) Name() string { return "scripted" }
func (s scriptedAnalyzer) Analyze(storage.Storage, config.AnalysisConfig) []Advisory {
	r := s.runs[*s.n]
	*s.n++
	return r
}

func TestEngine_EscalationUpdatesAndNotifies(t *testing.T) {
	var sent []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		var p webhookPayload
		if err := json.Unmarshal(body, &p); err != nil {
			t.Error(err)
		}
		for _, a := range p.Advisories {
			sent = append(sent, a.Severity)
		}
	}))
	defer srv.Close()

	first := time.Now().Add(-time.Hour)
	adv := func(sev Severity, desc string) Advisory {
		return Advisory{Title: "x", Severity: sev, Description: desc, Timestamp: first}
	}
	n := 0
	e := NewEngine(config.AnalysisConfig{WebhookURL: srv.URL}, storage.NewRingBuffer(1), scriptedAnalyzer{n: &n, runs: [][]Advisory{
		{adv(WARNING, "a"), adv(WARNING, "duplicate")},
		{adv(WARNING, "b")},
		{adv(CRITICAL, "c")},
		{adv(WARNING, "d")},
	}})
	for range 4 {
		e.runAll()
	}
	got := e.Advisories()
	if len(got) != 1 || got[0].Severity != WARNING || got[0].Description != "d" || !got[0].Timestamp.Equal(first) {
		t.Errorf("advisories = %+v", got)
	}
	if s := strings.Join(sent, ","); s != "WARNING,CRITICAL" {
		t.Errorf("webhook received %q, want one initial message and one escalation", s)
	}
}

func TestEngine_ZeroIntervalDoesNotPanic(t *testing.T) {
	e := NewEngine(config.AnalysisConfig{}, storage.NewRingBuffer(1))
	e.Start()
	e.Stop()
}

func TestWebhookHostHidesToken(t *testing.T) {
	if got := webhookHost("https://hooks.slack.com/services/T0/B0/secret"); got != "hooks.slack.com" {
		t.Errorf("webhookHost = %q", got)
	}
}

func TestSuspiciousFlags_IgnoresCompletedConnections(t *testing.T) {
	flows := make([]model.Flow, 0, 4)
	for _, flags := range []uint8{0x13, 0x1B, 0x16, 0x1F} { // SYN+FIN+ACK, SYN+RST+ACK, …
		f := makeFlow("10.0.0.1", "10.0.0.2", 1000, 443, 6, 5000, 10)
		f.TCPFlags = flags
		flows = append(flows, f)
	}
	if got := (SuspiciousFlagsDetector{}).Analyze(storeWith(flows...), defaultCfg()); len(got) != 0 {
		t.Errorf("ordinary connections were reported: %+v", got)
	}
}

func TestRSTFlood_IgnoresBulkTransfersEndingInReset(t *testing.T) {
	f := makeFlow("10.0.0.1", "10.0.0.2", 443, 50000, 6, 50_000_000, 50_000)
	f.TCPFlags = 0x1E // SYN, RST, PSH, ACK over the life of the flow
	if got := (RSTFloodDetector{}).Analyze(storeWith(f), defaultCfg()); len(got) != 0 {
		t.Errorf("a single reset was reported as a flood: %+v", got)
	}
}

func TestRetransmission_IgnoresAckStreamOfDownload(t *testing.T) {
	down := makeFlow("10.0.0.1", "10.0.0.2", 443, 50000, 6, 1_500_000, 1000)
	acks := makeFlow("10.0.0.2", "10.0.0.1", 50000, 443, 6, 26_000, 500)
	if got := (RetransmissionDetector{}).Analyze(storeWith(down, acks), defaultCfg()); len(got) != 0 {
		t.Errorf("a healthy download was reported: %+v", got)
	}
}

// Packet captures give one record per packet, so clean packets must count too.
func TestRetransmission_RateUsesAllPackets(t *testing.T) {
	flows := make([]model.Flow, 0, 1000)
	for i := range 1000 {
		f := makeFlow("10.0.0.1", "10.0.0.2", 1000, 443, 6, 1500, 1)
		if i == 0 {
			f.Retransmissions = 1
		}
		flows = append(flows, f)
	}
	if got := (RetransmissionDetector{}).Analyze(storeWith(flows...), defaultCfg()); len(got) != 0 {
		t.Errorf("0.1%% retransmissions were reported: %+v", got)
	}
}

func TestBeaconing_IgnoresReexportedLongConnection(t *testing.T) {
	flows := make([]model.Flow, 0, 20)
	now := time.Now()
	for i := range 20 {
		f := makeFlow("10.0.0.1", "10.0.0.2", 50000, 443, 6, 1000, 10)
		f.Timestamp = now.Add(-time.Duration(20-i) * time.Minute)
		f.Duration = time.Minute
		flows = append(flows, f)
	}
	cfg := defaultCfg()
	cfg.QueryWindow = time.Hour
	if got := (BeaconingDetector{}).Analyze(storeWith(flows...), cfg); len(got) != 0 {
		t.Errorf("one long connection was reported as a beacon: %+v", got)
	}
}

func TestAnomaly_TotalOutage(t *testing.T) {
	cfg := config.AnalysisConfig{Interval: time.Minute, QueryWindow: 10 * time.Minute}
	steady := make([]model.Flow, 0, 8)
	for i := 1; i <= 8; i++ {
		f := makeFlow("10.0.0.1", "10.0.0.2", 1, 2, 6, 50_000, 50)
		f.Timestamp = time.Now().Add(-time.Duration(i)*time.Minute - 5*time.Second)
		steady = append(steady, f)
	}
	got := AnomalyDetector{}.Analyze(storeWith(steady...), cfg)
	if len(got) != 1 || got[0].Title != "Traffic Drop Detected" || got[0].Severity != CRITICAL {
		t.Errorf("total outage: %+v, want a critical drop", got)
	}
	// A network that is quiet most of the time is not having an outage.
	if got := (AnomalyDetector{}).Analyze(storeWith(steady[2], steady[6]), cfg); len(got) != 0 {
		t.Errorf("intermittent traffic: %+v, want none", got)
	}
}

func TestTopTalkers_NegativeCount(t *testing.T) {
	cfg := defaultCfg()
	cfg.TopTalkersCount = -1
	TopTalkers{}.Analyze(storeWith(makeFlow("10.0.0.1", "10.0.0.2", 1, 2, 6, 1, 1)), cfg)
	BuildTopTalkersReport(nil, -1)
}

func TestIPKey(t *testing.T) {
	f := makeFlow("10.0.0.1", "10.0.0.2", 1, 2, 6, 1, 1)
	if ipKey(f.SrcAddr) != ipKey(f.SrcAddr.To4()) {
		t.Error("4- and 16-byte forms must share a key")
	}
	if got := ipKeyString(ipKey(nil)); got != "0.0.0.0" {
		t.Errorf("nil address = %q", got)
	}
	if got := fmt.Sprint(ipKeyString(ipKey(f.SrcAddr))); got != "10.0.0.1" {
		t.Errorf("round trip = %q", got)
	}
}

package capture

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/darkace1998/FlowLens/internal/config"
)

// Deep nesting used to exhaust the stack, which kills the whole process.
func TestCompileBPF_LengthLimit(t *testing.T) {
	if _, err := compileBPF(strings.Repeat("(", 10_000_000)); err == nil {
		t.Error("oversized expression must be rejected")
	}
	depth := maxBPFLength/2 - 2
	if _, err := compileBPF(strings.Repeat("(", depth) + "tcp" + strings.Repeat(")", depth)); err != nil {
		t.Errorf("deep but bounded expression: %v", err)
	}
}

func TestCompileBPF_DirectionRequiresPrimitive(t *testing.T) {
	for _, expr := range []string{"src", "tcp src", "dst and udp", "src greater 100"} {
		if _, err := compileBPF(expr); err == nil {
			t.Errorf("%q must be rejected, not silently ignore the direction", expr)
		}
	}
	if _, err := compileBPF("src or dst port 80"); err != nil {
		t.Errorf("src or dst port 80: %v", err)
	}
}

func TestCompileBPF_LengthIsInclusive(t *testing.T) {
	frame := make([]byte, 100)
	for _, expr := range []string{"greater 100", "less 100"} {
		match, err := compileBPF(expr)
		if err != nil {
			t.Fatal(err)
		}
		if !match(frame) {
			t.Errorf("%q must match a 100-byte frame", expr)
		}
	}
}

func TestSource_StopTwice(t *testing.T) {
	s := NewSource(config.InterfaceConfig{Device: "x"}, nil)
	s.Stop()
	s.Stop()
}

func TestManager_FailedCapture(t *testing.T) {
	m := NewManager(config.CaptureConfig{Dir: t.TempDir()})
	id, err := m.Start("does-not-exist0", "")
	if err != nil {
		t.Fatal(err)
	}
	var s Session
	for i := 0; i < 200; i++ {
		if s = m.Sessions()[0]; s.State == StateStopped {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	if s.State != StateStopped || s.Error == "" {
		t.Fatalf("session = %+v, want stopped with an error", s)
	}
	if err := m.Stop(id); err != nil {
		t.Errorf("stopping a finished session: %v", err)
	}
	if got := m.Sessions()[0].StopTime; !got.Equal(s.StopTime) {
		t.Error("stopping again must not change the stop time")
	}
}

func TestManager_Errors(t *testing.T) {
	m := NewManager(config.CaptureConfig{Dir: t.TempDir()})
	if _, err := m.Start("eth0", "bogus filter"); !errors.Is(err, ErrInvalidFilter) {
		t.Errorf("bad filter: %v", err)
	}
	for _, dev := range []string{"", "../../etc/x", "a/b"} {
		if _, err := m.Start(dev, ""); !errors.Is(err, ErrInvalidDevice) {
			t.Errorf("device %q: %v", dev, err)
		}
	}
	if err := m.Stop("cap-99"); !errors.Is(err, ErrSessionNotFound) {
		t.Errorf("unknown session: %v", err)
	}
}

func TestManager_SessionsNewestFirstAndBounded(t *testing.T) {
	m := NewManager(config.CaptureConfig{Dir: t.TempDir()})
	var last string
	for i := 0; i < maxStoppedSessions+10; i++ {
		id, err := m.Start("does-not-exist0", "")
		if err != nil {
			t.Fatal(err)
		}
		if err := m.Stop(id); err != nil {
			t.Fatal(err)
		}
		last = id
	}
	got := m.Sessions()
	if len(got) > maxStoppedSessions+1 {
		t.Errorf("%d sessions kept, want at most %d", len(got), maxStoppedSessions+1)
	}
	if got[0].ID != last {
		t.Errorf("first session = %s, want the newest (%s)", got[0].ID, last)
	}
}

func TestPcapWriter_PrivateFilesAndRecovery(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "captures")
	pw, err := NewPcapWriter(dir, "x", 65535, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	pw.maxBytes = 100
	if err = pw.WritePacket(make([]byte, 60), time.Now()); err != nil {
		t.Fatal(err)
	}
	files, err := os.ReadDir(dir)
	if err != nil || len(files) != 1 {
		t.Fatalf("files=%d err=%v", len(files), err)
	}
	info, err := files[0].Info()
	if err != nil || info.Mode().Perm() != 0600 {
		t.Errorf("mode = %v, want 0600", info.Mode())
	}

	// A failed rotation must not break the writer for good.
	moved := dir + ".moved"
	if err := os.Rename(dir, moved); err != nil {
		t.Fatal(err)
	}
	if err := pw.WritePacket(make([]byte, 60), time.Now()); err == nil {
		t.Fatal("rotation into a missing directory should fail")
	}
	if err := os.Rename(moved, dir); err != nil {
		t.Fatal(err)
	}
	if err := pw.WritePacket(make([]byte, 60), time.Now()); err != nil {
		t.Errorf("writer did not recover: %v", err)
	}
	if err := pw.Close(); err != nil {
		t.Error(err)
	}
}

func TestReadPcapFlows_CapsPacketCount(t *testing.T) {
	one := buildMinimalPcap()
	header, pkt := one[:24], one[24:]
	if flows, err := ReadPcapFlows(bytes.NewReader(one)); err != nil || len(flows) != 1 {
		t.Skipf("minimal pcap holds no decodable packet (flows=%d err=%v)", len(flows), err)
	}
	data := append(append([]byte{}, header...), bytes.Repeat(pkt, maxPcapFlows+1)...)
	flows, err := ReadPcapFlows(bytes.NewReader(data))
	if !errors.Is(err, ErrPcapTruncated) || len(flows) != maxPcapFlows {
		t.Errorf("flows=%d err=%v, want %d and ErrPcapTruncated", len(flows), err, maxPcapFlows)
	}
}

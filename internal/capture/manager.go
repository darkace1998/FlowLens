package capture

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/darkace1998/FlowLens/internal/config"
	"github.com/darkace1998/FlowLens/internal/logging"
)

// SessionState represents the state of a capture session.
type SessionState string

const (
	StateRunning SessionState = "running"
	StateStopped SessionState = "stopped"
)

// Session represents an active or completed capture session.
type Session struct {
	ID        string
	Device    string
	BPF       string
	SnapLen   int
	State     SessionState
	StartTime time.Time
	StopTime  time.Time
	Packets   int64
	Bytes     int64
	FileName  string // current PCAP file name prefix
	Error     string // why the capture ended early (empty if it did not)
}

// Errors callers can use to tell bad requests from server failures.
var (
	ErrInvalidFilter   = errors.New("invalid BPF filter")
	ErrInvalidDevice   = errors.New("invalid capture device")
	ErrSessionNotFound = errors.New("capture session not found")
)

// maxStoppedSessions is how many finished sessions are remembered for display.
const maxStoppedSessions = 50

// Manager manages packet capture sessions, coordinating between the
// raw packet capture (Source) and PCAP file writing (PcapWriter).
type Manager struct {
	mu       sync.Mutex
	cfg      config.CaptureConfig
	sessions map[string]*activeSession
	counter  int
}

type activeSession struct {
	seq      int // creation order
	session  Session
	source   *Source
	writer   *PcapWriter
	stopOnce sync.Once
}

// NewManager creates a new capture manager.
func NewManager(cfg config.CaptureConfig) *Manager {
	return &Manager{
		cfg:      cfg,
		sessions: make(map[string]*activeSession),
	}
}

// Start begins a new capture session on the specified device with an optional BPF filter.
func (m *Manager) Start(device, bpf string) (string, error) {
	// Validate the BPF filter synchronously so an invalid filter fails the
	// request immediately instead of leaving a dead "running" session behind.
	if bpf != "" {
		if _, err := compileBPF(bpf); err != nil {
			return "", fmt.Errorf("%w: %w", ErrInvalidFilter, err)
		}
	}
	// The name becomes part of the capture file name.
	if device == "" || strings.ContainsAny(device, "/\\\x00") {
		return "", fmt.Errorf("%w: %q", ErrInvalidDevice, device)
	}

	m.mu.Lock()
	defer m.mu.Unlock()

	// Generate session ID.
	m.counter++
	id := fmt.Sprintf("cap-%d", m.counter)

	snapLen := m.cfg.SnapLen
	if snapLen <= 0 {
		snapLen = 65535
	}

	// Create PCAP writer.
	prefix := fmt.Sprintf("%s_%s", id, device)
	writer, err := NewPcapWriter(m.cfg.Dir, prefix, uint32(snapLen), m.cfg.MaxSizeMB, m.cfg.MaxFiles)
	if err != nil {
		return "", fmt.Errorf("capture manager: %w", err)
	}

	// Create a capture source that writes packets to the PCAP file.
	ifCfg := config.InterfaceConfig{
		Name:    id,
		Type:    "mirror",
		Device:  device,
		BPF:     bpf,
		SnapLen: snapLen,
	}

	// The handler writes each packet to the PCAP file.
	// We wrap the source's ProcessPacket to also write raw data to PCAP.
	src := NewSource(ifCfg, nil)

	as := &activeSession{
		seq: m.counter,
		session: Session{
			ID:        id,
			Device:    device,
			BPF:       bpf,
			SnapLen:   snapLen,
			State:     StateRunning,
			StartTime: time.Now(),
			FileName:  prefix,
		},
		source: src,
		writer: writer,
	}

	m.sessions[id] = as

	m.forgetOldSessions()

	// Start capture in a goroutine.
	go func() {
		err := m.runCapture(as)
		if err != nil {
			logging.Default().Error("Capture %s error: %v", id, err)
		}
		m.finish(as, err)
	}()

	return id, nil
}

// forgetOldSessions drops the oldest finished sessions beyond the display
// limit. Their capture files stay on disk. The caller must hold m.mu.
func (m *Manager) forgetOldSessions() {
	var stopped []*activeSession
	for _, as := range m.sessions {
		if as.session.State == StateStopped {
			stopped = append(stopped, as)
		}
	}
	if len(stopped) <= maxStoppedSessions {
		return
	}
	sort.Slice(stopped, func(i, j int) bool { return stopped[i].seq < stopped[j].seq })
	for _, as := range stopped[:len(stopped)-maxStoppedSessions] {
		delete(m.sessions, as.session.ID)
	}
}

// finish stops a session, closes its file and records the outcome. Only the
// first call has an effect, so a stopped session keeps its original stop time.
func (m *Manager) finish(as *activeSession, cause error) {
	as.stopOnce.Do(func() {
		as.source.Stop()
		_ = as.writer.Close() // nolint:errcheck // nothing to do about a failed close

		m.mu.Lock()
		defer m.mu.Unlock()
		as.session.Packets, as.session.Bytes = as.writer.Stats()
		as.session.State = StateStopped
		as.session.StopTime = time.Now()
		if cause != nil {
			as.session.Error = cause.Error()
		}
	})
}

// runCapture performs the actual capture using a raw socket and writes packets
// to the PCAP file.
func (m *Manager) runCapture(as *activeSession) error {
	pcapWriter := as.writer

	handler := func(data []byte, ts time.Time) {
		if err := pcapWriter.WritePacket(data, ts); err != nil {
			if errors.Is(err, ErrPcapWriterClosed) {
				return
			}
			logging.Default().Warn("PCAP write error: %v", err)
		}
	}

	as.source.SetRawHandler(handler)
	return as.source.Start()
}

// Stop stops a capture session. Stopping a finished session is a no-op.
func (m *Manager) Stop(id string) error {
	m.mu.Lock()
	as, ok := m.sessions[id]
	m.mu.Unlock()
	if !ok {
		return fmt.Errorf("%w: %q", ErrSessionNotFound, id)
	}
	m.finish(as, nil)
	return nil
}

// Sessions returns a copy of all capture sessions, newest first.
func (m *Manager) Sessions() []Session {
	m.mu.Lock()
	defer m.mu.Unlock()

	ordered := make([]*activeSession, 0, len(m.sessions))
	for _, as := range m.sessions {
		ordered = append(ordered, as)
	}
	sort.Slice(ordered, func(i, j int) bool { return ordered[i].seq > ordered[j].seq })

	result := make([]Session, 0, len(ordered))
	for _, as := range ordered {
		s := as.session
		if s.State == StateRunning {
			pkts, bytes := as.writer.Stats()
			s.Packets = pkts
			s.Bytes = bytes
		}
		result = append(result, s)
	}
	return result
}

// PcapDir returns the configured capture directory.
func (m *Manager) PcapDir() string {
	return m.cfg.Dir
}

// PcapFiles returns the list of available PCAP files.
func (m *Manager) PcapFiles() ([]PcapFileInfo, error) {
	return ListPcapFiles(m.cfg.Dir)
}

// PcapFilePath returns the full path to a PCAP file, validating it exists in the capture dir.
func (m *Manager) PcapFilePath(name string) (string, error) {
	// Prevent path traversal.
	clean := filepath.Base(name)
	if clean != name || clean == "." || clean == ".." {
		return "", fmt.Errorf("invalid filename: %q", name)
	}

	path := filepath.Join(m.cfg.Dir, clean)
	if _, err := pathStat(path); err != nil {
		return "", fmt.Errorf("pcap file not found: %q", name)
	}
	return path, nil
}

// pathStat wraps os.Stat for testing.
var pathStat = os.Stat

// Interfaces returns the list of interfaces available for capture.
func (m *Manager) Interfaces() []string {
	return m.cfg.Interfaces
}

// StopAll stops all running capture sessions.
func (m *Manager) StopAll() {
	m.mu.Lock()
	var ids []string
	for id, as := range m.sessions {
		if as.session.State == StateRunning {
			ids = append(ids, id)
		}
	}
	m.mu.Unlock()

	for _, id := range ids {
		_ = m.Stop(id)
	}
}

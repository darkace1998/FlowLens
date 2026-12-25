// Package capture provides raw packet capture from mirror/SPAN ports and TAP
// interfaces. Captured packets are decoded into model.Flow records and
// forwarded to a FlowHandler callback, providing the same interface as the
// flow collector.
//
// This implementation uses Go's AF_PACKET raw sockets on Linux. On platforms
// where AF_PACKET is not available, Start returns a descriptive error.
package capture

import (
	"fmt"
	"sync"
	"time"

	"github.com/darkace1998/FlowLens/internal/config"
	"github.com/darkace1998/FlowLens/internal/logging"
	"github.com/darkace1998/FlowLens/internal/model"
	"github.com/darkace1998/FlowLens/internal/packet"
)

// FlowHandler is a callback invoked for each batch of decoded flow records
// derived from captured packets.
type FlowHandler func(flows []model.Flow)

// Source represents a single packet capture source (mirror port or TAP interface).
type Source struct {
	cfg        config.InterfaceConfig
	handler    FlowHandler
	rawHandler func(data []byte, ts time.Time)
	stopCh     chan struct{}
	stopOnce   sync.Once
	wg         sync.WaitGroup
}

// NewSource creates a new packet capture source.
func NewSource(cfg config.InterfaceConfig, handler FlowHandler) *Source {
	return &Source{
		cfg:     cfg,
		handler: handler,
		stopCh:  make(chan struct{}),
	}
}

// SetRawHandler sets a callback for raw packet data.
func (s *Source) SetRawHandler(handler func(data []byte, ts time.Time)) {
	s.rawHandler = handler
}

// Start begins capturing packets on the configured interface.
// It blocks until Stop is called or an error occurs.
func (s *Source) Start() error {
	if s.cfg.Device == "" {
		return fmt.Errorf("capture: device not configured for interface %q", s.cfg.Name)
	}

	snapLen := s.cfg.SnapLen
	if snapLen <= 0 {
		snapLen = 65535
	}

	return s.startCapture(s.cfg.Device, snapLen)
}

// Stop terminates the capture loop. It is safe to call more than once.
func (s *Source) Stop() {
	s.stopOnce.Do(func() { close(s.stopCh) })
	s.wg.Wait()
}

// decodeEthernet parses a raw Ethernet frame and extracts IP flow fields.
// Returns a Flow and true if the packet was successfully decoded, or an empty
// Flow and false otherwise.
func decodeEthernet(data []byte, timestamp time.Time) (model.Flow, bool) {
	f, ok := packet.Decode(data)
	if !ok {
		return model.Flow{}, false
	}
	f.Timestamp = timestamp
	f.Classify()
	return f, true
}

// ProcessPacket decodes a raw Ethernet frame and sends the resulting flow to the handler.
// This is exported for testing and for platform-specific capture implementations.
func (s *Source) ProcessPacket(data []byte, timestamp time.Time) {
	if s.handler == nil {
		return
	}

	f, ok := decodeEthernet(data, timestamp)
	if !ok {
		return
	}

	s.handler([]model.Flow{f})
}

// DeviceName returns the name of the configured capture device.
func (s *Source) DeviceName() string {
	return s.cfg.Device
}

// InterfaceName returns the human-readable name of this capture source.
func (s *Source) InterfaceName() string {
	if s.cfg.Name != "" {
		return s.cfg.Name
	}
	return s.cfg.Device
}

// logger returns the default logger for capture messages.
func logger() *logging.Logger {
	return logging.Default()
}

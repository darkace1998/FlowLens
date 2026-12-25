package collector

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"slices"
	"sync"
	"time"

	"github.com/darkace1998/FlowLens/internal/config"
	"github.com/darkace1998/FlowLens/internal/logging"
	"github.com/darkace1998/FlowLens/internal/model"
)

const (
	// maxDatagramSize is large enough for any UDP payload, so reads never
	// truncate a datagram.
	maxDatagramSize = 65535

	// maxClockSkew is how far ahead of local time an exporter's clock may run
	// before its flow timestamps are considered wrong.
	maxClockSkew = 5 * time.Minute

	// readErrorBackoff keeps a persistent socket error from spinning the CPU.
	readErrorBackoff = 100 * time.Millisecond
)

// minPlausibleTime is the oldest accepted flow timestamp. Devices without NTP
// typically report times shortly after the Unix epoch.
var minPlausibleTime = time.Date(2000, 1, 1, 0, 0, 0, 0, time.UTC)

// FlowHandler is a callback invoked for each batch of decoded flow records.
type FlowHandler func(flows []model.Flow)

// Collector listens for NetFlow/IPFIX packets on UDP and decodes them.
type Collector struct {
	cfg            config.CollectorConfig
	handler        FlowHandler
	counterHandler CounterHandler
	mu             sync.RWMutex // protects conns and sflowConns
	stopOnce       sync.Once
	conns          []*net.UDPConn
	sflowConns     []*net.UDPConn
	nfv9Cache      *TemplateCache
	ipfixCache     *TemplateCache
	limiter        *rateLimiter
	done           chan struct{}  // closed by Stop to halt background goroutines
	wg             sync.WaitGroup // tracks running read loops so Stop can wait for them
}

// New creates a new Collector with the given config and flow handler.
func New(cfg config.CollectorConfig, handler FlowHandler) *Collector {
	if cfg.BufferSize <= 0 {
		cfg.BufferSize = maxDatagramSize
	}
	return &Collector{
		cfg:        cfg,
		handler:    handler,
		nfv9Cache:  NewTemplateCache(),
		ipfixCache: NewTemplateCache(),
		limiter:    newRateLimiter(cfg.RateLimit),
		done:       make(chan struct{}),
	}
}

// SetCounterHandler registers a callback for sFlow counter samples. It must be
// called before Start.
func (c *Collector) SetCounterHandler(h CounterHandler) {
	c.counterHandler = h
}

// Start begins listening for NetFlow/IPFIX/sFlow packets on the configured UDP ports.
// It listens on NetFlowPort, IPFIXPort (if configured and different), and SFlowPort.
// It blocks until all connections are closed or an unrecoverable error occurs.
func (c *Collector) Start() error {
	if c.cfg.NetFlowPort < 0 || c.cfg.NetFlowPort > 65535 {
		return fmt.Errorf("invalid NetFlow port: %d (must be 0–65535)", c.cfg.NetFlowPort)
	}
	if c.cfg.IPFIXPort < 0 || c.cfg.IPFIXPort > 65535 {
		return fmt.Errorf("invalid IPFIX port: %d (must be 0–65535)", c.cfg.IPFIXPort)
	}
	if c.cfg.SFlowPort < 0 || c.cfg.SFlowPort > 65535 {
		return fmt.Errorf("invalid sFlow port: %d (must be 0–65535)", c.cfg.SFlowPort)
	}

	ports := []int{c.cfg.NetFlowPort}
	if c.cfg.IPFIXPort > 0 && c.cfg.IPFIXPort != c.cfg.NetFlowPort {
		ports = append(ports, c.cfg.IPFIXPort)
	}

	for _, port := range ports {
		conn, err := c.listen(port)
		if err != nil {
			c.closeConns() // release any listeners opened so far
			return err
		}
		if !c.track(&c.conns, conn) {
			return nil // stopped while starting up
		}
		logging.Default().Info("Collector listening on UDP %s (NetFlow v5/v9/IPFIX)", conn.LocalAddr())
	}

	// Start sFlow listener on a separate port if configured and not overlapping.
	if c.cfg.SFlowPort > 0 {
		if slices.Contains(ports, c.cfg.SFlowPort) {
			logging.Default().Warn("sFlow port %d is already used for NetFlow/IPFIX; sFlow is disabled", c.cfg.SFlowPort)
		} else {
			conn, err := c.listen(c.cfg.SFlowPort)
			if err != nil {
				c.closeConns()
				return fmt.Errorf("sFlow listener: %w", err)
			}
			if !c.track(&c.sflowConns, conn) {
				return nil
			}
			logging.Default().Info("Collector listening on UDP %s (sFlow v5)", conn.LocalAddr())
		}
	}

	// Start periodic rate-limiter cleanup if rate limiting is enabled.
	if c.cfg.RateLimit > 0 {
		go func() {
			ticker := time.NewTicker(10 * time.Second)
			defer ticker.Stop()
			for {
				select {
				case <-ticker.C:
					c.limiter.cleanup()
				case <-c.done:
					return
				}
			}
		}()
	}

	// Register the read loops while holding the lock so a concurrent Stop either
	// sees them in the WaitGroup or has already closed their sockets.
	c.mu.Lock()
	for _, conn := range c.conns {
		c.wg.Add(1)
		go c.readLoop(conn, "NetFlow/IPFIX", c.handlePacket)
	}
	for _, conn := range c.sflowConns {
		c.wg.Add(1)
		go c.readLoop(conn, "sFlow", c.handleSFlow)
	}
	c.mu.Unlock()
	c.wg.Wait()

	return nil
}

// listen opens a UDP socket on the configured bind address.
func (c *Collector) listen(port int) (*net.UDPConn, error) {
	var ip net.IP
	if c.cfg.BindAddress != "" {
		if ip = net.ParseIP(c.cfg.BindAddress); ip == nil {
			return nil, fmt.Errorf("invalid bind address %q", c.cfg.BindAddress)
		}
	}
	conn, err := net.ListenUDP("udp", &net.UDPAddr{IP: ip, Port: port})
	if err != nil {
		return nil, err
	}
	// Only ever grow the kernel buffer: 64 KiB is below the usual OS default,
	// and shrinking it would drop packets during export bursts.
	if c.cfg.BufferSize > maxDatagramSize {
		if err := conn.SetReadBuffer(c.cfg.BufferSize); err != nil {
			logging.Default().Warn("Failed to set UDP read buffer to %d on port %d: %v", c.cfg.BufferSize, port, err)
		}
	}
	return conn, nil
}

// track records an open listener. If Stop was already called it closes every
// listener instead and returns false.
func (c *Collector) track(list *[]*net.UDPConn, conn *net.UDPConn) bool {
	c.mu.Lock()
	*list = append(*list, conn)
	c.mu.Unlock()

	select {
	case <-c.done:
		c.closeConns()
		return false
	default:
		return true
	}
}

// closeConns closes and forgets all listeners.
func (c *Collector) closeConns() {
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, conn := range append(c.conns, c.sflowConns...) {
		_ = conn.Close() // nolint:errcheck // error ignored on shutdown
	}
	c.conns, c.sflowConns = nil, nil
}

// readLoop reads datagrams from a single UDP connection until it is closed and
// passes each one to handle.
func (c *Collector) readLoop(conn *net.UDPConn, kind string, handle func(data []byte, from *net.UDPAddr) error) {
	defer c.wg.Done()
	buf := make([]byte, maxDatagramSize)
	for {
		n, remoteAddr, err := conn.ReadFromUDP(buf)
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return
			}
			logging.Default().Error("%s UDP read error: %v", kind, err)
			time.Sleep(readErrorBackoff)
			continue
		}

		// Rate-limit per source IP.
		if !c.limiter.allow(remoteAddr.IP.String()) {
			continue
		}

		// Decoders copy everything they keep, so buf can be reused.
		if err := handle(buf[:n], remoteAddr); err != nil {
			logging.Default().Warn("Failed to decode %s packet from %s: %v", kind, remoteAddr, err)
		}
	}
}

// handlePacket decodes a NetFlow/IPFIX datagram and delivers its flows.
func (c *Collector) handlePacket(data []byte, from *net.UDPAddr) error {
	flows, err := c.decodePacket(data, from.IP)
	if err != nil {
		return err
	}
	c.deliver(flows)
	return nil
}

// handleSFlow decodes an sFlow datagram and delivers its flows and counters.
func (c *Collector) handleSFlow(data []byte, from *net.UDPAddr) error {
	flows, counters, err := DecodeSFlow(data, from.IP)
	if err != nil {
		return err
	}
	c.deliver(flows)
	if c.counterHandler != nil && len(counters) > 0 {
		c.counterHandler(counters)
	}
	return nil
}

// deliver hands flows to the handler after replacing unusable timestamps.
func (c *Collector) deliver(flows []model.Flow) {
	if c.handler == nil || len(flows) == 0 {
		return
	}
	now := time.Now()
	for i := range flows {
		flows[i].Timestamp = plausibleTimestamp(flows[i].Timestamp, now)
	}
	c.handler(flows)
}

// plausibleTimestamp returns ts, or the receive time when ts can only come from
// an exporter with a wrong clock. Otherwise future flows would stay "recent"
// and escape pruning, and flows from 1970 would be pruned immediately.
func plausibleTimestamp(ts, now time.Time) time.Time {
	if ts.After(now.Add(maxClockSkew)) || ts.Before(minPlausibleTime) {
		return now
	}
	return ts
}

// decodePacket auto-detects the NetFlow/IPFIX version and dispatches to the appropriate decoder.
func (c *Collector) decodePacket(data []byte, exporterIP net.IP) ([]model.Flow, error) {
	if len(data) < 2 {
		return nil, fmt.Errorf("packet too short: %d bytes", len(data))
	}

	version := binary.BigEndian.Uint16(data[0:2])

	switch version {
	case 5:
		return DecodeNetFlowV5(data, exporterIP)
	case 9:
		return DecodeNetFlowV9(data, exporterIP, c.nfv9Cache)
	case 10:
		return DecodeIPFIX(data, exporterIP, c.ipfixCache)
	default:
		return nil, fmt.Errorf("unsupported NetFlow/IPFIX version: %d", version)
	}
}

// Stop closes all UDP connections and stops background goroutines,
// causing Start to return. It blocks until no read loop can still invoke
// a handler, so it is safe to call after Stop has already returned once.
func (c *Collector) Stop() {
	// Signal the rate-limiter cleanup goroutine to exit.
	c.stopOnce.Do(func() { close(c.done) })

	c.closeConns()

	// Wait (outside the mutex) until all read loops have exited.
	c.wg.Wait()
}

// Addr returns the local address of the first listener,
// or nil if the collector has not been started.
func (c *Collector) Addr() net.Addr {
	c.mu.RLock()
	defer c.mu.RUnlock()
	if len(c.conns) > 0 {
		return c.conns[0].LocalAddr()
	}
	return nil
}

// Addrs returns the local addresses of all listeners (NetFlow/IPFIX and sFlow).
func (c *Collector) Addrs() []net.Addr {
	c.mu.RLock()
	defer c.mu.RUnlock()
	addrs := make([]net.Addr, 0, len(c.conns)+len(c.sflowConns))
	for _, conn := range c.conns {
		addrs = append(addrs, conn.LocalAddr())
	}
	for _, conn := range c.sflowConns {
		addrs = append(addrs, conn.LocalAddr())
	}
	return addrs
}

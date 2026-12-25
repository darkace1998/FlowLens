package config

import (
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"strconv"
	"time"

	"gopkg.in/yaml.v3"
)

// Config holds all FlowLens configuration.
type Config struct {
	Collector CollectorConfig `yaml:"collector"`
	Storage   StorageConfig   `yaml:"storage"`
	Analysis  AnalysisConfig  `yaml:"analysis"`
	Web       WebConfig       `yaml:"web"`
	Capture   CaptureConfig   `yaml:"capture"`
}

// CollectorConfig holds settings for the NetFlow/IPFIX/sFlow collector.
type CollectorConfig struct {
	NetFlowPort    int               `yaml:"netflow_port"`
	IPFIXPort      int               `yaml:"ipfix_port"`
	SFlowPort      int               `yaml:"sflow_port"`      // UDP port for sFlow v5 (default: 6343)
	BufferSize     int               `yaml:"buffer_size"`     // kernel UDP receive buffer; values up to 65535 keep the OS default
	RateLimit      int               `yaml:"rate_limit"`      // max packets per second per source IP (0 = unlimited)
	InterfaceNames map[string]string `yaml:"interface_names"` // ifIndex → human-readable name (e.g. "1": "eth0")
	Interfaces     []InterfaceConfig `yaml:"interfaces"`      // multiple collector instances bound to different addresses

	// BindAddress restricts the listeners to one local IP (empty = all). It is
	// derived from Interfaces[].Listen rather than set in YAML.
	BindAddress string `yaml:"-"`
}

// InterfaceConfig defines a single collector listener bound to a specific address/port.
type InterfaceConfig struct {
	Name    string `yaml:"name"`    // human-readable name (e.g. "WAN", "LAN", "Mirror")
	Listen  string `yaml:"listen"`  // bind address (e.g. ":2055", "192.168.1.1:4739")
	Type    string `yaml:"type"`    // "netflow" (default), "mirror", or "tap"
	Device  string `yaml:"device"`  // network device for mirror/tap mode (e.g. "eth1", "tap0")
	BPF     string `yaml:"bpf"`     // optional BPF filter for mirror/tap capture
	SnapLen int    `yaml:"snaplen"` // packet snapshot length for mirror/tap (default: 65535)
}

// StorageConfig holds settings for flow data storage.
type StorageConfig struct {
	RingBufferDuration time.Duration `yaml:"ring_buffer_duration"`
	RingBufferCapacity int           `yaml:"ring_buffer_capacity"` // max records in ring buffer (default: 10000)
	SQLitePath         string        `yaml:"sqlite_path"`
	SQLiteRetention    time.Duration `yaml:"sqlite_retention"`
	PruneInterval      time.Duration `yaml:"prune_interval"`
	GeoIPPath          string        `yaml:"geoip_path"` // optional path to CSV GeoIP database (e.g. IP2Location LITE)
}

// AnalysisConfig holds settings for the analysis engine.
type AnalysisConfig struct {
	Interval              time.Duration `yaml:"interval"`
	TopTalkersCount       int           `yaml:"top_talkers_count"`
	AnomalyBaselineWindow time.Duration `yaml:"anomaly_baseline_window"`
	ScanThreshold         int           `yaml:"scan_threshold"`
	SweepThreshold        int           `yaml:"sweep_threshold"` // threshold for distinct target IPs in a network sweep
	QueryWindow           time.Duration `yaml:"query_window"`    // analysis query window (defaults to ring_buffer_duration)

	DNSRateThreshold         float64       `yaml:"dns_rate_threshold"`         // DNS flows/min to trigger advisory (default: 100)
	DNSRatioThreshold        float64       `yaml:"dns_ratio_threshold"`        // DNS flow percentage to trigger advisory (default: 30)
	RetransRateThreshold     float64       `yaml:"retrans_rate_threshold"`     // retransmission % to trigger advisory (default: 1.0)
	RetransCriticalThreshold float64       `yaml:"retrans_critical_threshold"` // critical retransmission % (default: 5.0)
	AsymmetryThreshold       float64       `yaml:"asymmetry_threshold"`        // traffic ratio imbalance to trigger advisory (default: 10.0)
	MOSWarningThreshold      float64       `yaml:"mos_warning_threshold"`      // MOS below this triggers warning (default: 3.5)
	MOSCriticalThreshold     float64       `yaml:"mos_critical_threshold"`     // MOS below this triggers critical (default: 3.0)
	TopTalkerPercent         float64       `yaml:"top_talker_percent"`         // bandwidth % above which top talker triggers advisory (default: 25)
	LongConnectionThreshold  time.Duration `yaml:"long_connection_threshold"`  // flow duration above this triggers advisory (default: 1h)
	WebhookURL               string        `yaml:"webhook_url"`                // URL to POST advisories as JSON (optional, disabled when empty)
}

// WebConfig holds settings for the web server.
type WebConfig struct {
	Listen   string `yaml:"listen"`
	PageSize int    `yaml:"page_size"`
	TLSCert  string `yaml:"tls_cert"` // path to TLS certificate file (enables HTTPS when set with tls_key)
	TLSKey   string `yaml:"tls_key"`  // path to TLS private key file
	Username string `yaml:"username"` // HTTP Basic Auth username (authentication disabled when empty)
	Password string `yaml:"password"` // HTTP Basic Auth password
}

// CaptureConfig holds settings for packet capture and PCAP storage.
type CaptureConfig struct {
	Interfaces []string `yaml:"interfaces"`  // network interfaces available for capture (e.g. ["eth0", "eth1"])
	SnapLen    int      `yaml:"snaplen"`     // packet snapshot length (default: 65535)
	Dir        string   `yaml:"dir"`         // directory to store PCAP files (default: "./captures")
	MaxSizeMB  int      `yaml:"max_size_mb"` // max PCAP file size in MB before rotation (default: 100)
	MaxFiles   int      `yaml:"max_files"`   // max number of PCAP files to keep (default: 10)
}

// Defaults returns a Config populated with sensible default values.
func Defaults() Config {
	return Config{
		Collector: CollectorConfig{
			NetFlowPort: 2055,
			IPFIXPort:   4739,
			SFlowPort:   6343,
			BufferSize:  65535,
		},
		Storage: StorageConfig{
			RingBufferDuration: 10 * time.Minute,
			RingBufferCapacity: 10000,
			SQLitePath:         "./data/flowlens.db",
			SQLiteRetention:    72 * time.Hour,
			PruneInterval:      15 * time.Minute,
		},
		Analysis: AnalysisConfig{
			Interval:                 60 * time.Second,
			TopTalkersCount:          10,
			AnomalyBaselineWindow:    7 * 24 * time.Hour,
			ScanThreshold:            500,
			SweepThreshold:           250,
			DNSRateThreshold:         100,
			DNSRatioThreshold:        30,
			RetransRateThreshold:     1.0,
			RetransCriticalThreshold: 5.0,
			AsymmetryThreshold:       10.0,
			MOSWarningThreshold:      3.5,
			MOSCriticalThreshold:     3.0,
			TopTalkerPercent:         25,
			LongConnectionThreshold:  1 * time.Hour,
		},
		Web: WebConfig{
			Listen:   ":8080",
			PageSize: 50,
		},
		Capture: CaptureConfig{
			SnapLen:   65535,
			Dir:       "./captures",
			MaxSizeMB: 100,
			MaxFiles:  10,
		},
	}
}

// Load reads a YAML configuration file from path and returns a Config.
// Values not specified in the file retain their defaults.
func Load(path string) (Config, error) {
	cfg := Defaults()

	data, err := os.ReadFile(path)
	if err != nil {
		return cfg, fmt.Errorf("reading config file: %w", err)
	}

	if err := yaml.Unmarshal(data, &cfg); err != nil {
		return cfg, fmt.Errorf("parsing config file: %w", err)
	}

	if err := cfg.Validate(); err != nil {
		return cfg, fmt.Errorf("invalid configuration: %w", err)
	}

	return cfg, nil
}

// Validate reports every setting that would make FlowLens misbehave, so
// mistakes surface at startup instead of as a crash or a silently disabled
// feature later on.
func (c Config) Validate() error {
	var errs []error
	fail := func(format string, args ...any) {
		errs = append(errs, fmt.Errorf(format, args...))
	}

	for _, p := range []struct {
		key  string
		port int
	}{
		{"collector.netflow_port", c.Collector.NetFlowPort},
		{"collector.ipfix_port", c.Collector.IPFIXPort},
		{"collector.sflow_port", c.Collector.SFlowPort},
	} {
		if p.port < 0 || p.port > 65535 {
			fail("%s must be between 0 and 65535, got %d", p.key, p.port)
		}
	}
	if c.Collector.RateLimit < 0 {
		fail("collector.rate_limit must not be negative, got %d", c.Collector.RateLimit)
	}
	for i, ifc := range c.Collector.Interfaces {
		if err := ifc.validate(); err != nil {
			fail("collector.interfaces[%d] (%s): %w", i, ifc.Name, err)
		}
	}

	for _, d := range []struct {
		key   string
		value time.Duration
	}{
		{"storage.ring_buffer_duration", c.Storage.RingBufferDuration},
		{"storage.sqlite_retention", c.Storage.SQLiteRetention},
		{"storage.prune_interval", c.Storage.PruneInterval},
		{"analysis.interval", c.Analysis.Interval},
	} {
		if d.value <= 0 {
			fail("%s must be a positive duration such as \"60s\", got %s", d.key, d.value)
		}
	}
	if c.Storage.SQLitePath == "" {
		fail("storage.sqlite_path must not be empty")
	}
	if c.Analysis.TopTalkersCount < 0 {
		fail("analysis.top_talkers_count must not be negative, got %d", c.Analysis.TopTalkersCount)
	}
	if u := c.Analysis.WebhookURL; u != "" {
		if parsed, err := url.Parse(u); err != nil || parsed.Host == "" ||
			(parsed.Scheme != "http" && parsed.Scheme != "https") {
			// The URL may embed a token, so it is not echoed back.
			fail("analysis.webhook_url must be an absolute http:// or https:// URL")
		}
	}

	if (c.Web.Username == "") != (c.Web.Password == "") {
		fail("web.username and web.password must be set together; authentication would be disabled")
	}
	if (c.Web.TLSCert == "") != (c.Web.TLSKey == "") {
		fail("web.tls_cert and web.tls_key must be set together; HTTPS would be disabled")
	}

	return errors.Join(errs...)
}

// validate checks a single additional collector instance.
func (ifc InterfaceConfig) validate() error {
	switch ifc.Type {
	case "mirror", "tap":
		if ifc.Device == "" {
			return fmt.Errorf("type %q requires a device", ifc.Type)
		}
	case "netflow", "":
		_, _, err := ifc.ListenAddr()
		return err
	default:
		return fmt.Errorf("unknown type %q (expected netflow, mirror or tap)", ifc.Type)
	}
	return nil
}

// ListenAddr splits Listen into an optional bind IP and a port.
func (ifc InterfaceConfig) ListenAddr() (host string, port int, err error) {
	if ifc.Listen == "" {
		return "", 0, errors.New("listen address is required, e.g. \":9996\"")
	}
	host, portStr, err := net.SplitHostPort(ifc.Listen)
	if err != nil {
		return "", 0, fmt.Errorf("listen address: %w", err)
	}
	if host != "" && net.ParseIP(host) == nil {
		return "", 0, fmt.Errorf("listen address %q: host must be an IP address", ifc.Listen)
	}
	port, err = strconv.Atoi(portStr)
	if err != nil || port < 1 || port > 65535 {
		return "", 0, fmt.Errorf("listen address %q: port must be between 1 and 65535", ifc.Listen)
	}
	return host, port, nil
}

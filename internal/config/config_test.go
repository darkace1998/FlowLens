package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestDefaults(t *testing.T) {
	cfg := Defaults()

	if cfg.Collector.NetFlowPort != 2055 {
		t.Errorf("expected NetFlowPort 2055, got %d", cfg.Collector.NetFlowPort)
	}
	if cfg.Collector.IPFIXPort != 4739 {
		t.Errorf("expected IPFIXPort 4739, got %d", cfg.Collector.IPFIXPort)
	}
	if cfg.Collector.BufferSize != 65535 {
		t.Errorf("expected BufferSize 65535, got %d", cfg.Collector.BufferSize)
	}
	if cfg.Storage.RingBufferDuration != 10*time.Minute {
		t.Errorf("expected RingBufferDuration 10m, got %s", cfg.Storage.RingBufferDuration)
	}
	if cfg.Storage.SQLitePath != "./data/flowlens.db" {
		t.Errorf("expected SQLitePath ./data/flowlens.db, got %s", cfg.Storage.SQLitePath)
	}
	if cfg.Storage.SQLiteRetention != 72*time.Hour {
		t.Errorf("expected SQLiteRetention 72h, got %s", cfg.Storage.SQLiteRetention)
	}
	if cfg.Storage.PruneInterval != 15*time.Minute {
		t.Errorf("expected PruneInterval 15m, got %s", cfg.Storage.PruneInterval)
	}
	if cfg.Analysis.Interval != 60*time.Second {
		t.Errorf("expected Analysis.Interval 60s, got %s", cfg.Analysis.Interval)
	}
	if cfg.Analysis.TopTalkersCount != 10 {
		t.Errorf("expected TopTalkersCount 10, got %d", cfg.Analysis.TopTalkersCount)
	}
	if cfg.Analysis.ScanThreshold != 500 {
		t.Errorf("expected ScanThreshold 500, got %d", cfg.Analysis.ScanThreshold)
	}
	if cfg.Web.Listen != ":8080" {
		t.Errorf("expected Listen :8080, got %s", cfg.Web.Listen)
	}
	if cfg.Web.PageSize != 50 {
		t.Errorf("expected PageSize 50, got %d", cfg.Web.PageSize)
	}

	if cfg.Collector.SFlowPort != 6343 {
		t.Errorf("expected SFlowPort 6343, got %d", cfg.Collector.SFlowPort)
	}
	if cfg.Storage.RingBufferCapacity != 10000 {
		t.Errorf("expected RingBufferCapacity 10000, got %d", cfg.Storage.RingBufferCapacity)
	}
	if cfg.Analysis.AnomalyBaselineWindow != 7*24*time.Hour {
		t.Errorf("expected AnomalyBaselineWindow 168h, got %s", cfg.Analysis.AnomalyBaselineWindow)
	}
	if cfg.Analysis.SweepThreshold != 250 {
		t.Errorf("expected SweepThreshold 250, got %d", cfg.Analysis.SweepThreshold)
	}
	if cfg.Analysis.DNSRateThreshold != 100 {
		t.Errorf("expected DNSRateThreshold 100, got %f", cfg.Analysis.DNSRateThreshold)
	}
	if cfg.Analysis.DNSRatioThreshold != 30 {
		t.Errorf("expected DNSRatioThreshold 30, got %f", cfg.Analysis.DNSRatioThreshold)
	}
	if cfg.Analysis.RetransRateThreshold != 1.0 {
		t.Errorf("expected RetransRateThreshold 1.0, got %f", cfg.Analysis.RetransRateThreshold)
	}
	if cfg.Analysis.RetransCriticalThreshold != 5.0 {
		t.Errorf("expected RetransCriticalThreshold 5.0, got %f", cfg.Analysis.RetransCriticalThreshold)
	}
	if cfg.Analysis.AsymmetryThreshold != 10.0 {
		t.Errorf("expected AsymmetryThreshold 10.0, got %f", cfg.Analysis.AsymmetryThreshold)
	}
	if cfg.Analysis.MOSWarningThreshold != 3.5 {
		t.Errorf("expected MOSWarningThreshold 3.5, got %f", cfg.Analysis.MOSWarningThreshold)
	}
	if cfg.Analysis.MOSCriticalThreshold != 3.0 {
		t.Errorf("expected MOSCriticalThreshold 3.0, got %f", cfg.Analysis.MOSCriticalThreshold)
	}
	if cfg.Analysis.TopTalkerPercent != 25 {
		t.Errorf("expected TopTalkerPercent 25, got %f", cfg.Analysis.TopTalkerPercent)
	}
	if cfg.Analysis.LongConnectionThreshold != 1*time.Hour {
		t.Errorf("expected LongConnectionThreshold 1h, got %s", cfg.Analysis.LongConnectionThreshold)
	}
	if cfg.Capture.SnapLen != 65535 {
		t.Errorf("expected SnapLen 65535, got %d", cfg.Capture.SnapLen)
	}
	if cfg.Capture.Dir != "./captures" {
		t.Errorf("expected Dir ./captures, got %s", cfg.Capture.Dir)
	}
	if cfg.Capture.MaxSizeMB != 100 {
		t.Errorf("expected MaxSizeMB 100, got %d", cfg.Capture.MaxSizeMB)
	}
	if cfg.Capture.MaxFiles != 10 {
		t.Errorf("expected MaxFiles 10, got %d", cfg.Capture.MaxFiles)
	}
}

func TestLoad(t *testing.T) {
	yamlContent := `
collector:
  netflow_port: 9995
  buffer_size: 32768
storage:
  sqlite_path: "/tmp/test.db"
  sqlite_retention: 24h
web:
  listen: ":9090"
  page_size: 25
`
	dir := t.TempDir()
	path := filepath.Join(dir, "test.yaml")
	if err := os.WriteFile(path, []byte(yamlContent), 0644); err != nil {
		t.Fatal(err)
	}

	cfg, err := Load(path)
	if err != nil {
		t.Fatalf("Load failed: %v", err)
	}

	// Overridden values
	if cfg.Collector.NetFlowPort != 9995 {
		t.Errorf("expected NetFlowPort 9995, got %d", cfg.Collector.NetFlowPort)
	}
	if cfg.Collector.BufferSize != 32768 {
		t.Errorf("expected BufferSize 32768, got %d", cfg.Collector.BufferSize)
	}
	if cfg.Storage.SQLitePath != "/tmp/test.db" {
		t.Errorf("expected SQLitePath /tmp/test.db, got %s", cfg.Storage.SQLitePath)
	}
	if cfg.Storage.SQLiteRetention != 24*time.Hour {
		t.Errorf("expected SQLiteRetention 24h, got %s", cfg.Storage.SQLiteRetention)
	}
	if cfg.Web.Listen != ":9090" {
		t.Errorf("expected Listen :9090, got %s", cfg.Web.Listen)
	}
	if cfg.Web.PageSize != 25 {
		t.Errorf("expected PageSize 25, got %d", cfg.Web.PageSize)
	}

	// Default values should be preserved for unset fields
	if cfg.Collector.IPFIXPort != 4739 {
		t.Errorf("expected default IPFIXPort 4739, got %d", cfg.Collector.IPFIXPort)
	}
	if cfg.Storage.RingBufferDuration != 10*time.Minute {
		t.Errorf("expected default RingBufferDuration 10m, got %s", cfg.Storage.RingBufferDuration)
	}
	if cfg.Analysis.Interval != 60*time.Second {
		t.Errorf("expected default Analysis.Interval 60s, got %s", cfg.Analysis.Interval)
	}
}

func TestLoadMissingFile(t *testing.T) {
	_, err := Load("/nonexistent/path/config.yaml")
	if err == nil {
		t.Fatal("expected error for missing file, got nil")
	}
}

func TestLoadInvalidYAML(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "bad.yaml")
	// Use content with a mapping value where a sequence is expected to trigger a parse error.
	if err := os.WriteFile(path, []byte("collector:\n  netflow_port: [invalid"), 0644); err != nil {
		t.Fatal(err)
	}

	_, err := Load(path)
	if err == nil {
		t.Fatal("expected error for invalid YAML, got nil")
	}
}

func TestLoadInterfaceNames(t *testing.T) {
	yamlContent := `
collector:
  netflow_port: 2055
  interface_names:
    "1": "eth0"
    "2": "GigabitEthernet0/1"
  interfaces:
    - name: "Mirror Port"
      type: mirror
      device: eth1
      snaplen: 1500
    - name: "Remote Site"
      type: netflow
      listen: ":9996"
`
	dir := t.TempDir()
	path := filepath.Join(dir, "iface.yaml")
	if err := os.WriteFile(path, []byte(yamlContent), 0644); err != nil {
		t.Fatal(err)
	}

	cfg, err := Load(path)
	if err != nil {
		t.Fatalf("Load failed: %v", err)
	}

	if len(cfg.Collector.InterfaceNames) != 2 {
		t.Fatalf("InterfaceNames count = %d, want 2", len(cfg.Collector.InterfaceNames))
	}
	if cfg.Collector.InterfaceNames["1"] != "eth0" {
		t.Errorf("InterfaceNames[1] = %q, want eth0", cfg.Collector.InterfaceNames["1"])
	}
	if cfg.Collector.InterfaceNames["2"] != "GigabitEthernet0/1" {
		t.Errorf("InterfaceNames[2] = %q, want GigabitEthernet0/1", cfg.Collector.InterfaceNames["2"])
	}

	if len(cfg.Collector.Interfaces) != 2 {
		t.Fatalf("Interfaces count = %d, want 2", len(cfg.Collector.Interfaces))
	}
	iface0 := cfg.Collector.Interfaces[0]
	if iface0.Name != "Mirror Port" {
		t.Errorf("Interfaces[0].Name = %q, want Mirror Port", iface0.Name)
	}
	if iface0.Type != "mirror" {
		t.Errorf("Interfaces[0].Type = %q, want mirror", iface0.Type)
	}
	if iface0.Device != "eth1" {
		t.Errorf("Interfaces[0].Device = %q, want eth1", iface0.Device)
	}
	if iface0.SnapLen != 1500 {
		t.Errorf("Interfaces[0].SnapLen = %d, want 1500", iface0.SnapLen)
	}

	iface1 := cfg.Collector.Interfaces[1]
	if iface1.Type != "netflow" {
		t.Errorf("Interfaces[1].Type = %q, want netflow", iface1.Type)
	}
	if iface1.Listen != ":9996" {
		t.Errorf("Interfaces[1].Listen = %q, want :9996", iface1.Listen)
	}
}

func TestLoadSecurityConfig(t *testing.T) {
	yamlContent := `
web:
  listen: ":8443"
  username: "admin"
  password: "s3cret"
  tls_cert: "/etc/ssl/cert.pem"
  tls_key: "/etc/ssl/key.pem"
collector:
  rate_limit: 5000
`
	dir := t.TempDir()
	path := filepath.Join(dir, "security.yaml")
	if err := os.WriteFile(path, []byte(yamlContent), 0644); err != nil {
		t.Fatal(err)
	}

	cfg, err := Load(path)
	if err != nil {
		t.Fatalf("Load failed: %v", err)
	}

	if cfg.Web.Username != "admin" {
		t.Errorf("expected Username admin, got %s", cfg.Web.Username)
	}
	if cfg.Web.Password != "s3cret" {
		t.Errorf("expected Password s3cret, got %s", cfg.Web.Password)
	}
	if cfg.Web.TLSCert != "/etc/ssl/cert.pem" {
		t.Errorf("expected TLSCert /etc/ssl/cert.pem, got %s", cfg.Web.TLSCert)
	}
	if cfg.Web.TLSKey != "/etc/ssl/key.pem" {
		t.Errorf("expected TLSKey /etc/ssl/key.pem, got %s", cfg.Web.TLSKey)
	}
	if cfg.Collector.RateLimit != 5000 {
		t.Errorf("expected RateLimit 5000, got %d", cfg.Collector.RateLimit)
	}
}

func TestDefaultsSecurityFieldsEmpty(t *testing.T) {
	cfg := Defaults()
	if cfg.Web.Username != "" {
		t.Errorf("expected empty Username by default, got %s", cfg.Web.Username)
	}
	if cfg.Web.Password != "" {
		t.Errorf("expected empty Password by default, got %s", cfg.Web.Password)
	}
	if cfg.Web.TLSCert != "" {
		t.Errorf("expected empty TLSCert by default, got %s", cfg.Web.TLSCert)
	}
	if cfg.Web.TLSKey != "" {
		t.Errorf("expected empty TLSKey by default, got %s", cfg.Web.TLSKey)
	}
	if cfg.Collector.RateLimit != 0 {
		t.Errorf("expected RateLimit 0 by default, got %d", cfg.Collector.RateLimit)
	}
}

func TestDefaultsAreValid(t *testing.T) {
	if err := Defaults().Validate(); err != nil {
		t.Errorf("default configuration is invalid: %v", err)
	}
	if _, err := Load("../../configs/flowlens.yaml"); err != nil {
		t.Errorf("shipped configuration is invalid: %v", err)
	}
}

func TestValidate(t *testing.T) {
	tests := []struct {
		name   string
		mutate func(*Config)
		want   string
	}{
		{"port too large", func(c *Config) { c.Collector.NetFlowPort = 70000 }, "netflow_port"},
		{"zero prune interval", func(c *Config) { c.Storage.PruneInterval = 0 }, "prune_interval"},
		{"negative analysis interval", func(c *Config) { c.Analysis.Interval = -1 }, "analysis.interval"},
		{"username without password", func(c *Config) { c.Web.Username = "admin" }, "web.username"},
		{"password without username", func(c *Config) { c.Web.Password = "x" }, "web.username"},
		{"cert without key", func(c *Config) { c.Web.TLSCert = "cert.pem" }, "web.tls_cert"},
		{"relative webhook", func(c *Config) { c.Analysis.WebhookURL = "example.com/hook" }, "webhook_url"},
		{"unknown interface type", func(c *Config) {
			c.Collector.Interfaces = []InterfaceConfig{{Type: "miror", Device: "eth0"}}
		}, "unknown type"},
		{"mirror without device", func(c *Config) {
			c.Collector.Interfaces = []InterfaceConfig{{Type: "mirror"}}
		}, "requires a device"},
		{"netflow without listen", func(c *Config) {
			c.Collector.Interfaces = []InterfaceConfig{{Name: "site"}}
		}, "listen address"},
		{"listen on a hostname", func(c *Config) {
			c.Collector.Interfaces = []InterfaceConfig{{Listen: "router:2055"}}
		}, "must be an IP"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg := Defaults()
			tt.mutate(&cfg)
			err := cfg.Validate()
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Errorf("Validate() = %v, want an error mentioning %q", err, tt.want)
			}
		})
	}
}

func TestListenAddr(t *testing.T) {
	host, port, err := InterfaceConfig{Listen: "192.168.1.1:4739"}.ListenAddr()
	if err != nil || host != "192.168.1.1" || port != 4739 {
		t.Errorf("ListenAddr() = %q, %d, %v", host, port, err)
	}
}

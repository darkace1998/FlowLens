package main

import (
	"errors"
	"flag"
	"fmt"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"sync"
	"syscall"
	"time"

	"github.com/darkace1998/FlowLens/internal/analysis"
	"github.com/darkace1998/FlowLens/internal/capture"
	"github.com/darkace1998/FlowLens/internal/collector"
	"github.com/darkace1998/FlowLens/internal/config"
	"github.com/darkace1998/FlowLens/internal/geo"
	"github.com/darkace1998/FlowLens/internal/logging"
	"github.com/darkace1998/FlowLens/internal/model"
	"github.com/darkace1998/FlowLens/internal/storage"
	"github.com/darkace1998/FlowLens/internal/web"
)

// Version is set at build time via -ldflags.
var Version = "dev"

const defaultConfigPath = "configs/flowlens.yaml"

func main() {
	os.Exit(run(os.Args[1:]))
}

// run starts FlowLens and blocks until it is stopped by a signal or a fatal
// error. It returns the process exit code.
func run(args []string) int {
	log := logging.Default()

	flags := flag.NewFlagSet("flowlens", flag.ContinueOnError)
	showVersion := flags.Bool("version", false, "print the version and exit")
	flags.Usage = func() {
		fmt.Fprintf(flags.Output(), "Usage: flowlens [-version] [config file]\n\nThe config file defaults to %s.\n", defaultConfigPath)
	}
	if err := flags.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if *showVersion {
		fmt.Printf("FlowLens %s\n", Version)
		return 0
	}

	cfgPath := defaultConfigPath
	switch flags.NArg() {
	case 0:
	case 1:
		cfgPath = flags.Arg(0)
	default:
		flags.Usage()
		return 2
	}

	// Load configuration.
	cfg, err := config.Load(cfgPath)
	if err != nil {
		log.Error("Failed to load config: %v", err)
		return 1
	}

	log.Info("FlowLens %s starting", Version)

	// Initialize storage backends.
	ringCapacity := cfg.Storage.RingBufferCapacity
	if ringCapacity <= 0 {
		ringCapacity = 10000
	}
	ringBuf := storage.NewRingBuffer(ringCapacity)

	sqlStore, err := storage.NewSQLiteStore(cfg.Storage.SQLitePath, cfg.Storage.SQLiteRetention, cfg.Storage.PruneInterval)
	if err != nil {
		log.Error("Failed to open SQLite store: %v", err)
		return 1
	}
	defer func() {
		if err := sqlStore.Close(); err != nil {
			log.Error("Failed to close SQLite store: %v", err)
		}
	}()

	// Flow handler: fan-out to both storage backends.
	// Use a WaitGroup to track in-flight handler calls for clean shutdown.
	var handlerWg sync.WaitGroup
	handler := func(flows []model.Flow) {
		handlerWg.Add(1)
		defer handlerWg.Done()
		if err := ringBuf.Insert(flows); err != nil {
			log.Warn("Ring buffer insert error: %v", err)
		}
		if err := sqlStore.Insert(flows); err != nil {
			log.Warn("SQLite insert error: %v", err)
		}
	}

	// fatal receives the errors FlowLens cannot run with, such as a port that is
	// already in use.
	fatal := make(chan error, 2)

	// Start collector. The counter handler has to be set before Start.
	counterStore := collector.NewCounterStore(cfg.Storage.RingBufferDuration)
	coll := collector.New(cfg.Collector, handler)
	coll.SetCounterHandler(counterStore.Insert)
	go func() {
		if err := coll.Start(); err != nil {
			fatal <- fmt.Errorf("collector: %w", err)
		}
	}()

	// Start additional collector instances from Interfaces config.
	var captureSources []*capture.Source
	var extraCollectors []*collector.Collector
	for _, ifCfg := range cfg.Collector.Interfaces {
		switch ifCfg.Type {
		case "mirror", "tap":
			src := capture.NewSource(ifCfg, handler)
			captureSources = append(captureSources, src)
			go func(s *capture.Source, name string) {
				if err := s.Start(); err != nil {
					log.Error("Capture source %q error: %v", name, err)
				}
			}(src, ifCfg.Name)
			log.Info("Started %s capture on %s (%s)", ifCfg.Type, ifCfg.Device, ifCfg.Name)
		case "netflow", "":
			// Additional NetFlow/IPFIX listener.
			if ifCfg.Listen != "" {
				host, port, err := ifCfg.ListenAddr()
				if err != nil {
					log.Warn("Interface %q: %v", ifCfg.Name, err)
					continue
				}
				extraCfg := cfg.Collector
				extraCfg.BindAddress = host
				extraCfg.NetFlowPort = port
				extraCfg.IPFIXPort = 0
				extraCfg.SFlowPort = 0
				extraColl := collector.New(extraCfg, handler)
				extraCollectors = append(extraCollectors, extraColl)
				go func(name string) {
					if err := extraColl.Start(); err != nil {
						log.Error("Collector %q error: %v", name, err)
					}
				}(ifCfg.Name)
				log.Info("Starting additional collector on %s (%s)", ifCfg.Listen, ifCfg.Name)
			}
		}
	}

	// Set analysis query window to match ring buffer duration if not explicitly configured.
	if cfg.Analysis.QueryWindow <= 0 {
		cfg.Analysis.QueryWindow = cfg.Storage.RingBufferDuration
	}

	// Register all analysis modules.
	engine := analysis.NewEngine(cfg.Analysis, ringBuf,
		analysis.AnomalyDetector{},
		analysis.ScanDetector{},
		analysis.TopTalkers{},
		analysis.DNSVolume{},
		analysis.ProtocolDistribution{},
		analysis.RetransmissionDetector{},
		analysis.FlowAsymmetry{},
		analysis.PortConcentrationDetector{},
		analysis.UnreachableDetector{},
		analysis.NewTalkerDetector{},
		analysis.VoIPQualityDetector{},
		analysis.LongConnectionDetector{},
		analysis.AmplificationDetector{},
		analysis.NetworkSweepDetector{},
		analysis.ICMPFloodDetector{},
		analysis.SYNFloodDetector{},
		analysis.UDPFloodDetector{},
		analysis.RSTFloodDetector{},
		analysis.BruteForceDetector{},
		analysis.SuspiciousFlagsDetector{},
		analysis.BeaconingDetector{},
		analysis.DNSTunnelingDetector{},
		analysis.BroadcastStormDetector{},
		analysis.ICMPTunnelingDetector{},
		analysis.LandAttackDetector{},
		analysis.LateralMovementDetector{},
		analysis.MassEmailDetector{},
	)
	engine.Start()

	// Initialize GeoIP lookup.
	geoLookup := geo.New()
	if cfg.Storage.GeoIPPath != "" {
		if err := geoLookup.LoadCSV(cfg.Storage.GeoIPPath); err != nil {
			log.Warn("Failed to load GeoIP database: %v (using built-in ranges only)", err)
		} else {
			log.Info("Loaded GeoIP database from %s", cfg.Storage.GeoIPPath)
		}
	}

	// Initialize capture manager.
	captureMgr := capture.NewManager(cfg.Capture)

	// Start web server.
	// Resolve static directory relative to binary location if "static" doesn't
	// exist in CWD. If neither exists, the server falls back to its embedded
	// static assets, so the binary remains self-contained.
	staticDir := "static"
	if _, err := os.Stat(staticDir); os.IsNotExist(err) {
		staticDir = ""
		if exe, err := os.Executable(); err == nil {
			candidate := filepath.Join(filepath.Dir(exe), "static")
			if _, err := os.Stat(candidate); err == nil {
				staticDir = candidate
			}
		}
	}
	srv := web.NewServer(cfg.Web, ringBuf, sqlStore, staticDir, engine, geoLookup, captureMgr, counterStore)
	srv.SetAboutInfo(cfg, Version, time.Now())
	go func() {
		if err := srv.Start(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			fatal <- fmt.Errorf("web server: %w", err)
		}
	}()

	// Wait for a shutdown signal or a fatal error.
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, syscall.SIGINT, syscall.SIGTERM)
	exitCode := 0
	select {
	case <-sig:
	case err := <-fatal:
		log.Error("Fatal: %v", err)
		exitCode = 1
	}
	signal.Stop(sig) // a second Ctrl+C ends the process immediately

	log.Info("Shutting down…")
	coll.Stop()
	for _, ec := range extraCollectors {
		ec.Stop()
	}
	for _, src := range captureSources {
		src.Stop()
	}
	captureMgr.StopAll()
	handlerWg.Wait() // Wait for in-flight flow handlers to complete before closing storage.
	engine.Stop()
	if err := srv.Stop(); err != nil {
		log.Warn("Web server shutdown error: %v", err)
	}

	log.Info("FlowLens stopped.")
	return exitCode
}

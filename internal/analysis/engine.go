package analysis

import (
	"net"
	"sort"
	"sync"
	"time"

	"github.com/darkace1998/FlowLens/internal/config"
	"github.com/darkace1998/FlowLens/internal/logging"
	"github.com/darkace1998/FlowLens/internal/storage"
)

// queryWindow returns the configured analysis query window, falling back to
// 10 minutes if not set.
func queryWindow(cfg config.AnalysisConfig) time.Duration {
	if cfg.QueryWindow > 0 {
		return cfg.QueryWindow
	}
	return 10 * time.Minute
}

// ipKey converts an address to a fixed-size map key. IPv4 addresses map to the
// same key in 4- and 16-byte form; a nil address yields the zero key.
func ipKey(ip net.IP) [16]byte {
	var k [16]byte
	copy(k[:], ip.To16())
	return k
}

// ipKeyString formats an ipKey result for display.
func ipKeyString(k [16]byte) string {
	if k == ([16]byte{}) {
		return "0.0.0.0"
	}
	return net.IP(k[:]).String()
}

// Analyzer is the interface that all analysis modules must implement.
type Analyzer interface {
	// Name returns the analyzer's human-readable name.
	Name() string
	// Analyze inspects recent flow data and returns any advisories.
	Analyze(store storage.Storage, cfg config.AnalysisConfig) []Advisory
}

// Engine runs registered analyzers on a configurable schedule and maintains
// a thread-safe rolling history of advisories.
type Engine struct {
	cfg       config.AnalysisConfig
	store     storage.Storage
	analyzers []Analyzer

	mu         sync.RWMutex
	advisories []Advisory

	stop     chan struct{}
	stopOnce sync.Once
	wg       sync.WaitGroup
}

// maxAdvisoryHistory limits the history. Resolved advisories beyond it are
// dropped; active ones are always kept, because dropping one would make the next
// run report it as new again.
const maxAdvisoryHistory = 100

// NewEngine creates a new analysis engine with the given config, storage, and analyzers.
func NewEngine(cfg config.AnalysisConfig, store storage.Storage, analyzers ...Analyzer) *Engine {
	return &Engine{
		cfg:       cfg,
		store:     store,
		analyzers: analyzers,
		stop:      make(chan struct{}),
	}
}

// Start launches the periodic analysis loop in a background goroutine. It runs
// the analyzers immediately once, then on the configured interval. The goroutine
// exits when Stop is called. Start returns immediately and is safe to call from
// the same goroutine that later calls Stop.
func (e *Engine) Start() {
	e.wg.Add(1)
	go func() {
		defer e.wg.Done()

		// Run immediately on start.
		e.runAll()

		interval := e.cfg.Interval
		if interval <= 0 {
			interval = time.Minute // time.NewTicker panics on zero
		}
		ticker := time.NewTicker(interval)
		defer ticker.Stop()

		for {
			select {
			case <-ticker.C:
				e.runAll()
			case <-e.stop:
				return
			}
		}
	}()
}

// Stop signals the engine to stop and waits for it to finish.
// It is idempotent: calling Stop more than once is safe.
func (e *Engine) Stop() {
	e.stopOnce.Do(func() { close(e.stop) })
	e.wg.Wait()
}

// Advisories returns a copy of the advisory history: active before resolved,
// then by severity (CRITICAL first), then newest first.
func (e *Engine) Advisories() []Advisory {
	e.mu.RLock()
	defer e.mu.RUnlock()

	result := make([]Advisory, len(e.advisories))
	copy(result, e.advisories)
	return result
}

// safeAnalyze runs a single analyzer, recovering from panics so that one
// faulty detector cannot crash the whole analysis process.
func safeAnalyze(a Analyzer, store storage.Storage, cfg config.AnalysisConfig) (results []Advisory) {
	defer func() {
		if r := recover(); r != nil {
			logging.Default().Error("Analysis [%s] panicked: %v", a.Name(), r)
			results = nil
		}
	}()
	return a.Analyze(store, cfg)
}

// runAll executes all registered analyzers and merges results into the
// rolling advisory history. Previously-active advisories that are no longer
// reported are marked as resolved rather than deleted.
func (e *Engine) runAll() {
	// Collect new advisories from all analyzers.
	var newAdvisories []Advisory
	for _, a := range e.analyzers {
		results := safeAnalyze(a, e.store, e.cfg)
		if len(results) > 0 {
			logging.Default().Info("Analysis [%s]: %d advisories", a.Name(), len(results))
		}
		newAdvisories = append(newAdvisories, results...)
	}

	now := time.Now()
	current := mergeByTitle(newAdvisories)

	// notify holds advisories that are new or have become more severe.
	var notify []Advisory

	e.mu.Lock()

	// Refresh advisories that are still reported and resolve the others. The
	// timestamp keeps showing when the condition was first seen.
	for i := range e.advisories {
		old := &e.advisories[i]
		if old.Resolved {
			continue
		}
		latest, stillActive := current[old.Title]
		if !stillActive {
			old.Resolved = true
			old.ResolvedAt = now
			continue
		}
		if latest.Severity > old.Severity {
			notify = append(notify, latest)
		}
		old.Severity = latest.Severity
		old.Description = latest.Description
		old.Action = latest.Action
		delete(current, old.Title)
	}

	// What is left was not active before. Iterate the original slice to keep the
	// analyzers' order.
	for _, a := range newAdvisories {
		if latest, isNew := current[a.Title]; isNew {
			e.advisories = append(e.advisories, latest)
			notify = append(notify, latest)
			delete(current, a.Title)
		}
	}

	// Sort: active before resolved, then CRITICAL > WARNING > INFO,
	// then by timestamp (most recent first).
	sort.SliceStable(e.advisories, func(i, j int) bool {
		// Active advisories come before resolved ones.
		if e.advisories[i].Resolved != e.advisories[j].Resolved {
			return !e.advisories[i].Resolved
		}
		if e.advisories[i].Severity != e.advisories[j].Severity {
			return e.advisories[i].Severity > e.advisories[j].Severity
		}
		return e.advisories[i].Timestamp.After(e.advisories[j].Timestamp)
	})

	// Active advisories sort first, so trimming only ever removes resolved ones.
	keep := maxAdvisoryHistory
	for keep < len(e.advisories) && !e.advisories[keep].Resolved {
		keep++
	}
	if len(e.advisories) > keep {
		e.advisories = e.advisories[:keep]
	}

	e.mu.Unlock()

	// Send new advisories to webhook (outside lock).
	sendWebhook(e.cfg.WebhookURL, notify)
}

// mergeByTitle indexes advisories by title, keeping the most severe one when
// several analyzers report the same title.
func mergeByTitle(advisories []Advisory) map[string]Advisory {
	m := make(map[string]Advisory, len(advisories))
	for _, a := range advisories {
		if prev, ok := m[a.Title]; !ok || a.Severity > prev.Severity {
			m[a.Title] = a
		}
	}
	return m
}

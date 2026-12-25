package web

import (
	"context"
	"crypto/tls"
	"embed"
	"html/template"
	"io/fs"
	"net/http"
	"os"
	"time"

	"github.com/darkace1998/FlowLens/internal/analysis"
	"github.com/darkace1998/FlowLens/internal/capture"
	"github.com/darkace1998/FlowLens/internal/collector"
	"github.com/darkace1998/FlowLens/internal/config"
	"github.com/darkace1998/FlowLens/internal/geo"
	"github.com/darkace1998/FlowLens/internal/logging"
	"github.com/darkace1998/FlowLens/internal/storage"
)

//go:embed templates/*.xhtml
var templateFS embed.FS

//go:embed static
var staticFS embed.FS

// Server is the HTTP web server for FlowLens.
type Server struct {
	cfg          config.WebConfig
	ringBuf      *storage.RingBuffer
	sqlStore     *storage.SQLiteStore
	flowSvc      FlowService   // abstracts flow data access for handler decoupling
	reportSvc    ReportService // abstracts report queries (nil when SQLite not configured)
	engine       *analysis.Engine
	geoLookup    *geo.Lookup
	captureMgr   *capture.Manager
	counterStore *collector.CounterStore
	csrf         *csrfManager
	mux          *http.ServeMux
	srv          *http.Server

	// Pre-parsed templates
	tmplDashboard  *template.Template
	tmplFlows      *template.Template
	tmplAdvisories *template.Template
	tmplAbout      *template.Template
	tmplHosts      *template.Template
	tmplReports    *template.Template
	tmplMap        *template.Template
	tmplCapture    *template.Template
	tmplVLANs      *template.Template
	tmplMACs       *template.Template
	tmplSessions   *template.Template
	tmplCounters   *template.Template
	tmplExporters  *template.Template

	// About page info
	fullCfg   config.Config
	version   string
	startTime time.Time
}

// NewServer creates a new web server with the given config and storage backends.
func NewServer(cfg config.WebConfig, ringBuf *storage.RingBuffer, sqlStore *storage.SQLiteStore, staticDir string, engine *analysis.Engine, geoLookup *geo.Lookup, captureMgr *capture.Manager, counterStore *collector.CounterStore) *Server {
	csrf := newCSRFManager()

	s := &Server{
		cfg:          cfg,
		ringBuf:      ringBuf,
		sqlStore:     sqlStore,
		flowSvc:      &defaultFlowService{rb: ringBuf},
		engine:       engine,
		geoLookup:    geoLookup,
		captureMgr:   captureMgr,
		counterStore: counterStore,
		csrf:         csrf,
		mux:          http.NewServeMux(),
	}

	if sqlStore != nil {
		s.reportSvc = &defaultReportService{sql: sqlStore}
	}

	// Parse templates once at startup.
	fmap := template.FuncMap{}
	for k, v := range funcMap {
		fmap[k] = v
	}
	fmap["csrfToken"] = func() template.HTML {
		token := csrf.generate()
		return template.HTML(`<input type="hidden" name="csrf_token" value="` + token + `" />`)
	}

	s.tmplDashboard = template.Must(template.New("layout.xhtml").Funcs(fmap).ParseFS(templateFS, "templates/layout.xhtml", "templates/dashboard.xhtml"))
	s.tmplFlows = template.Must(template.New("layout.xhtml").Funcs(fmap).ParseFS(templateFS, "templates/layout.xhtml", "templates/flows.xhtml"))
	s.tmplAdvisories = template.Must(template.New("layout.xhtml").Funcs(fmap).ParseFS(templateFS, "templates/layout.xhtml", "templates/advisories.xhtml"))
	s.tmplAbout = template.Must(template.New("layout.xhtml").Funcs(fmap).ParseFS(templateFS, "templates/layout.xhtml", "templates/about.xhtml"))
	s.tmplHosts = template.Must(template.New("layout.xhtml").Funcs(fmap).ParseFS(templateFS, "templates/layout.xhtml", "templates/hosts.xhtml"))
	s.tmplReports = template.Must(template.New("layout.xhtml").Funcs(fmap).ParseFS(templateFS, "templates/layout.xhtml", "templates/reports.xhtml"))
	s.tmplMap = template.Must(template.New("layout.xhtml").Funcs(fmap).ParseFS(templateFS, "templates/layout.xhtml", "templates/map.xhtml"))
	s.tmplCapture = template.Must(template.New("layout.xhtml").Funcs(fmap).ParseFS(templateFS, "templates/layout.xhtml", "templates/capture.xhtml"))
	s.tmplVLANs = template.Must(template.New("layout.xhtml").Funcs(fmap).ParseFS(templateFS, "templates/layout.xhtml", "templates/vlans.xhtml"))
	s.tmplMACs = template.Must(template.New("layout.xhtml").Funcs(fmap).ParseFS(templateFS, "templates/layout.xhtml", "templates/macs.xhtml"))
	s.tmplSessions = template.Must(template.New("layout.xhtml").Funcs(fmap).ParseFS(templateFS, "templates/layout.xhtml", "templates/sessions.xhtml"))
	s.tmplCounters = template.Must(template.New("layout.xhtml").Funcs(fmap).ParseFS(templateFS, "templates/layout.xhtml", "templates/counters.xhtml"))
	s.tmplExporters = template.Must(template.New("layout.xhtml").Funcs(fmap).ParseFS(templateFS, "templates/layout.xhtml", "templates/exporters.xhtml"))

	// Register routes. State-changing POST endpoints are CSRF-protected.
	s.mux.HandleFunc("/", s.handleDashboard)
	s.mux.HandleFunc("/flows", s.handleFlows)
	s.mux.HandleFunc("/flows/export", s.handleFlowsExport)
	// Phase 3: Filter preset routes
	s.mux.HandleFunc("/flows/filter-preset/save", csrf.csrfProtect(s.handleSaveFilterPreset))
	s.mux.HandleFunc("/flows/filter-preset/load", s.handleLoadFilterPreset)
	s.mux.HandleFunc("/flows/filter-preset/delete", csrf.csrfProtect(s.handleDeleteFilterPreset))
	s.mux.HandleFunc("/hosts", s.handleHosts)
	s.mux.HandleFunc("/reports", s.handleReports)
	s.mux.HandleFunc("/reports/export", s.handleReportsExport)
	s.mux.HandleFunc("/advisories", s.handleAdvisories)
	s.mux.HandleFunc("/about", s.handleAbout)
	s.mux.HandleFunc("/map", s.handleMap)
	s.mux.HandleFunc("/capture", s.handleCapture)
	s.mux.HandleFunc("/capture/start", csrf.csrfProtect(s.handleCaptureStart))
	s.mux.HandleFunc("/capture/stop", csrf.csrfProtect(s.handleCaptureStop))
	s.mux.HandleFunc("/capture/download", s.handleCaptureDownload)
	s.mux.HandleFunc("/vlans", s.handleVLANs)
	s.mux.HandleFunc("/macs", s.handleMACs)
	s.mux.HandleFunc("/sessions", s.handleSessions)
	s.mux.HandleFunc("/counters", s.handleCounters)
	s.mux.HandleFunc("/exporters", s.handleExporters)
	s.mux.HandleFunc("/pcap/import", s.handlePcapImport)
	s.mux.HandleFunc("/healthz", s.handleHealthz)
	s.mux.HandleFunc("/ping", s.handlePing)

	// JSON API endpoints.
	s.mux.HandleFunc("/api/flows", s.handleAPIFlows)
	s.mux.HandleFunc("/api/hosts", s.handleAPIHosts)
	s.mux.HandleFunc("/api/sessions", s.handleAPISessions)
	s.mux.HandleFunc("/api/advisories", s.handleAPIAdvisories)
	s.mux.HandleFunc("/api/dashboard", s.handleAPIDashboard)
	s.mux.HandleFunc("/api/exporters", s.handleAPIExporters)
	s.mux.HandleFunc("/api/vlans", s.handleAPIVLANs)
	s.mux.HandleFunc("/api/macs", s.handleAPIMACs)

	s.mux.Handle("/static/", http.StripPrefix("/static/", http.FileServer(staticFileSystem(staticDir))))

	// Build the handler chain: Recovery → Request Logging → Request Timeout → Security Headers → Basic Auth → Mux.
	// /healthz is exempt from Basic Auth so that Docker HEALTHCHECK and Kubernetes
	// liveness/readiness probes work when authentication is enabled.
	var handler http.Handler = s.mux
	handler = basicAuth(handler, cfg.Username, cfg.Password)
	handler = exemptHealthz(handler, s.mux)
	handler = securityHeadersMiddleware(handler)
	handler = requestTimeout(handler, 30*time.Second)
	handler = requestLogging(handler)
	handler = recoverMiddleware(handler)

	s.srv = &http.Server{
		Addr:         cfg.Listen,
		Handler:      handler,
		ReadTimeout:  30 * time.Second,
		WriteTimeout: 60 * time.Second,
		IdleTimeout:  120 * time.Second,
	}

	// Configure TLS if both certificate and key are provided.
	if cfg.TLSCert != "" && cfg.TLSKey != "" {
		s.srv.TLSConfig = &tls.Config{
			MinVersion: tls.VersionTLS12,
		}
	}

	return s
}

// Start begins listening and serving HTTP requests. It blocks until the server
// is shut down or encounters a fatal error, and returns http.ErrServerClosed
// after Stop.
func (s *Server) Start() error {
	if s.cfg.TLSCert != "" && s.cfg.TLSKey != "" {
		logging.Default().Info("Web server listening on %s (HTTPS)", s.cfg.Listen)
		return s.srv.ListenAndServeTLS(s.cfg.TLSCert, s.cfg.TLSKey)
	}
	logging.Default().Info("Web server listening on %s", s.cfg.Listen)
	return s.srv.ListenAndServe()
}

// Stop shuts down the web server. Requests in progress get a few seconds to
// finish before their connections are closed.
func (s *Server) Stop() error {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := s.srv.Shutdown(ctx); err != nil {
		return s.srv.Close()
	}
	return nil
}

// SetAboutInfo configures the information displayed on the About page.
func (s *Server) SetAboutInfo(cfg config.Config, version string, startTime time.Time) {
	s.fullCfg = cfg
	s.version = version
	s.startTime = startTime
}

// Mux returns the underlying ServeMux for testing purposes.
func (s *Server) Mux() *http.ServeMux {
	return s.mux
}

// staticFileSystem returns an http.FileSystem serving /static assets. If
// staticDir points to an existing directory on disk, it is preferred (useful
// for development so edits take effect without rebuilding). Otherwise the
// embedded static files are used, making the binary self-contained.
func staticFileSystem(staticDir string) http.FileSystem {
	if staticDir != "" {
		if info, err := os.Stat(staticDir); err == nil && info.IsDir() {
			return http.Dir(staticDir)
		}
	}
	sub, err := fs.Sub(staticFS, "static")
	if err != nil {
		return http.FS(staticFS)
	}
	return http.FS(sub)
}

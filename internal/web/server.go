package web

import (
	"context"
	"embed"
	"encoding/json"
	"errors"
	"io/fs"
	"log/slog"
	"net/http"
	"net/http/pprof"
	"sync/atomic"

	"github.com/a-h/templ"

	"github.com/egorlepa/netshunt/internal/blocklist"
	"github.com/egorlepa/netshunt/internal/config"
	"github.com/egorlepa/netshunt/internal/dns"
	"github.com/egorlepa/netshunt/internal/geosite"
	"github.com/egorlepa/netshunt/internal/healthcheck"
	"github.com/egorlepa/netshunt/internal/metrics"
	"github.com/egorlepa/netshunt/internal/platform"
	"github.com/egorlepa/netshunt/internal/shunt"
	"github.com/egorlepa/netshunt/internal/web/templates"
)

//go:generate go tool templ generate

//go:embed static/*
var staticFS embed.FS

// Reconciler is the interface the web server uses to trigger state reconciliation.
type Reconciler interface {
	Reconcile(ctx context.Context) error
	ApplyMutation(ctx context.Context) error
	ApplyBlocklist(ctx context.Context) error
}

// Scheduler is the optional interface the web server uses to apply auto-update
// schedule changes live (without daemon restart). May be nil if not wired up.
type Scheduler interface {
	Reconfigure() error
}

// TrackerStats is the interface the web server uses to read DNS tracker state.
type TrackerStats interface {
	Count() (domains int, ips int)
	// Members is the tracker's view of the kernel ipset size (domain IPs
	// plus static entries); it spares the dashboard an `ipset list` exec on
	// every poll.
	Members() int
}

// GeositeIndex is the read side of the geosite database the web server
// uses: categories and counts for the Geosite page, entries per category.
// *geosite.Index implements it.
type GeositeIndex interface {
	FileInfo() geosite.FileInfo
	Categories() ([]geosite.CategoryInfo, error)
	Entries(category string) ([]string, bool)
}

// LogReader is the interface the web server uses to read recent log entries.
type LogReader interface {
	Entries() []platform.LogEntry
}

// Server is the web UI HTTP server.
type Server struct {
	Config     *config.Live
	Shunts     *shunt.Store
	Blocklist  *blocklist.Store
	Geosite    GeositeIndex
	Forwarder  *dns.Forwarder
	Reconciler Reconciler
	Scheduler  Scheduler
	Tracker    TrackerStats
	Logs       LogReader
	Logger     *slog.Logger
	Version    string
	mux        *http.ServeMux
	ready      atomic.Bool

	health      *healthRunner
	ksDrops     *ksCounter
	configFile  string
	geositeFile string

	metrics           *metrics.Registry
	blocklistFailures metrics.Counter // failed source fetches
	geositeFailures   metrics.Counter // failed dlc.dat downloads
}

// SetScheduler attaches a Scheduler after construction (the scheduler is
// built later in the daemon lifecycle than the web server).
func (s *Server) SetScheduler(sch Scheduler) {
	s.Scheduler = sch
}

// MarkReady signals that the daemon has finished initial setup.
func (s *Server) MarkReady() {
	s.ready.Store(true)
}

// NewServer creates a web server with all routes registered.
func NewServer(cfg *config.Live, shunts *shunt.Store, blocklistStore *blocklist.Store, geositeIndex GeositeIndex, forwarder *dns.Forwarder, reconciler Reconciler, tracker TrackerStats, logs LogReader, logger *slog.Logger, version string) *Server {
	s := &Server{
		Config:     cfg,
		Shunts:     shunts,
		Blocklist:  blocklistStore,
		Geosite:    geositeIndex,
		Forwarder:  forwarder,
		Reconciler: reconciler,
		Tracker:    tracker,
		Logs:       logs,
		Logger:     logger,
		Version:    version,
		mux:        http.NewServeMux(),
		ksDrops:    &ksCounter{read: readKillSwitchDrops},
		configFile: platform.ConfigFile,

		geositeFile: platform.GeositeFile,
		metrics:     metrics.NewRegistry(),
	}
	s.health = newHealthRunner(func() []healthcheck.Check { return healthcheck.Checks(s.Config.Load(), s.Shunts) })
	templates.AppVersion = version
	s.registerMetrics()
	s.routes()
	return s
}

func (s *Server) routes() {
	// Static files.
	staticSub, _ := fs.Sub(staticFS, "static")
	s.mux.Handle("GET /static/", http.StripPrefix("/static/", http.FileServer(http.FS(staticSub))))

	// Pages.
	s.mux.HandleFunc("GET /{$}", s.handleDashboard)
	s.mux.HandleFunc("GET /dashboard/health", s.handleDashboardHealth)
	s.mux.HandleFunc("GET /api/activity", s.handleActivity)
	s.mux.HandleFunc("GET /shunts", s.handleShuntsPage)
	s.mux.HandleFunc("GET /shunts/{name}", s.handleShuntDetail)
	s.mux.HandleFunc("GET /shunts/{name}/entries", s.handleShuntEntries)
	s.mux.HandleFunc("GET /settings", s.handleSettingsPage)
	s.mux.HandleFunc("GET /diagnostics", s.handleDiagnosticsPage)
	s.mux.HandleFunc("GET /diagnostics/run", s.handleDiagnosticsRun)
	s.mux.HandleFunc("GET /diagnostics/run/{i}", s.handleDiagnosticsRunOne)
	s.mux.HandleFunc("GET /diagnostics/logs", s.handleDiagnosticsLogs)

	// Shunt mutations (htmx).
	s.mux.HandleFunc("POST /shunts", s.handleCreateShunt)
	s.mux.HandleFunc("PUT /shunts/order", s.handleReorderShunts)
	s.mux.HandleFunc("PUT /shunts/{name}", s.handleUpdateShunt)
	s.mux.HandleFunc("DELETE /shunts/{name}", s.handleDeleteShunt)
	s.mux.HandleFunc("PUT /shunts/{name}/enable", s.handleEnableShunt)
	s.mux.HandleFunc("PUT /shunts/{name}/disable", s.handleDisableShunt)
	s.mux.HandleFunc("POST /shunts/{name}/entries", s.handleAddEntry)
	s.mux.HandleFunc("DELETE /shunts/{name}/entries/{value...}", s.handleDeleteEntry)
	s.mux.HandleFunc("POST /shunts/{name}/entries/bulk", s.handleBulkAddEntries)
	s.mux.HandleFunc("POST /shunts/import", s.handleImportShunts)
	s.mux.HandleFunc("GET /shunts/export", s.handleExportShunts)

	// Geosite.
	s.mux.HandleFunc("GET /geosite", s.handleGeositePage)
	s.mux.HandleFunc("POST /geosite/download", s.handleGeositeDownload)
	s.mux.HandleFunc("POST /geosite/update", s.handleGeositeUpdate)
	s.mux.HandleFunc("PUT /geosite/auto-update", s.handleGeositeAutoUpdate)
	s.mux.HandleFunc("GET /geosite/categories/{category}/entries", s.handleGeositeEntries)
	s.mux.HandleFunc("POST /geosite/import/{category}", s.handleGeositeImport)
	s.mux.HandleFunc("DELETE /geosite/import/{category}", s.handleGeositeRemove)

	// Blocklist.
	s.mux.HandleFunc("GET /blocklist", s.handleBlocklistPage)
	s.mux.HandleFunc("PUT /blocklist/enabled", s.handleBlocklistToggleEnabled)
	s.mux.HandleFunc("PUT /blocklist/response", s.handleBlocklistResponse)
	s.mux.HandleFunc("PUT /blocklist/sources/{id}/enabled", s.handleBlocklistSourceToggle)
	s.mux.HandleFunc("POST /blocklist/sources/{id}/update", s.handleBlocklistSourceUpdate)
	s.mux.HandleFunc("POST /blocklist/update", s.handleBlocklistUpdateAll)
	s.mux.HandleFunc("PUT /blocklist/auto-update", s.handleBlocklistAutoUpdate)
	s.mux.HandleFunc("GET /blocklist/check", s.handleBlocklistCheck)

	// Settings.
	s.mux.HandleFunc("PUT /settings", s.handleUpdateSettings)
	s.mux.HandleFunc("GET /settings/export", s.handleExportConfig)

	// Actions.
	s.mux.HandleFunc("POST /actions/reconcile", s.handleActionReconcile)
	s.mux.HandleFunc("PUT /actions/proxy", s.handleSwitchProxy)

	// Prometheus metrics.
	s.mux.Handle("GET /metrics", s.metrics.Handler())
	// Go profiler for memory/CPU investigations on the router (LAN only, like the rest of the UI).
	s.mux.HandleFunc("GET /debug/pprof/", pprof.Index)
	s.mux.HandleFunc("GET /debug/pprof/profile", pprof.Profile)

	// Readiness probe.
	s.mux.HandleFunc("GET /ready", func(w http.ResponseWriter, r *http.Request) {
		if !s.ready.Load() {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		w.WriteHeader(http.StatusOK)
	})
}

// ServeHTTP implements http.Handler. Mutating requests run on a context the
// client cannot cancel: a closed tab or an htmx timeout must not stop an
// ipset/iptables sequence halfway (e.g. after TeardownRules, before the rules
// are back). No deadline either, for the same reason; the slow parts carry
// their own (download clients), the rest are short process spawns.
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		r = r.WithContext(context.WithoutCancel(r.Context()))
	}
	s.mux.ServeHTTP(w, r)
}

// triggerMutation applies shunt changes after a store mutation.
func (s *Server) triggerMutation(ctx context.Context) {
	if err := s.Reconciler.ApplyMutation(ctx); err != nil {
		s.Logger.Error("apply mutation failed", "error", err)
	}
}

// toastTrigger sets HX-Trigger header to show a toast notification.
func toastTrigger(w http.ResponseWriter, msg, typ string) {
	data, _ := json.Marshal(map[string]any{
		"showToast": map[string]string{"message": msg, "type": typ},
	})
	w.Header().Set("HX-Trigger", string(data))
}

// toastAndRefreshHealth sets HX-Trigger to show a toast and re-run dashboard health.
func toastAndRefreshHealth(w http.ResponseWriter, msg, typ string) {
	data, _ := json.Marshal(map[string]any{
		"showToast":     map[string]string{"message": msg, "type": typ},
		"refreshHealth": true,
	})
	w.Header().Set("HX-Trigger", string(data))
}

// errorResponse writes an HTMX-friendly error that shows as a toast instead of
// replacing the target element.
func errorResponse(w http.ResponseWriter, msg string, code int) {
	data, _ := json.Marshal(map[string]any{
		"showToast": map[string]string{"message": msg, "type": "error"},
	})
	w.Header().Set("HX-Retarget", "none")
	w.Header().Set("HX-Trigger", string(data))
	w.WriteHeader(code)
}

// render writes a templ component to w, logging any failure.
// render writes a templ component to w. A render cut short because the
// client went away (closed tab, navigation) is not worth a log line; any
// other failure means a template bug and stays at Warn.
func (s *Server) render(r *http.Request, w http.ResponseWriter, c templ.Component) {
	if err := c.Render(r.Context(), w); err != nil && !errors.Is(err, context.Canceled) {
		s.Logger.Warn("template render failed", "error", err)
	}
}

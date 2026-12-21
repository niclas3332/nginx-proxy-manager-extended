// Package metrics holds the Prometheus metrics of npme in an own registry.
package metrics

import (
	"context"
	"log/slog"
	"net/http"
	"sync"
	"sync/atomic"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/collectors"
	"github.com/prometheus/client_golang/prometheus/promhttp"
)

// DefaultHost is the host label of requests to the default server.
const DefaultHost = "_"

// UnknownHost is the host label of requests whose host ID is not (yet or no longer) a known host.
const UnknownHost = "unknown"

// scrapeTimeout limits the callbacks that run at scrape time (DB size, certificates).
const scrapeTimeout = 2 * time.Second

// Metrics holds the npme metrics. All methods are safe for concurrent use.
type Metrics struct {
	reg *prometheus.Registry

	// drop totals for the System page (sysstats): the same events as the drop counters below
	droppedAnalytics, droppedErrors, droppedEvents atomic.Int64

	requests     *prometheus.CounterVec
	duration     *prometheus.HistogramVec
	respBytes    *prometheus.CounterVec
	reqBytes     *prometheus.CounterVec
	upstreamErrs *prometheus.CounterVec
	hostInfo     *prometheus.GaugeVec

	ingestLines   prometheus.Counter
	ingestDropped *prometheus.CounterVec
	ingestLag     prometheus.Gauge

	mcpToolCalls *prometheus.CounterVec

	notifyEvents     *prometheus.CounterVec
	notifyDropped    prometheus.Counter
	notifyDeliveries *prometheus.CounterVec

	uptimeChecks  *prometheus.CounterVec
	uptimeDropped prometheus.Counter

	errorLogLines *prometheus.CounterVec
	errorCauses   *prometheus.CounterVec
	errorsDropped *prometheus.CounterVec

	scannerHits    prometheus.Counter
	scannerBlocks  *prometheus.CounterVec
	fleetSkipped   *prometheus.CounterVec
	fleetCache     *prometheus.CounterVec
	scannerBlocked prometheus.Counter
	scannerFull    prometheus.Counter

	siteDeploys       *prometheus.CounterVec
	siteReleaseChecks *prometheus.CounterVec

	appRestarts   *prometheus.CounterVec
	appBuilds     *prometheus.CounterVec
	appGuardStops prometheus.Counter

	builds        *prometheus.CounterVec
	buildDuration *prometheus.HistogramVec
	gitPolls      *prometheus.CounterVec
	gitWebhooks   *prometheus.CounterVec

	securityScans *prometheus.CounterVec

	oauthTokens *prometheus.CounterVec

	crowdsecSyncs   *prometheus.CounterVec
	crowdsecSkipped *prometheus.CounterVec
	crowdsecAlerts  *prometheus.CounterVec
	crowdsecAppSec  *prometheus.CounterVec
	crowdsecCaptcha *prometheus.CounterVec
	accessLogFile   *prometheus.CounterVec

	backupRuns        *prometheus.CounterVec
	backupLastSuccess prometheus.Gauge
	backupLastSize    prometheus.Gauge
	backupsBytes      prometheus.Gauge

	mu    sync.Mutex
	seen  map[string]struct{} // host IDs that may have per-host series
	names map[string]string   // host ID → name, as last set by SetHosts
}

// New creates the metrics with a fresh registry that also has the Go and process collectors.
func New() *Metrics {
	m := &Metrics{
		reg: prometheus.NewRegistry(),
		requests: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "npme_http_requests_total",
			Help: "HTTP requests handled by nginx, by host ID and status class.",
		}, []string{"host", "status_class"}),
		duration: prometheus.NewHistogramVec(prometheus.HistogramOpts{
			Name:    "npme_http_request_duration_seconds",
			Help:    "Request time as logged by nginx, by host ID.",
			Buckets: []float64{.005, .01, .025, .05, .1, .25, .5, 1, 2.5, 5, 10, 30, 60},
		}, []string{"host"}),
		respBytes: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "npme_http_response_bytes_total",
			Help: "Bytes sent to clients, by host ID.",
		}, []string{"host"}),
		reqBytes: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "npme_http_request_bytes_total",
			Help: "Request bytes received from clients, by host ID.",
		}, []string{"host"}),
		upstreamErrs: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "npme_upstream_errors_total",
			Help: "Requests that failed at the upstream, by host ID.",
		}, []string{"host"}),
		hostInfo: prometheus.NewGaugeVec(prometheus.GaugeOpts{
			Name: "npme_host_info",
			Help: "Maps a host ID to its name. Always 1.",
		}, []string{"host", "name"}),
		ingestLines: prometheus.NewCounter(prometheus.CounterOpts{
			Name: "npme_ingest_lines_total",
			Help: "Access log lines received from nginx.",
		}),
		ingestDropped: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "npme_ingest_dropped_total",
			Help: "Access log lines not stored, by reason (queue_full, parse, write, shutdown).",
		}, []string{"reason"}),
		ingestLag: prometheus.NewGauge(prometheus.GaugeOpts{
			Name: "npme_ingest_lag_seconds",
			Help: "Delay between the time of the last processed access log line and its processing.",
		}),
		mcpToolCalls: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "npme_mcp_tool_calls_total",
			Help: "MCP tool calls, by tool name and outcome (ok, error).",
		}, []string{"tool", "outcome"}),
		notifyEvents: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "npme_notification_events_total",
			Help: "Notification events stored, by event type.",
		}, []string{"type"}),
		notifyDropped: prometheus.NewCounter(prometheus.CounterOpts{
			Name: "npme_notification_events_dropped_total",
			Help: "Notification events and resolves dropped because the queue was full.",
		}),
		notifyDeliveries: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "npme_notification_deliveries_total",
			Help: "Notification deliveries by channel type and outcome (sent, failed, suppressed).",
		}, []string{"channel_type", "outcome"}),
		uptimeChecks: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "npme_uptime_checks_total",
			Help: "Uptime checks by monitor type and result (ok, failed, unknown).",
		}, []string{"type", "result"}),
		uptimeDropped: prometheus.NewCounter(prometheus.CounterOpts{
			Name: "npme_uptime_records_dropped_total",
			Help: "Uptime check records not stored because their write failed repeatedly.",
		}),
		errorLogLines: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "npme_error_log_lines_total",
			Help: "nginx error log lines received, by result (classified, ignored, invalid).",
		}, []string{"result"}),
		errorCauses: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "npme_errors_total",
			Help: "Errors (5xx requests, stream errors, system failures), by cause.",
		}, []string{"cause"}),
		errorsDropped: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "npme_errors_dropped_total",
			Help: "Error log lines or error rows lost or finalized early, by reason (queue_full, shutdown, held_full, buffer_full, store_failed).",
		}, []string{"reason"}),
		scannerHits: prometheus.NewCounter(prometheus.CounterOpts{
			Name: "npme_scanner_hits_total",
			Help: "Requests with status 401, 403 or 404 whose path matched a scanner pattern.",
		}),
		scannerBlocks: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "npme_scanner_blocks_total",
			Help: "Addresses blocked by the scanner blocker, by reason (auto, manual).",
		}, []string{"reason"}),
		fleetSkipped: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "npme_fleet_blocks_skipped_total",
			Help: "Fleet blocks not made or not applied because a list is full, by reason (fleet_full: 10000 fleet blocks on the controller; instance_full: 50000 blocks on this instance).",
		}, []string{"reason"}),
		fleetCache: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "npme_fleet_cache_requests_total",
			Help: "Instance answers of live fleet operations on a controller, by result (fresh: from the cache, stale: an older cached answer, pending: no answer yet, miss: asked and answered in time).",
		}, []string{"result"}),
		scannerFull: prometheus.NewCounter(prometheus.CounterOpts{
			Name: "npme_scanner_tracker_full_total",
			Help: "Scanner hits of new addresses that were not scored because 50000 addresses are tracked.",
		}),
		scannerBlocked: prometheus.NewCounter(prometheus.CounterOpts{
			Name: "npme_scanner_blocked_requests_total",
			Help: "Requests from blocked addresses (scanner, CrowdSec or user agents) that nginx refused: closed with status 444 or answered with the block response.",
		}),
		siteDeploys: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "npme_site_deploys_total",
			Help: "Site deploys by source (upload, upload_url, push, release) and result (ok, failed).",
		}, []string{"source", "result"}),
		siteReleaseChecks: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "npme_site_release_checks_total",
			Help: "GitHub release checks of sites, by result (not_modified, unchanged, deployed, failed, rate_limited, skipped).",
		}, []string{"result"}),
		appRestarts: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "npme_app_restarts_total",
			Help: "Automatic app restarts, by app name and reason (crash, start_timeout, unhealthy, memory).",
		}, []string{"app", "reason"}),
		appBuilds: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "npme_app_builds_total",
			Help: "App builds, by result (ok, failed).",
		}, []string{"result"}),
		appGuardStops: prometheus.NewCounter(prometheus.CounterOpts{
			Name: "npme_app_guard_stops_total",
			Help: "Actions of the container memory guard: apps stopped, or builds and extractions of the biggest app cancelled.",
		}),
		builds: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "npme_builds_total",
			Help: "Finished git builds, by target (site, app) and result (succeeded, failed, cancelled, superseded).",
		}, []string{"target", "result"}),
		buildDuration: prometheus.NewHistogramVec(prometheus.HistogramOpts{
			Name:    "npme_build_duration_seconds",
			Help:    "Duration of finished git builds, by target (site, app).",
			Buckets: []float64{10, 30, 60, 120, 300, 600, 1200, 1800, 3600},
		}, []string{"target"}),
		gitPolls: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "npme_git_polls_total",
			Help: "Polls of git sources (ls-remote), by result (unchanged, changed, failed).",
		}, []string{"result"}),
		gitWebhooks: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "npme_git_webhooks_total",
			Help: "Git webhook deliveries, by result (accepted, ignored, bad_signature, unknown, rate_limited).",
		}, []string{"result"}),
		securityScans: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "npme_security_scans_total",
			Help: "Vulnerability scans of sites and apps, by result (ok, failed).",
		}, []string{"result"}),
		oauthTokens: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "npme_oauth_tokens_issued_total",
			Help: "OAuth access and refresh token pairs issued for /mcp, by grant type (authorization_code, refresh_token).",
		}, []string{"grant_type"}),
		crowdsecSyncs: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "npme_crowdsec_syncs_total",
			Help: "Decision syncs with the CrowdSec Local API, by result (ok, failed).",
		}, []string{"result"}),
		crowdsecSkipped: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "npme_crowdsec_skipped_total",
			Help: "CrowdSec decisions that block no address, counted when the reason is first seen, by reason.",
		}, []string{"reason"}),
		crowdsecAlerts: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "npme_crowdsec_alerts_total",
			Help: "Scanner blocks pushed to the CrowdSec Local API as alerts, by result (sent, failed: a send attempt failed, dropped: given up).",
		}, []string{"result"}),
		crowdsecAppSec: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "npme_crowdsec_appsec_requests_total",
			Help: "Requests checked with the CrowdSec AppSec component, by result (allow, block, error: allowed because the check failed).",
		}, []string{"result"}),
		crowdsecCaptcha: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "npme_crowdsec_captcha_total",
			Help: "Answers to the CrowdSec captcha page, by result (solved, failed, error).",
		}, []string{"result"}),
		accessLogFile: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "npme_access_log_file_lines_total",
			Help: "Lines of the access log file for CrowdSec, by result (written, dropped).",
		}, []string{"result"}),
		backupRuns: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "npme_backup_runs_total",
			Help: "Finished backups by kind (manual, scheduled, pre_restore) and result (success, failed).",
		}, []string{"kind", "result"}),
		backupLastSuccess: prometheus.NewGauge(prometheus.GaugeOpts{
			Name: "npme_backup_last_success_timestamp_seconds",
			Help: "Unix time of the last successful backup, 0 = never.",
		}),
		backupLastSize: prometheus.NewGauge(prometheus.GaugeOpts{
			Name: "npme_backup_last_size_bytes",
			Help: "Size of the last successful backup file.",
		}),
		backupsBytes: prometheus.NewGauge(prometheus.GaugeOpts{
			Name: "npme_backups_bytes",
			Help: "Total size of all backup files.",
		}),
		seen:  map[string]struct{}{},
		names: map[string]string{},
	}
	for _, k := range []string{"manual", "scheduled", "pre_restore"} {
		for _, r := range []string{"success", "failed"} {
			m.backupRuns.WithLabelValues(k, r)
		}
	}
	for _, t := range []string{"site", "app"} {
		for _, r := range []string{"succeeded", "failed", "cancelled", "superseded"} {
			m.builds.WithLabelValues(t, r)
		}
	}
	for _, r := range []string{"unchanged", "changed", "failed"} {
		m.gitPolls.WithLabelValues(r)
	}
	for _, r := range []string{"ok", "failed"} {
		m.securityScans.WithLabelValues(r)
	}
	for _, g := range []string{"authorization_code", "refresh_token"} {
		m.oauthTokens.WithLabelValues(g)
	}
	for _, r := range []string{"ok", "failed"} {
		m.crowdsecSyncs.WithLabelValues(r)
	}
	for _, r := range []string{"sent", "failed", "dropped"} {
		m.crowdsecAlerts.WithLabelValues(r)
	}
	for _, r := range []string{"allow", "block", "error"} {
		m.crowdsecAppSec.WithLabelValues(r)
	}
	for _, r := range []string{"solved", "failed", "error"} {
		m.crowdsecCaptcha.WithLabelValues(r)
	}
	for _, r := range []string{"written", "dropped"} {
		m.accessLogFile.WithLabelValues(r)
	}
	for _, r := range []string{"unsupported_type", "unsupported_scope", "invalid_value", "range_too_large", "protected", "limit"} {
		m.crowdsecSkipped.WithLabelValues(r)
	}
	for _, r := range []string{"accepted", "ignored", "bad_signature", "unknown", "rate_limited"} {
		m.gitWebhooks.WithLabelValues(r)
	}
	for _, r := range []string{"ok", "failed"} {
		m.appBuilds.WithLabelValues(r)
	}
	for _, src := range []string{"upload", "upload_url", "push", "release"} {
		for _, r := range []string{"ok", "failed"} {
			m.siteDeploys.WithLabelValues(src, r)
		}
	}
	for _, r := range []string{"not_modified", "unchanged", "deployed", "failed", "rate_limited", "skipped"} {
		m.siteReleaseChecks.WithLabelValues(r)
	}
	for _, r := range []string{"classified", "ignored", "invalid"} {
		m.errorLogLines.WithLabelValues(r)
	}
	for _, r := range []string{"queue_full", "shutdown", "held_full", "buffer_full", "store_failed"} {
		m.errorsDropped.WithLabelValues(r)
	}
	for _, r := range []string{"auto", "manual"} {
		m.scannerBlocks.WithLabelValues(r)
	}
	for _, r := range []string{"fleet_full", "instance_full"} {
		m.fleetSkipped.WithLabelValues(r)
	}
	for _, r := range []string{"fresh", "stale", "pending", "miss"} {
		m.fleetCache.WithLabelValues(r)
	}
	for _, r := range []string{"queue_full", "parse", "write", "shutdown"} {
		m.ingestDropped.WithLabelValues(r)
	}
	for _, t := range []string{"smtp", "pushover", "webpush", "webhook", "ntfy", "gotify", "telegram"} {
		for _, o := range []string{"sent", "failed", "suppressed"} {
			m.notifyDeliveries.WithLabelValues(t, o)
		}
	}
	for _, t := range []string{"http", "tcp", "ping", "cert", "passive"} {
		for _, r := range []string{"ok", "failed", "unknown"} {
			m.uptimeChecks.WithLabelValues(t, r)
		}
	}
	m.reg.MustRegister(
		collectors.NewGoCollector(),
		collectors.NewProcessCollector(collectors.ProcessCollectorOpts{}),
		m.requests, m.duration, m.respBytes, m.reqBytes, m.upstreamErrs, m.hostInfo,
		m.ingestLines, m.ingestDropped, m.ingestLag, m.mcpToolCalls,
		m.notifyEvents, m.notifyDropped, m.notifyDeliveries, m.uptimeChecks, m.uptimeDropped,
		m.errorLogLines, m.errorCauses, m.errorsDropped,
		m.backupRuns, m.backupLastSuccess, m.backupLastSize, m.backupsBytes,
		m.scannerHits, m.scannerBlocks, m.scannerBlocked, m.scannerFull, m.fleetSkipped, m.fleetCache,
		m.siteDeploys, m.siteReleaseChecks,
		m.appRestarts, m.appBuilds, m.appGuardStops,
		m.builds, m.buildDuration, m.gitPolls, m.gitWebhooks,
		m.securityScans, m.oauthTokens,
		m.crowdsecSyncs, m.crowdsecSkipped, m.crowdsecAlerts, m.crowdsecAppSec, m.crowdsecCaptcha, m.accessLogFile,
	)
	return m
}

// Handler serves the metrics in the Prometheus text format. It does no authentication.
func (m *Metrics) Handler() http.Handler {
	return promhttp.HandlerFor(m.reg, promhttp.HandlerOpts{
		ErrorLog:      slog.NewLogLogger(slog.Default().Handler(), slog.LevelWarn),
		ErrorHandling: promhttp.ContinueOnError,
	})
}

func statusClass(status int) string {
	switch {
	case status >= 100 && status < 200:
		return "1xx"
	case status >= 200 && status < 300:
		return "2xx"
	case status >= 300 && status < 400:
		return "3xx"
	case status >= 400 && status < 500:
		return "4xx"
	case status >= 500 && status < 600:
		return "5xx"
	}
	return "other"
}

// ObserveRequest counts one request. host is the host ID, DefaultHost for the default server. seconds < 0 (a
// long-lived WebSocket or server-sent events request) counts the request but adds no duration.
func (m *Metrics) ObserveRequest(host string, status int, seconds float64, bytesOut, bytesIn int64, upstreamError bool) {
	// The lock keeps SetHosts from deleting a host's series between the
	// bookkeeping and the updates below (a series would stay forever).
	m.mu.Lock()
	defer m.mu.Unlock()
	m.seen[host] = struct{}{}
	m.requests.WithLabelValues(host, statusClass(status)).Inc()
	if seconds >= 0 {
		m.duration.WithLabelValues(host).Observe(seconds)
	}
	if bytesOut > 0 {
		m.respBytes.WithLabelValues(host).Add(float64(bytesOut))
	}
	if bytesIn > 0 {
		m.reqBytes.WithLabelValues(host).Add(float64(bytesIn))
	}
	if upstreamError {
		m.upstreamErrs.WithLabelValues(host).Inc()
	}
}

// IngestLine counts one received access log line.
func (m *Metrics) IngestLine() { m.ingestLines.Inc() }

// IngestDropped counts one line that was not stored: reason is queue_full, parse, write or shutdown.
func (m *Metrics) IngestDropped(reason string) {
	m.ingestDropped.WithLabelValues(reason).Inc()
	m.droppedAnalytics.Add(1)
}

// SetIngestLag sets the delay of the last processed line.
func (m *Metrics) SetIngestLag(seconds float64) { m.ingestLag.Set(seconds) }

// MCPToolCall counts one MCP tool call: outcome is ok or error.
func (m *Metrics) MCPToolCall(tool, outcome string) {
	m.mcpToolCalls.WithLabelValues(tool, outcome).Inc()
}

// NotificationEvent counts one stored notification event of the given type.
func (m *Metrics) NotificationEvent(eventType string) {
	m.notifyEvents.WithLabelValues(eventType).Inc()
}

// NotificationEventDropped counts one event or resolve dropped because the queue was full.
func (m *Metrics) NotificationEventDropped() {
	m.notifyDropped.Inc()
	m.droppedEvents.Add(1)
}

// NotificationDelivery counts one delivery outcome: sent, failed or suppressed.
func (m *Metrics) NotificationDelivery(channelType, outcome string) {
	m.notifyDeliveries.WithLabelValues(channelType, outcome).Inc()
}

// UptimeCheck counts one uptime check: result is ok, failed or unknown.
func (m *Metrics) UptimeCheck(monitorType, result string) {
	m.uptimeChecks.WithLabelValues(monitorType, result).Inc()
}

// UptimeRecordsDropped counts uptime records dropped after their write failed repeatedly.
func (m *Metrics) UptimeRecordsDropped(n int) { m.uptimeDropped.Add(float64(n)) }

// BackupRun counts one finished backup: kind is manual, scheduled or pre_restore, result success or failed.
func (m *Metrics) BackupRun(kind, result string) { m.backupRuns.WithLabelValues(kind, result).Inc() }

// BackupLastSuccess sets the time of the last successful backup (zero time = never) and its file size.
func (m *Metrics) BackupLastSuccess(at time.Time, size int64) {
	if at.IsZero() {
		m.backupLastSuccess.Set(0)
	} else {
		m.backupLastSuccess.Set(float64(at.Unix()))
	}
	m.backupLastSize.Set(float64(size))
}

// BackupsBytes sets the total size of all backup files.
func (m *Metrics) BackupsBytes(n int64) { m.backupsBytes.Set(float64(n)) }

// ErrorLogLine counts one nginx error log line: result is classified, ignored or invalid.
func (m *Metrics) ErrorLogLine(result string) { m.errorLogLines.WithLabelValues(result).Inc() }

// ErrorCause counts one error with the given cause code.
func (m *Metrics) ErrorCause(cause string) { m.errorCauses.WithLabelValues(cause).Inc() }

// PrecreateErrorCauses creates the npme_errors_total series of the given cause codes with 0.
func (m *Metrics) PrecreateErrorCauses(codes []string) {
	for _, c := range codes {
		m.errorCauses.WithLabelValues(c)
	}
}

// ErrorDropped counts one error log line or error row that was lost or finalized early: reason is queue_full,
// shutdown, held_full, buffer_full or store_failed.
func (m *Metrics) ErrorDropped(reason string) {
	m.errorsDropped.WithLabelValues(reason).Inc()
	m.droppedErrors.Add(1)
}

// DroppedTotals returns the number of entries dropped since start per queue: analytics (access log lines), errors
// (error rows and log lines) and events (notification events).
func (m *Metrics) DroppedTotals() map[string]int64 {
	return map[string]int64{"analytics": m.droppedAnalytics.Load(), "errors": m.droppedErrors.Load(), "events": m.droppedEvents.Load()}
}

// RegisterErrorSpikes adds npme_error_spikes_open (the number of open error spikes). A nil open registers
// nothing. Call it at most once.
func (m *Metrics) RegisterErrorSpikes(open func() int) {
	if open == nil {
		return
	}
	m.reg.MustRegister(prometheus.NewGaugeFunc(prometheus.GaugeOpts{
		Name: "npme_error_spikes_open",
		Help: "Open error spikes.",
	}, func() (v float64) {
		defer func() {
			if r := recover(); r != nil {
				slog.Error("metrics: error spike count panicked", "panic", r)
				v = 0
			}
		}()
		return float64(open())
	}))
}

// ScannerHit counts one request that matched a scanner pattern.
func (m *Metrics) ScannerHit() { m.scannerHits.Inc() }

// ScannerBlock counts one new block: reason is auto or manual.
func (m *Metrics) ScannerBlock(reason string) { m.scannerBlocks.WithLabelValues(reason).Inc() }

// FleetBlockSkipped counts one fleet block that was not made (fleet_full) or not applied (instance_full) because a
// list is full.
func (m *Metrics) FleetBlockSkipped(reason string) { m.fleetSkipped.WithLabelValues(reason).Inc() }

// FleetCacheRequest counts one instance answer of a live fleet operation: fresh, stale, pending or miss.
func (m *Metrics) FleetCacheRequest(result string) { m.fleetCache.WithLabelValues(result).Inc() }

// RegisterFleetCache adds npme_fleet_cache_bytes (the memory of the controller's live fleet cache); bytes runs at
// scrape time and must only read memory. A nil bytes registers nothing. Call it at most once.
func (m *Metrics) RegisterFleetCache(bytes func() int64) {
	if bytes == nil {
		return
	}
	m.reg.MustRegister(prometheus.NewGaugeFunc(prometheus.GaugeOpts{
		Name: "npme_fleet_cache_bytes",
		Help: "Memory of the controller's live fleet cache (instance answers and keys).",
	}, func() (v float64) {
		defer func() {
			if r := recover(); r != nil {
				slog.Error("metrics: fleet cache size panicked", "panic", r)
				v = 0
			}
		}()
		return float64(bytes())
	}))
}

// ScannerBlockedRequest counts one request from a blocked address (status 444 or the block response).
func (m *Metrics) ScannerBlockedRequest() { m.scannerBlocked.Inc() }

// ScannerTrackerFull counts n hits of new addresses the full tracker did not score.
func (m *Metrics) ScannerTrackerFull(n uint64) { m.scannerFull.Add(float64(n)) }

// RegisterScannerBlocked adds npme_scanner_blocked_ips (the number of actively blocked addresses). A nil count
// registers nothing. Call it at most once.
func (m *Metrics) RegisterScannerBlocked(count func() int) {
	if count == nil {
		return
	}
	m.reg.MustRegister(prometheus.NewGaugeFunc(prometheus.GaugeOpts{
		Name: "npme_scanner_blocked_ips",
		Help: "Actively blocked addresses.",
	}, func() (v float64) {
		defer func() {
			if r := recover(); r != nil {
				slog.Error("metrics: blocked address count panicked", "panic", r)
				v = 0
			}
		}()
		return float64(count())
	}))
}

// SiteDeploy counts one site deploy: result is ok or failed.
func (m *Metrics) SiteDeploy(source, result string) {
	m.siteDeploys.WithLabelValues(source, result).Inc()
}

// SiteReleaseCheck counts one GitHub release check of a site.
func (m *Metrics) SiteReleaseCheck(result string) { m.siteReleaseChecks.WithLabelValues(result).Inc() }

// AppRestart counts one automatic restart of an app (reason crash, start_timeout, unhealthy or memory).
func (m *Metrics) AppRestart(app, reason string) { m.appRestarts.WithLabelValues(app, reason).Inc() }

// AppBuild counts one finished app build: result is ok or failed.
func (m *Metrics) AppBuild(result string) { m.appBuilds.WithLabelValues(result).Inc() }

// GuardStop counts one action of the container memory guard (an app stopped, or its builds and extractions cancelled).
func (m *Metrics) GuardStop() { m.appGuardStops.Inc() }

// Build counts one finished git build (target site or app; result succeeded, failed, cancelled or superseded) and
// observes its duration when d > 0 (superseded builds never ran).
func (m *Metrics) Build(target, result string, d time.Duration) {
	m.builds.WithLabelValues(target, result).Inc()
	if d > 0 {
		m.buildDuration.WithLabelValues(target).Observe(d.Seconds())
	}
}

// GitPoll counts one poll of a git source: result unchanged, changed or failed.
func (m *Metrics) GitPoll(result string) { m.gitPolls.WithLabelValues(result).Inc() }

// GitWebhook counts one git webhook delivery: result accepted, ignored, bad_signature, unknown or rate_limited.
func (m *Metrics) GitWebhook(result string) { m.gitWebhooks.WithLabelValues(result).Inc() }

// RegisterBuilds adds npme_build_queue_length (queued git builds) and npme_previews{target} (preview versions by
// target site or app). Both functions run at scrape time and must only read memory. Nil functions register nothing.
// Call it at most once.
func (m *Metrics) RegisterBuilds(queueLen func() float64, previews func() map[string]float64) {
	if queueLen != nil {
		m.reg.MustRegister(prometheus.NewGaugeFunc(prometheus.GaugeOpts{
			Name: "npme_build_queue_length",
			Help: "Git builds waiting in the queue.",
		}, func() (v float64) {
			defer func() {
				if r := recover(); r != nil {
					slog.Error("metrics: build queue length panicked", "panic", r)
					v = 0
				}
			}()
			return queueLen()
		}))
	}
	if previews != nil {
		desc := prometheus.NewDesc("npme_previews", "Preview versions of git sources, by target (site, app).", []string{"target"}, nil)
		m.reg.MustRegister(&funcCollector{desc: desc, collect: func(ch chan<- prometheus.Metric) {
			for target, n := range previews() {
				ch <- prometheus.MustNewConstMetric(desc, prometheus.GaugeValue, n, target)
			}
		}})
	}
}

// OAuthTokenIssued counts one issued OAuth token pair: grant type authorization_code or refresh_token.
func (m *Metrics) OAuthTokenIssued(grantType string) { m.oauthTokens.WithLabelValues(grantType).Inc() }

// CrowdSecSync counts one decision sync with the CrowdSec LAPI: result ok or failed.
func (m *Metrics) CrowdSecSync(result string) { m.crowdsecSyncs.WithLabelValues(result).Inc() }

// CrowdSecAlert counts one alert push outcome: sent, failed (an attempt failed) or dropped (given up).
func (m *Metrics) CrowdSecAlert(result string, n int) {
	if n > 0 {
		m.crowdsecAlerts.WithLabelValues(result).Add(float64(n))
	}
}

// CrowdSecAppSec counts one AppSec check: allow, block or error (allowed because the check failed).
func (m *Metrics) CrowdSecAppSec(result string) { m.crowdsecAppSec.WithLabelValues(result).Inc() }

// CrowdSecCaptcha counts one captcha answer: solved, failed or error.
func (m *Metrics) CrowdSecCaptcha(result string) { m.crowdsecCaptcha.WithLabelValues(result).Inc() }

// AccessLogFile counts lines of the access log file: written or dropped.
func (m *Metrics) AccessLogFile(result string, n int) {
	if n > 0 {
		m.accessLogFile.WithLabelValues(result).Add(float64(n))
	}
}

// CrowdSecSkipped counts n decisions that newly block no address for reason.
func (m *Metrics) CrowdSecSkipped(reason string, n int) {
	if n > 0 {
		m.crowdsecSkipped.WithLabelValues(reason).Add(float64(n))
	}
}

// CrowdSecState is what the CrowdSec gauges show: current decisions by scope (ip, range, other), blocked addresses
// and the Unix time of the last successful sync (0 = never).
type CrowdSecState struct {
	Decisions   map[string]int
	Addresses   int
	LastSuccess float64
}

// RegisterCrowdSec adds npme_crowdsec_decisions{scope}, npme_crowdsec_blocked_addresses and
// npme_crowdsec_last_success_timestamp_seconds; state runs at scrape time and must only read memory. A nil state
// registers nothing. Call it at most once.
func (m *Metrics) RegisterCrowdSec(state func() CrowdSecState) {
	if state == nil {
		return
	}
	dec := prometheus.NewDesc("npme_crowdsec_decisions", "Current CrowdSec decisions, by scope (ip, range, other).", []string{"scope"}, nil)
	addrs := prometheus.NewDesc("npme_crowdsec_blocked_addresses", "Addresses blocked because of CrowdSec decisions.", nil, nil)
	last := prometheus.NewDesc("npme_crowdsec_last_success_timestamp_seconds", "Unix time of the last successful CrowdSec sync (0 = never).", nil, nil)
	m.reg.MustRegister(&funcCollector{desc: dec, collect: func(ch chan<- prometheus.Metric) {
		st := state()
		for _, scope := range []string{"ip", "range", "other"} {
			ch <- prometheus.MustNewConstMetric(dec, prometheus.GaugeValue, float64(st.Decisions[scope]), scope)
		}
	}}, &funcCollector{desc: addrs, collect: func(ch chan<- prometheus.Metric) {
		ch <- prometheus.MustNewConstMetric(addrs, prometheus.GaugeValue, float64(state().Addresses))
	}}, &funcCollector{desc: last, collect: func(ch chan<- prometheus.Metric) {
		ch <- prometheus.MustNewConstMetric(last, prometheus.GaugeValue, state().LastSuccess)
	}})
}

// SecurityScan counts one vulnerability scan of a site or app: result ok or failed.
func (m *Metrics) SecurityScan(result string) { m.securityScans.WithLabelValues(result).Inc() }

// securitySeverities are the labels of npme_security_findings; every one always has a series.
var securitySeverities = []string{"critical", "high", "medium", "low", "unknown"}

// RegisterSecurity adds npme_security_findings{severity} (open findings of all sites and apps) and
// npme_security_last_success_timestamp_seconds (newest successful scan, 0 = never). Both functions run at scrape time
// and must only read memory. Nil functions register nothing. Call it at most once.
func (m *Metrics) RegisterSecurity(findings func() map[string]int, lastSuccess func() float64) {
	if findings != nil {
		desc := prometheus.NewDesc("npme_security_findings", "Open vulnerability findings of sites and apps, by severity.", []string{"severity"}, nil)
		m.reg.MustRegister(&funcCollector{desc: desc, collect: func(ch chan<- prometheus.Metric) {
			counts := findings()
			for _, sev := range securitySeverities {
				ch <- prometheus.MustNewConstMetric(desc, prometheus.GaugeValue, float64(counts[sev]), sev)
			}
		}})
	}
	if lastSuccess != nil {
		m.reg.MustRegister(prometheus.NewGaugeFunc(prometheus.GaugeOpts{
			Name: "npme_security_last_success_timestamp_seconds",
			Help: "Unix time of the newest successful vulnerability scan of any site or app (0 = never).",
		}, func() (v float64) {
			defer func() {
				if r := recover(); r != nil {
					slog.Error("metrics: security last success panicked", "panic", r)
					v = 0
				}
			}()
			return lastSuccess()
		}))
	}
}

// AppMetric is one app for the app gauges: its name, whether it is running and healthy, and its last resource sample.
type AppMetric struct {
	App         string
	Up          bool
	MemoryBytes int64
	CPURatio    float64
	Processes   int
}

// RegisterApps adds npme_app_up{app}, npme_app_memory_bytes{app}, npme_app_cpu_ratio{app} and
// npme_app_processes{app}; list runs at scrape time and must only read memory. A nil list registers nothing. Call it
// at most once.
func (m *Metrics) RegisterApps(list func() []AppMetric) {
	if list == nil {
		return
	}
	upDesc := prometheus.NewDesc("npme_app_up", "1 if the app is running and healthy, else 0.", []string{"app"}, nil)
	memDesc := prometheus.NewDesc("npme_app_memory_bytes", "Resident memory (RSS) of all processes of the app.", []string{"app"}, nil)
	cpuDesc := prometheus.NewDesc("npme_app_cpu_ratio", "CPU use of the app in cores (1 = one core fully used).", []string{"app"}, nil)
	procDesc := prometheus.NewDesc("npme_app_processes", "Processes of the app.", []string{"app"}, nil)
	each := func(fn func(a AppMetric)) {
		done := map[string]struct{}{}
		for _, a := range list() {
			if _, dup := done[a.App]; dup {
				continue // a duplicate series would fail the whole scrape
			}
			done[a.App] = struct{}{}
			fn(a)
		}
	}
	gauge := func(desc *prometheus.Desc, value func(a AppMetric) float64) *funcCollector {
		return &funcCollector{desc: desc, collect: func(ch chan<- prometheus.Metric) {
			each(func(a AppMetric) { ch <- prometheus.MustNewConstMetric(desc, prometheus.GaugeValue, value(a), a.App) })
		}}
	}
	m.reg.MustRegister(
		gauge(upDesc, func(a AppMetric) float64 {
			if a.Up {
				return 1
			}
			return 0
		}),
		gauge(memDesc, func(a AppMetric) float64 { return float64(a.MemoryBytes) }),
		gauge(cpuDesc, func(a AppMetric) float64 { return a.CPURatio }),
		gauge(procDesc, func(a AppMetric) float64 { return float64(a.Processes) }),
	)
}

// ContainerMemory is the memory of npme's container: Known is false without cgroup v2 (no series), HasLimit false
// without a memory limit (no limit series).
type ContainerMemory struct {
	WorkingSet, Limit int64
	Known, HasLimit   bool
}

// RegisterContainerMemory adds npme_container_memory_working_set_bytes and npme_container_memory_limit_bytes; get
// runs at scrape time and must only read memory. A nil get registers nothing. Call it at most once.
func (m *Metrics) RegisterContainerMemory(get func() ContainerMemory) {
	if get == nil {
		return
	}
	wsDesc := prometheus.NewDesc("npme_container_memory_working_set_bytes",
		"Memory of the container without inactive page cache (cgroup v2 memory.current - inactive_file).", nil, nil)
	limDesc := prometheus.NewDesc("npme_container_memory_limit_bytes", "Memory limit of the container (cgroup v2 memory.max).", nil, nil)
	m.reg.MustRegister(&funcCollector{desc: wsDesc, collect: func(ch chan<- prometheus.Metric) {
		if c := get(); c.Known {
			ch <- prometheus.MustNewConstMetric(wsDesc, prometheus.GaugeValue, float64(c.WorkingSet))
		}
	}}, &funcCollector{desc: limDesc, collect: func(ch chan<- prometheus.Metric) {
		if c := get(); c.Known && c.HasLimit {
			ch <- prometheus.MustNewConstMetric(limDesc, prometheus.GaugeValue, float64(c.Limit))
		}
	}})
}

// RegisterSiteStorage adds npme_site_storage_bytes (the size of all stored site versions). A nil bytes registers
// nothing. Call it at most once.
func (m *Metrics) RegisterSiteStorage(bytes func() int64) {
	if bytes == nil {
		return
	}
	m.reg.MustRegister(prometheus.NewGaugeFunc(prometheus.GaugeOpts{
		Name: "npme_site_storage_bytes",
		Help: "Extracted size of all stored site versions.",
	}, func() (v float64) {
		defer func() {
			if r := recover(); r != nil {
				slog.Error("metrics: site storage size panicked", "panic", r)
				v = 0
			}
		}()
		return float64(bytes())
	}))
}

// SetHosts sets npme_host_info to the given hosts (ID → name) and deletes all
// series of hosts that are not listed. The default host "_" always stays.
func (m *Metrics) SetHosts(names map[string]string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for id, old := range m.names {
		if n, ok := names[id]; !ok || n != old {
			m.hostInfo.DeleteLabelValues(id, old)
		}
	}
	for id := range m.seen {
		if _, ok := names[id]; ok || id == DefaultHost || id == UnknownHost {
			continue
		}
		l := prometheus.Labels{"host": id}
		m.requests.DeletePartialMatch(l)
		m.duration.DeletePartialMatch(l)
		m.respBytes.DeletePartialMatch(l)
		m.reqBytes.DeletePartialMatch(l)
		m.upstreamErrs.DeletePartialMatch(l)
		delete(m.seen, id)
	}
	m.names = make(map[string]string, len(names))
	for id, name := range names {
		m.names[id] = name
		m.hostInfo.WithLabelValues(id, name).Set(1)
	}
}

// CertExpiry is one certificate for npme_cert_expiry_timestamp_seconds.
type CertExpiry struct {
	ID, Name string
	NotAfter time.Time
}

// RegisterCertExpiry adds npme_cert_expiry_timestamp_seconds; list runs at scrape time
// with a 2 s timeout. A nil list registers nothing. Call it at most once.
func (m *Metrics) RegisterCertExpiry(list func(ctx context.Context) ([]CertExpiry, error)) {
	if list == nil {
		return
	}
	desc := prometheus.NewDesc("npme_cert_expiry_timestamp_seconds",
		"Expiry of a certificate as a unix timestamp.", []string{"certificate", "name"}, nil)
	m.reg.MustRegister(&funcCollector{desc: desc, collect: func(ch chan<- prometheus.Metric) {
		ctx, cancel := context.WithTimeout(context.Background(), scrapeTimeout)
		defer cancel()
		certs, err := list(ctx)
		if err != nil {
			slog.Warn("metrics: list certificates", "error", err)
			return
		}
		done := make(map[string]struct{}, len(certs))
		for _, c := range certs {
			if _, dup := done[c.ID]; dup {
				continue // a duplicate series would fail the whole scrape
			}
			done[c.ID] = struct{}{}
			ch <- prometheus.MustNewConstMetric(desc, prometheus.GaugeValue,
				float64(c.NotAfter.Unix()), c.ID, c.Name)
		}
	}})
}

// RegisterNginxUp adds npme_nginx_up (1 while up returns true). A nil up
// registers nothing. Call it at most once.
func (m *Metrics) RegisterNginxUp(up func() bool) {
	if up == nil {
		return
	}
	m.reg.MustRegister(prometheus.NewGaugeFunc(prometheus.GaugeOpts{
		Name: "npme_nginx_up",
		Help: "1 if nginx is running, else 0.",
	}, func() (v float64) {
		defer func() {
			if r := recover(); r != nil {
				slog.Error("metrics: nginx status panicked", "panic", r)
				v = 0
			}
		}()
		if up() {
			return 1
		}
		return 0
	}))
}

// RegisterDBSize adds npme_db_size_bytes{db}; sizes runs at scrape time with a
// 2 s timeout and returns sizes by DB name (config, analytics). A nil sizes
// registers nothing. Call it at most once.
func (m *Metrics) RegisterDBSize(sizes func(ctx context.Context) (map[string]int64, error)) {
	if sizes == nil {
		return
	}
	desc := prometheus.NewDesc("npme_db_size_bytes", "Size of a database in bytes.", []string{"db"}, nil)
	m.reg.MustRegister(&funcCollector{desc: desc, collect: func(ch chan<- prometheus.Metric) {
		ctx, cancel := context.WithTimeout(context.Background(), scrapeTimeout)
		defer cancel()
		s, err := sizes(ctx)
		if err != nil {
			slog.Warn("metrics: database size", "error", err)
		}
		for db, n := range s {
			ch <- prometheus.MustNewConstMetric(desc, prometheus.GaugeValue, float64(n), db)
		}
	}})
}

// UptimeState is one monitor for the uptime gauges. LastMS is -1 without a response time.
type UptimeState struct {
	ID, Name, Type, State string
	LastMS                int
}

// RegisterUptime adds npme_uptime_monitor_up{monitor,name,type} (1 up, 0 down; other states have no series) and
// npme_uptime_response_seconds{monitor} (monitors with LastMS ≥ 0). list runs at scrape time and reads memory,
// but it takes the uptime scheduler mutex, so a scrape can wait while the uptime writer queue is full. A nil list
// registers nothing. Call it at most once.
func (m *Metrics) RegisterUptime(list func() []UptimeState) {
	if list == nil {
		return
	}
	upDesc := prometheus.NewDesc("npme_uptime_monitor_up",
		"1 if the uptime monitor is up, 0 if it is down; no series in other states.", []string{"monitor", "name", "type"}, nil)
	msDesc := prometheus.NewDesc("npme_uptime_response_seconds",
		"Response time of the last uptime check.", []string{"monitor"}, nil)
	each := func(fn func(s UptimeState)) {
		done := map[string]struct{}{}
		for _, s := range list() {
			if _, dup := done[s.ID]; dup {
				continue // a duplicate series would fail the whole scrape
			}
			done[s.ID] = struct{}{}
			fn(s)
		}
	}
	m.reg.MustRegister(&funcCollector{desc: upDesc, collect: func(ch chan<- prometheus.Metric) {
		each(func(s UptimeState) {
			switch s.State {
			case "up":
				ch <- prometheus.MustNewConstMetric(upDesc, prometheus.GaugeValue, 1, s.ID, s.Name, s.Type)
			case "down":
				ch <- prometheus.MustNewConstMetric(upDesc, prometheus.GaugeValue, 0, s.ID, s.Name, s.Type)
			}
		})
	}}, &funcCollector{desc: msDesc, collect: func(ch chan<- prometheus.Metric) {
		each(func(s UptimeState) {
			if s.LastMS >= 0 {
				ch <- prometheus.MustNewConstMetric(msDesc, prometheus.GaugeValue, float64(s.LastMS)/1000, s.ID)
			}
		})
	}})
}

// funcCollector is a collector with one descriptor whose metrics come from a function.
type funcCollector struct {
	desc    *prometheus.Desc
	collect func(ch chan<- prometheus.Metric)
}

func (c *funcCollector) Describe(ch chan<- *prometheus.Desc) { ch <- c.desc }

// Collect runs the function; a panic in it is logged and the metric skipped,
// so a broken callback never takes the scrape or the process down.
func (c *funcCollector) Collect(ch chan<- prometheus.Metric) {
	defer func() {
		if r := recover(); r != nil {
			slog.Error("metrics: collector panicked", "metric", c.desc.String(), "panic", r)
		}
	}()
	c.collect(ch)
}

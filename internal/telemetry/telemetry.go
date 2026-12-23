// Package telemetry holds the structured logger and Prometheus metrics. Metric
// labels never contain ARNs, account ids or resource keys.
package telemetry

import (
	"io"
	"log/slog"
	"net/http"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/collectors"
	"github.com/prometheus/client_golang/prometheus/promhttp"

	"cloud-security-scanner/internal/redact"
)

// Logger returns a JSON slog logger with redaction.
func Logger(w io.Writer, level slog.Level) *slog.Logger {
	return slog.New(slog.NewJSONHandler(w, &slog.HandlerOptions{Level: level, ReplaceAttr: redact.SlogReplace}))
}

// Metrics is the process metric set (SPEC §19).
type Metrics struct {
	Registry        *prometheus.Registry
	ScanDuration    *prometheus.HistogramVec
	ScansTotal      *prometheus.CounterVec
	CollectorErrors *prometheus.CounterVec
	QueueDepth      *prometheus.GaugeVec
	PolicyEval      prometheus.Histogram
	GraphProjection prometheus.Histogram
	PathAnalysis    prometheus.Histogram
	PathsTruncated  prometheus.Counter
	PartialScans    prometheus.Counter
	MCPRequests     *prometheus.CounterVec
	HTTPRequests    *prometheus.CounterVec
}

// NewMetrics registers every metric on a fresh registry.
func NewMetrics() *Metrics {
	r := prometheus.NewRegistry()
	r.MustRegister(collectors.NewGoCollector(), collectors.NewProcessCollector(collectors.ProcessCollectorOpts{}))
	buckets := []float64{0.05, 0.1, 0.25, 0.5, 1, 2.5, 5, 10, 30, 60, 120, 300, 600}
	m := &Metrics{
		Registry:        r,
		ScanDuration:    prometheus.NewHistogramVec(prometheus.HistogramOpts{Name: "scan_duration_seconds", Help: "End-to-end scan duration.", Buckets: buckets}, []string{"source_type"}),
		ScansTotal:      prometheus.NewCounterVec(prometheus.CounterOpts{Name: "scans_total", Help: "Scans by final status."}, []string{"status", "source_type"}),
		CollectorErrors: prometheus.NewCounterVec(prometheus.CounterOpts{Name: "collector_errors_total", Help: "Collector coverage errors by service and safe error code."}, []string{"service", "code"}),
		QueueDepth:      prometheus.NewGaugeVec(prometheus.GaugeOpts{Name: "queue_depth", Help: "Queued jobs by kind."}, []string{"kind"}),
		PolicyEval:      prometheus.NewHistogram(prometheus.HistogramOpts{Name: "policy_eval_duration_seconds", Help: "Policy evaluation phase duration.", Buckets: buckets}),
		GraphProjection: prometheus.NewHistogram(prometheus.HistogramOpts{Name: "graph_projection_duration_seconds", Help: "Graph projection duration.", Buckets: buckets}),
		PathAnalysis:    prometheus.NewHistogram(prometheus.HistogramOpts{Name: "path_analysis_duration_seconds", Help: "Potential path analysis duration.", Buckets: buckets}),
		PathsTruncated:  prometheus.NewCounter(prometheus.CounterOpts{Name: "paths_truncated_total", Help: "Path analyses that hit a limit."}),
		PartialScans:    prometheus.NewCounter(prometheus.CounterOpts{Name: "partial_scans_total", Help: "Scans that finished PARTIAL."}),
		MCPRequests:     prometheus.NewCounterVec(prometheus.CounterOpts{Name: "mcp_requests_total", Help: "MCP tool calls."}, []string{"tool", "status"}),
		HTTPRequests:    prometheus.NewCounterVec(prometheus.CounterOpts{Name: "http_requests_total", Help: "API requests by route pattern and status class."}, []string{"route", "code"}),
	}
	r.MustRegister(m.ScanDuration, m.ScansTotal, m.CollectorErrors, m.QueueDepth, m.PolicyEval, m.GraphProjection,
		m.PathAnalysis, m.PathsTruncated, m.PartialScans, m.MCPRequests, m.HTTPRequests)
	return m
}

// Handler serves /metrics.
func (m *Metrics) Handler() http.Handler {
	return promhttp.HandlerFor(m.Registry, promhttp.HandlerOpts{})
}

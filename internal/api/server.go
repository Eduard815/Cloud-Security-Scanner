// Package api is the REST API (/api/v1). It authenticates every call, checks
// CSRF for cookie sessions, bounds bodies, rate-limits, returns a uniform error
// envelope and delegates all logic to the service layer.
package api

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/go-chi/chi/v5"
	"golang.org/x/time/rate"

	"cloud-security-scanner/internal/auth"
	"cloud-security-scanner/internal/github"
	"cloud-security-scanner/internal/redact"
	"cloud-security-scanner/internal/remediate"
	"cloud-security-scanner/internal/service"
	"cloud-security-scanner/internal/store"
	"cloud-security-scanner/internal/telemetry"
)

// Limits on request bodies.
const (
	maxJSONBody   = 1 << 20
	maxImportBody = 25 << 20
)

// Server holds dependencies.
type Server struct {
	Svc      *service.Service
	Tokens   auth.TokenStore
	Sessions *auth.Sessions
	Metrics  *telemetry.Metrics
	Log      *slog.Logger
	UIOrigin string
	Ready    func(context.Context) error
	Now      func() time.Time

	limMu    sync.Mutex
	limiters map[string]*rate.Limiter
}

func (s *Server) now() time.Time {
	if s.Now != nil {
		return s.Now()
	}
	return time.Now()
}

// Routes builds the router.
func (s *Server) Routes() http.Handler {
	r := chi.NewRouter()
	r.Use(s.requestID, s.recoverer, s.securityHeaders, s.cors, s.accessLog)
	r.Get("/healthz", func(w http.ResponseWriter, _ *http.Request) { writeJSON(w, 200, map[string]string{"status": "ok"}) })
	r.Get("/readyz", s.readyz)
	r.Route("/api/v1", func(r chi.Router) {
		r.With(s.rateLimit(rate.Every(12*time.Second), 5)).Post("/session", s.login)
		r.Group(func(r chi.Router) {
			r.Use(s.authenticate, s.rateLimit(20, 40))
			r.Delete("/session", s.logout)
			r.Get("/me", s.me)
			r.Get("/catalog", s.catalog)
			r.Get("/settings", s.settings)
			r.Get("/audit", s.audit)
			r.Get("/sources", s.listSources)
			r.Post("/sources", s.createSource)
			r.Post("/imports/terraform", s.importTerraform)
			r.Post("/imports/kubernetes", s.importKubernetes)
			r.Get("/scans", s.listScans)
			r.Post("/scans", s.createScan)
			r.Get("/scans/{id}", s.getScan)
			r.Post("/scans/{id}/cancel", s.cancelScan)
			r.Get("/scans/{id}/resources", s.listResources)
			r.Get("/scans/{id}/findings", s.listFindings)
			r.Get("/scans/{id}/gaps", s.listGaps)
			r.Get("/scans/{id}/graph", s.getGraph)
			r.Get("/scans/{id}/paths", s.getPaths)
			r.Get("/scans/{id}/choke-points", s.getChokePoints)
			r.Get("/scans/{id}/export", s.export)
			r.Get("/findings/{id}", s.getFinding)
			r.Post("/findings/{id}/proposals", s.createProposal)
			r.Post("/drift/comparisons", s.createDrift)
			r.Get("/drift/comparisons/{id}", s.getDrift)
			r.Get("/proposals/{id}", s.getProposal)
			r.Get("/proposals/{id}/diff", s.getProposalDiff)
			r.Post("/proposals/{id}/approve", s.approveProposal)
			r.Post("/proposals/{id}/publish", s.publishProposal)
		})
	})
	r.NotFound(func(w http.ResponseWriter, r *http.Request) {
		writeError(w, r, 404, "NOT_FOUND", "route not found", false)
	})
	r.MethodNotAllowed(func(w http.ResponseWriter, r *http.Request) {
		writeError(w, r, 405, "METHOD_NOT_ALLOWED", "method not allowed", false)
	})
	return r
}

// ---- envelope --------------------------------------------------------------------

type errorBody struct {
	Error struct {
		Code      string `json:"code"`
		Message   string `json:"message"`
		RequestID string `json:"request_id"`
		Retryable bool   `json:"retryable"`
	} `json:"error"`
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(true)
	_ = enc.Encode(v)
}

func writeError(w http.ResponseWriter, r *http.Request, status int, code, msg string, retryable bool) {
	var b errorBody
	b.Error.Code, b.Error.Message, b.Error.RequestID, b.Error.Retryable = code, msg, requestID(r), retryable
	writeJSON(w, status, b)
}

// fail maps errors to statuses; messages are always safe.
func (s *Server) fail(w http.ResponseWriter, r *http.Request, err error) {
	code := redact.ErrorCode(err)
	msg := redact.ErrorMessage(err)
	var se *redact.SafeError
	retry := errors.As(err, &se) && se.Retryable
	status := http.StatusInternalServerError
	switch {
	case errors.Is(err, store.ErrNotFound):
		status = 404
	case errors.Is(err, store.ErrBadCursor):
		status = 400
	case errors.Is(err, service.ErrForbidden):
		status = 403
	case errors.Is(err, store.ErrConflict), errors.Is(err, store.ErrIdempotencyReuse), errors.Is(err, store.ErrSourceBusy), errors.Is(err, store.ErrProposalChanged),
		errors.Is(err, remediate.ErrApprovalExpired), errors.Is(err, remediate.ErrBaseChanged), errors.Is(err, remediate.ErrPatchChanged),
		errors.Is(err, remediate.ErrNotApproved), errors.Is(err, remediate.ErrAlreadyPublished), errors.Is(err, remediate.ErrCannotApprove),
		errors.Is(err, github.ErrBaseChanged), errors.Is(err, github.ErrBranchConflict):
		status = 409
	case code == "PLAN_TOO_LARGE" || code == "MANIFESTS_TOO_LARGE":
		status = 413
	case code == "INVALID_JSON" || code == "INVALID_PARAMETER" || code == "UNSUPPORTED_MEDIA_TYPE" || code == "INVALID_CURSOR":
		status = 400
	case errors.Is(err, github.ErrNotConfigured):
		status = 503
	case se != nil:
		status = 422
	case errors.Is(err, context.DeadlineExceeded):
		status, code, msg, retry = 503, "TIMEOUT", "the request took too long", true
	}
	if status == 500 {
		s.Log.Error("request failed", "request_id", requestID(r), "error", err)
		code, msg = "INTERNAL", "internal error; see server logs with the request id"
	}
	writeError(w, r, status, code, msg, retry)
}

// decode reads a bounded JSON body strictly.
func decode(w http.ResponseWriter, r *http.Request, v any) error {
	if ct := r.Header.Get("Content-Type"); !strings.HasPrefix(ct, "application/json") {
		return redact.NewSafe("UNSUPPORTED_MEDIA_TYPE", "Content-Type must be application/json", false, nil)
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxJSONBody)
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		var mbe *http.MaxBytesError
		if errors.As(err, &mbe) {
			return redact.NewSafe("PLAN_TOO_LARGE", "request body too large", false, nil)
		}
		return redact.NewSafe("INVALID_JSON", "request body is not valid JSON for this endpoint", false, nil)
	}
	return nil
}

func idParam(r *http.Request) (string, error) {
	id := chi.URLParam(r, "id")
	if !store.ValidID(id) && (len(id) != 16 || !isHex(id)) {
		return "", store.ErrNotFound
	}
	return id, nil
}

func isHex(s string) bool {
	for _, c := range s {
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

func intQuery(r *http.Request, k string, def, lo, hi int) (int, error) {
	v := r.URL.Query().Get(k)
	if v == "" {
		return def, nil
	}
	n, err := strconv.Atoi(v)
	if err != nil || n < lo || n > hi {
		return 0, redact.NewSafe("INVALID_PARAMETER", k+" must be an integer between "+strconv.Itoa(lo)+" and "+strconv.Itoa(hi), false, nil)
	}
	return n, nil
}

// ---- middleware -----------------------------------------------------------------

type ctxKey int

const (
	keyRequestID ctxKey = iota
	keyPrincipal
)

func requestID(r *http.Request) string { s, _ := r.Context().Value(keyRequestID).(string); return s }

func principal(r *http.Request) store.Principal {
	p, _ := r.Context().Value(keyPrincipal).(store.Principal)
	return p
}

func (s *Server) requestID(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		id := r.Header.Get("X-Request-Id")
		if id == "" || len(id) > 64 || strings.Trim(id, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-") != "" {
			id = store.NewID()
		}
		w.Header().Set("X-Request-Id", id)
		ctx := context.WithValue(r.Context(), keyRequestID, id)
		ctx = service.WithRequestID(ctx, id)
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

func (s *Server) recoverer(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer func() {
			if v := recover(); v != nil {
				s.Log.Error("panic", "request_id", requestID(r), "panic", redact.Truncate(redact.String(toString(v)), 300))
				writeError(w, r, 500, "INTERNAL", "internal error", false)
			}
		}()
		next.ServeHTTP(w, r)
	})
}

func toString(v any) string {
	if e, ok := v.(error); ok {
		return e.Error()
	}
	if s, ok := v.(string); ok {
		return s
	}
	return "panic"
}

func (s *Server) securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'")
		h.Set("Cache-Control", "no-store")
		next.ServeHTTP(w, r)
	})
}

// cors allows exactly the configured UI origin (none by default: the UI uses a same-origin proxy).
func (s *Server) cors(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		origin := r.Header.Get("Origin")
		if origin != "" && s.UIOrigin != "" && origin == s.UIOrigin {
			w.Header().Set("Access-Control-Allow-Origin", origin)
			w.Header().Set("Access-Control-Allow-Credentials", "true")
			w.Header().Set("Vary", "Origin")
			if r.Method == http.MethodOptions {
				w.Header().Set("Access-Control-Allow-Methods", "GET, POST, DELETE")
				w.Header().Set("Access-Control-Allow-Headers", "Content-Type, Idempotency-Key, X-CSRF-Token, Authorization")
				w.WriteHeader(204)
				return
			}
		}
		next.ServeHTTP(w, r)
	})
}

type statusWriter struct {
	http.ResponseWriter
	status int
}

func (sw *statusWriter) WriteHeader(code int) { sw.status = code; sw.ResponseWriter.WriteHeader(code) }

func (s *Server) accessLog(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		sw := &statusWriter{ResponseWriter: w, status: 200}
		next.ServeHTTP(sw, r)
		route := chi.RouteContext(r.Context()).RoutePattern()
		if route == "" {
			route = "unmatched"
		}
		if s.Metrics != nil {
			s.Metrics.HTTPRequests.WithLabelValues(route, strconv.Itoa(sw.status/100)+"xx").Inc()
		}
		s.Log.Info("http", "method", r.Method, "route", route, "status", sw.status, "duration_ms", time.Since(start).Milliseconds(), "request_id", requestID(r))
	})
}

func (s *Server) authenticate(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p, viaCookie, err := s.Sessions.Authenticate(r, s.Tokens, s.now())
		if err != nil || p.Role == "mcp" {
			writeError(w, r, 401, "UNAUTHENTICATED", "a valid bearer token or session is required", false)
			return
		}
		if viaCookie && r.Method != http.MethodGet && r.Method != http.MethodHead && !auth.CheckCSRF(r) {
			writeError(w, r, 403, "CSRF_FAILED", "missing or invalid CSRF token", false)
			return
		}
		next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), keyPrincipal, p)))
	})
}

// rateLimit applies a token bucket per principal token (or client address).
func (s *Server) rateLimit(per rate.Limit, burst int) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			key := principal(r).TokenID
			if key == "" {
				key = clientIP(r)
			}
			key += "|" + strconv.FormatFloat(float64(per), 'f', 3, 64)
			s.limMu.Lock()
			if s.limiters == nil {
				s.limiters = map[string]*rate.Limiter{}
			}
			l, ok := s.limiters[key]
			if !ok {
				if len(s.limiters) > 10000 {
					s.limiters = map[string]*rate.Limiter{}
				}
				l = rate.NewLimiter(per, burst)
				s.limiters[key] = l
			}
			s.limMu.Unlock()
			if !l.Allow() {
				w.Header().Set("Retry-After", "1")
				writeError(w, r, 429, "RATE_LIMITED", "too many requests", true)
				return
			}
			next.ServeHTTP(w, r)
		})
	}
}

func clientIP(r *http.Request) string {
	host := r.RemoteAddr
	if i := strings.LastIndex(host, ":"); i > 0 {
		host = host[:i]
	}
	return host
}

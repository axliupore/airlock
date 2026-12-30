package obs

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"log/slog"
	"net/http"
	"strings"
	"sync"
	"time"
)

// Span is a minimal trace span carrying W3C trace-context identifiers. Spans
// are recorded to an optional exporter (slog JSON by default) so traces can be
// connected across CP and worker HTTP calls via the traceparent header.
type Span struct {
	TraceID  string
	SpanID   string
	ParentID string
	Name     string
	Start    time.Time
	EndTime  time.Time
	Attrs    map[string]any
	mu       sync.Mutex
}

type ctxKey int

const spanKey ctxKey = 1

var (
	exportMu sync.Mutex
	exporter func(*Span)
)

// SetSpanExporter installs a hook called on Span.End (e.g. tests or OTel SDK
// bridge). Passing nil disables export.
func SetSpanExporter(fn func(*Span)) {
	exportMu.Lock()
	exporter = fn
	exportMu.Unlock()
}

func randomHex(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

// StartSpan starts a child span, inheriting trace id from the parent span in
// ctx or from a parsed traceparent remote parent.
func StartSpan(ctx context.Context, name string) (context.Context, *Span) {
	parent := SpanFromContext(ctx)
	s := &Span{Name: name, Start: time.Now(), Attrs: map[string]any{}}
	if parent != nil {
		s.TraceID = parent.TraceID
		s.ParentID = parent.SpanID
	} else {
		s.TraceID = randomHex(16)
	}
	s.SpanID = randomHex(8)
	return context.WithValue(ctx, spanKey, s), s
}

// SpanFromContext returns the active span, if any.
func SpanFromContext(ctx context.Context) *Span {
	if ctx == nil {
		return nil
	}
	s, _ := ctx.Value(spanKey).(*Span)
	return s
}

// SetAttr records an attribute on the span.
func (s *Span) SetAttr(k string, v any) {
	if s == nil {
		return
	}
	s.mu.Lock()
	if s.Attrs == nil {
		s.Attrs = map[string]any{}
	}
	s.Attrs[k] = v
	s.mu.Unlock()
}

// End finishes the span (idempotent) and sends it to the exporter.
func (s *Span) End() {
	if s == nil {
		return
	}
	s.mu.Lock()
	if !s.EndTime.IsZero() {
		s.mu.Unlock()
		return
	}
	s.EndTime = time.Now()
	s.mu.Unlock()
	exportMu.Lock()
	fn := exporter
	exportMu.Unlock()
	if fn != nil {
		fn(s)
	}
}

// TraceID returns the trace id for the active span or "".
func TraceID(ctx context.Context) string {
	if s := SpanFromContext(ctx); s != nil {
		return s.TraceID
	}
	return ""
}

// Traceparent returns a W3C traceparent header value for ctx.
func Traceparent(ctx context.Context) string {
	s := SpanFromContext(ctx)
	if s == nil {
		return ""
	}
	return "00-" + s.TraceID + "-" + s.SpanID + "-01"
}

// WithTraceparent parses an incoming traceparent header and starts a span
// whose trace id matches the remote parent.
func WithTraceparent(ctx context.Context, header, name string) (context.Context, *Span) {
	s := &Span{Name: name, Start: time.Now(), Attrs: map[string]any{}}
	if parts := strings.Split(strings.TrimSpace(header), "-"); len(parts) == 4 && len(parts[1]) == 32 && len(parts[2]) == 16 {
		s.TraceID = parts[1]
		s.ParentID = parts[2]
	} else {
		s.TraceID = randomHex(16)
	}
	s.SpanID = randomHex(8)
	return context.WithValue(ctx, spanKey, s), s
}

// InjectTraceparent sets traceparent on outgoing HTTP requests.
func InjectTraceparent(ctx context.Context, h http.Header) {
	if tp := Traceparent(ctx); tp != "" {
		h.Set("traceparent", tp)
	}
}

// NewJSONLogger returns a slog JSON logger with the given minimum level.
func NewJSONLogger(w interface{ Write([]byte) (int, error) }, level slog.Level) *slog.Logger {
	return slog.New(slog.NewJSONHandler(w, &slog.HandlerOptions{Level: level}))
}

// LogSpan is a default slog-based exporter for spans.
func LogSpan(logger *slog.Logger, s *Span) {
	if logger == nil || s == nil {
		return
	}
	logger.Info("span",
		"name", s.Name,
		"trace_id", s.TraceID,
		"span_id", s.SpanID,
		"parent_span_id", s.ParentID,
		"duration_ms", float64(s.EndTime.Sub(s.Start).Microseconds())/1000.0,
		"attrs", s.Attrs,
	)
}

// MarshalSpan returns the span as JSON (used by exporters/tests).
func (s *Span) MarshalJSON() ([]byte, error) {
	type alias struct {
		Name       string         `json:"name"`
		TraceID    string         `json:"trace_id"`
		SpanID     string         `json:"span_id"`
		ParentID   string         `json:"parent_span_id,omitempty"`
		Start      time.Time      `json:"start"`
		End        time.Time      `json:"end"`
		DurationMS float64        `json:"duration_ms"`
		Attrs      map[string]any `json:"attrs,omitempty"`
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	end := s.EndTime
	if end.IsZero() {
		end = time.Now()
	}
	return json.Marshal(alias{
		Name: s.Name, TraceID: s.TraceID, SpanID: s.SpanID, ParentID: s.ParentID,
		Start: s.Start, End: end, DurationMS: float64(end.Sub(s.Start).Microseconds()) / 1000.0, Attrs: s.Attrs,
	})
}

// Package obs provides a small Prometheus-text metrics registry, structured
// logging helpers and lightweight W3C trace-context spans (OTel-compatible
// traceparent propagation basis).
package obs

import (
	"fmt"
	"io"
	"math"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Labels is a low-cardinality label set (never include tenant ids).
type Labels map[string]string

type metricKey struct {
	name   string
	labels string
}

type series struct {
	labels Labels
	value  float64
	// histogram state
	buckets []uint64
	sum     float64
	count   uint64
}

type metricFamily struct {
	name    string
	typ     string // counter | gauge | histogram
	help    string
	mu      sync.Mutex
	series  map[string]*series
	buckets []float64
}

// Registry holds metric families and renders Prometheus text exposition.
type Registry struct {
	mu       sync.Mutex
	families map[string]*metricFamily
}

// NewRegistry creates an empty metrics registry.
func NewRegistry() *Registry {
	return &Registry{families: make(map[string]*metricFamily)}
}

func encodeLabels(l Labels) string {
	if len(l) == 0 {
		return ""
	}
	keys := make([]string, 0, len(l))
	for k := range l {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	parts := make([]string, 0, len(keys))
	for _, k := range keys {
		parts = append(parts, fmt.Sprintf("%s=%q", k, escapeLabelValue(l[k])))
	}
	return "{" + strings.Join(parts, ",") + "}"
}

func escapeLabelValue(v string) string {
	v = strings.ReplaceAll(v, "\\", "\\\\")
	v = strings.ReplaceAll(v, "\n", "\\n")
	v = strings.ReplaceAll(v, "\"", "\\\"")
	return v
}

func (r *Registry) family(name, typ, help string, buckets []float64) *metricFamily {
	r.mu.Lock()
	defer r.mu.Unlock()
	f, ok := r.families[name]
	if !ok {
		f = &metricFamily{name: name, typ: typ, help: help, series: make(map[string]*series), buckets: buckets}
		r.families[name] = f
	}
	return f
}

// RegisterGauge ensures a gauge family exists even before first Set.
func (r *Registry) RegisterGauge(name, help string) {
	r.family(name, "gauge", help, nil)
}

// RegisterCounter ensures a counter family exists.
func (r *Registry) RegisterCounter(name, help string) {
	r.family(name, "counter", help, nil)
}

func (r *Registry) addSample(name, typ, help string, labels Labels, delta float64, set bool) {
	f := r.family(name, typ, help, nil)
	key := encodeLabels(labels)
	f.mu.Lock()
	s := f.series[key]
	if s == nil {
		s = &series{labels: copyLabels(labels)}
		f.series[key] = s
	}
	if set {
		s.value = delta
	} else {
		s.value += delta
	}
	f.mu.Unlock()
}

func copyLabels(l Labels) Labels {
	if len(l) == 0 {
		return nil
	}
	out := make(Labels, len(l))
	for k, v := range l {
		out[k] = v
	}
	return out
}

// Inc increments a counter by 1.
func (r *Registry) Inc(name, help string, labels Labels) {
	r.addSample(name, "counter", help, labels, 1, false)
}

// Add increments a counter/gauge by delta.
func (r *Registry) Add(name, help string, labels Labels, delta float64) {
	r.addSample(name, "counter", help, labels, delta, false)
}

// Set sets a gauge value.
func (r *Registry) Set(name, help string, labels Labels, v float64) {
	r.addSample(name, "gauge", help, labels, v, true)
}

// DefaultBuckets are histogram buckets in seconds.
var DefaultBuckets = []float64{0.001, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5, 10}

// Observe records a histogram observation (seconds).
func (r *Registry) Observe(name, help string, labels Labels, v float64) {
	f := r.family(name, "histogram", help, DefaultBuckets)
	key := encodeLabels(labels)
	f.mu.Lock()
	s := f.series[key]
	if s == nil {
		s = &series{labels: copyLabels(labels), buckets: make([]uint64, len(f.buckets))}
		f.series[key] = s
	}
	for i, b := range f.buckets {
		if v <= b {
			s.buckets[i]++
		}
	}
	s.sum += v
	s.count++
	f.mu.Unlock()
}

// WritePrometheus writes the registry in Prometheus text format.
func (r *Registry) WritePrometheus(w io.Writer) {
	r.mu.Lock()
	names := make([]string, 0, len(r.families))
	for n := range r.families {
		names = append(names, n)
	}
	sort.Strings(names)
	fams := make([]*metricFamily, 0, len(names))
	for _, n := range names {
		fams = append(fams, r.families[n])
	}
	r.mu.Unlock()
	for _, f := range fams {
		f.mu.Lock()
		if len(f.series) == 0 {
			fmt.Fprintf(w, "# HELP %s %s\n# TYPE %s %s\n", f.name, f.help, f.name, f.typ)
			f.mu.Unlock()
			continue
		}
		fmt.Fprintf(w, "# HELP %s %s\n# TYPE %s %s\n", f.name, f.help, f.name, f.typ)
		keys := make([]string, 0, len(f.series))
		for k := range f.series {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			s := f.series[k]
			if f.typ == "histogram" {
				for i, b := range f.buckets {
					lbl := mergeLabelString(s.labels, "le", strconv.FormatFloat(b, 'g', -1, 64))
					fmt.Fprintf(w, "%s_bucket%s %d\n", f.name, lbl, s.buckets[i])
				}
				lbl := mergeLabelString(s.labels, "le", "+Inf")
				fmt.Fprintf(w, "%s_bucket%s %d\n", f.name, lbl, s.count)
				fmt.Fprintf(w, "%s_sum%s %s\n", f.name, encodeLabels(s.labels), formatFloat(s.sum))
				fmt.Fprintf(w, "%s_count%s %d\n", f.name, encodeLabels(s.labels), s.count)
				continue
			}
			fmt.Fprintf(w, "%s%s %s\n", f.name, encodeLabels(s.labels), formatFloat(s.value))
		}
		f.mu.Unlock()
	}
}

func mergeLabelString(base Labels, k, v string) string {
	cp := copyLabels(base)
	if cp == nil {
		cp = Labels{}
	}
	cp[k] = v
	return encodeLabels(cp)
}

func formatFloat(v float64) string {
	if math.IsInf(v, 1) {
		return "+Inf"
	}
	if math.IsNaN(v) {
		return "NaN"
	}
	return strconv.FormatFloat(v, 'g', -1, 64)
}

// Handler returns an http.Handler exposing the registry in Prometheus format.
// update (optional) is called before rendering to refresh live gauges.
func (r *Registry) Handler(update func(*Registry)) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if update != nil {
			update(r)
		}
		w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
		r.WritePrometheus(w)
	})
}

// DurationSeconds converts a duration to seconds for histograms.
func DurationSeconds(d time.Duration) float64 { return d.Seconds() }

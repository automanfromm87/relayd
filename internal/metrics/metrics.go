// Package metrics is a small, dependency-free Prometheus registry
// (text exposition format 0.0.4). Label values must come from bounded
// sets (configured targets, enums), never from raw client input.
package metrics

import (
	"fmt"
	"io"
	"math"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
)

// Registry holds metric families in registration order.
type Registry struct {
	mu       sync.Mutex
	families []family
}

type family interface {
	write(w io.Writer) error
}

// NewRegistry returns an empty registry.
func NewRegistry() *Registry { return &Registry{} }

func (r *Registry) add(f family) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.families = append(r.families, f)
}

// WriteTo writes every family in text exposition format.
func (r *Registry) WriteTo(w io.Writer) (int64, error) {
	r.mu.Lock()
	fams := append([]family(nil), r.families...)
	r.mu.Unlock()
	cw := &countWriter{w: w}
	for _, f := range fams {
		if err := f.write(cw); err != nil {
			return cw.n, err
		}
	}
	return cw.n, nil
}

type countWriter struct {
	w io.Writer
	n int64
}

func (c *countWriter) Write(p []byte) (int, error) {
	n, err := c.w.Write(p)
	c.n += int64(n)
	return n, err
}

type desc struct {
	name, help, typ string
	labels          []string
}

func (d *desc) header(w io.Writer) error {
	_, err := fmt.Fprintf(w, "# HELP %s %s\n# TYPE %s %s\n", d.name, escapeHelp(d.help), d.name, d.typ)
	return err
}

func escapeHelp(s string) string {
	return strings.NewReplacer(`\`, `\\`, "\n", `\n`).Replace(s)
}

func escapeLabel(s string) string {
	return strings.NewReplacer(`\`, `\\`, "\n", `\n`, `"`, `\"`).Replace(s)
}

func labelString(names, values []string, extra ...string) string {
	if len(names) == 0 && len(extra) == 0 {
		return ""
	}
	var b strings.Builder
	b.WriteByte('{')
	for i, n := range names {
		if i > 0 {
			b.WriteByte(',')
		}
		fmt.Fprintf(&b, `%s="%s"`, n, escapeLabel(values[i]))
	}
	for i := 0; i+1 < len(extra); i += 2 {
		if b.Len() > 1 {
			b.WriteByte(',')
		}
		fmt.Fprintf(&b, `%s="%s"`, extra[i], escapeLabel(extra[i+1]))
	}
	b.WriteByte('}')
	return b.String()
}

func formatFloat(v float64) string {
	switch {
	case math.IsInf(v, 1):
		return "+Inf"
	case math.IsInf(v, -1):
		return "-Inf"
	case math.IsNaN(v):
		return "NaN"
	}
	return strconv.FormatFloat(v, 'g', -1, 64)
}

const keySep = "\xff"

type series[T any] struct {
	mu     sync.Mutex
	m      map[string]*T
	values map[string][]string
	newT   func() *T
}

func (s *series[T]) with(n int, values []string) *T {
	if len(values) != n {
		panic(fmt.Sprintf("metrics: want %d label values, got %d", n, len(values)))
	}
	key := strings.Join(values, keySep)
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.m == nil {
		s.m = map[string]*T{}
		s.values = map[string][]string{}
	}
	if v, ok := s.m[key]; ok {
		return v
	}
	v := s.newT()
	s.m[key] = v
	s.values[key] = append([]string(nil), values...)
	return v
}

func (s *series[T]) each(f func(values []string, v *T) error) error {
	s.mu.Lock()
	keys := make([]string, 0, len(s.m))
	for k := range s.m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	type kv struct {
		values []string
		v      *T
	}
	items := make([]kv, len(keys))
	for i, k := range keys {
		items[i] = kv{s.values[k], s.m[k]}
	}
	s.mu.Unlock()
	for _, it := range items {
		if err := f(it.values, it.v); err != nil {
			return err
		}
	}
	return nil
}

// Counter is a monotonically increasing integer.
type Counter struct{ v atomic.Uint64 }

// Inc adds one.
func (c *Counter) Inc() { c.v.Add(1) }

// Add adds n.
func (c *Counter) Add(n uint64) { c.v.Add(n) }

// Value returns the current value.
func (c *Counter) Value() uint64 { return c.v.Load() }

// CounterVec is a family of counters.
type CounterVec struct {
	desc
	s series[Counter]
}

// Counter registers a counter family.
func (r *Registry) Counter(name, help string, labels ...string) *CounterVec {
	v := &CounterVec{desc: desc{name: name, help: help, typ: "counter", labels: labels}}
	v.s.newT = func() *Counter { return &Counter{} }
	r.add(v)
	return v
}

// With returns the counter for label values, creating it if needed.
func (v *CounterVec) With(values ...string) *Counter { return v.s.with(len(v.labels), values) }

func (v *CounterVec) write(w io.Writer) error {
	if err := v.header(w); err != nil {
		return err
	}
	return v.s.each(func(values []string, c *Counter) error {
		_, err := fmt.Fprintf(w, "%s%s %d\n", v.name, labelString(v.labels, values), c.Value())
		return err
	})
}

// Gauge is an integer that goes up and down.
type Gauge struct{ v atomic.Int64 }

// Inc adds one.
func (g *Gauge) Inc() { g.v.Add(1) }

// Dec subtracts one.
func (g *Gauge) Dec() { g.v.Add(-1) }

// Add adds n.
func (g *Gauge) Add(n int64) { g.v.Add(n) }

// Set sets the value.
func (g *Gauge) Set(n int64) { g.v.Store(n) }

// Value returns the current value.
func (g *Gauge) Value() int64 { return g.v.Load() }

// GaugeVec is a family of gauges.
type GaugeVec struct {
	desc
	s series[Gauge]
}

// Gauge registers a gauge family.
func (r *Registry) Gauge(name, help string, labels ...string) *GaugeVec {
	v := &GaugeVec{desc: desc{name: name, help: help, typ: "gauge", labels: labels}}
	v.s.newT = func() *Gauge { return &Gauge{} }
	r.add(v)
	return v
}

// With returns the gauge for label values, creating it if needed.
func (v *GaugeVec) With(values ...string) *Gauge { return v.s.with(len(v.labels), values) }

func (v *GaugeVec) write(w io.Writer) error {
	if err := v.header(w); err != nil {
		return err
	}
	return v.s.each(func(values []string, g *Gauge) error {
		_, err := fmt.Fprintf(w, "%s%s %d\n", v.name, labelString(v.labels, values), g.Value())
		return err
	})
}

type gaugeFunc struct {
	desc
	f func() float64
}

// GaugeFunc registers an unlabeled gauge computed at scrape time.
func (r *Registry) GaugeFunc(name, help string, f func() float64) {
	r.add(&gaugeFunc{desc: desc{name: name, help: help, typ: "gauge"}, f: f})
}

// CounterFunc registers an unlabeled counter read at scrape time from a
// source that only grows, such as the process's CPU time.
func (r *Registry) CounterFunc(name, help string, f func() float64) {
	r.add(&gaugeFunc{desc: desc{name: name, help: help, typ: "counter"}, f: f})
}

func (g *gaugeFunc) write(w io.Writer) error {
	if err := g.header(w); err != nil {
		return err
	}
	_, err := fmt.Fprintf(w, "%s %s\n", g.name, formatFloat(g.f()))
	return err
}

// Histogram counts observations into cumulative buckets.
type Histogram struct {
	bounds []float64
	counts []atomic.Uint64
	count  atomic.Uint64
	sum    atomic.Uint64 // float64 bits
}

// Observe records one value.
func (h *Histogram) Observe(v float64) {
	for i, b := range h.bounds {
		if v <= b {
			h.counts[i].Add(1)
			break
		}
	}
	h.count.Add(1)
	for {
		old := h.sum.Load()
		if h.sum.CompareAndSwap(old, math.Float64bits(math.Float64frombits(old)+v)) {
			return
		}
	}
}

// HistogramVec is a family of histograms.
type HistogramVec struct {
	desc
	bounds []float64
	s      series[Histogram]
}

// Histogram registers a histogram family with upper bucket bounds.
func (r *Registry) Histogram(name, help string, bounds []float64, labels ...string) *HistogramVec {
	v := &HistogramVec{desc: desc{name: name, help: help, typ: "histogram", labels: labels}, bounds: append([]float64(nil), bounds...)}
	sort.Float64s(v.bounds)
	v.s.newT = func() *Histogram {
		return &Histogram{bounds: v.bounds, counts: make([]atomic.Uint64, len(v.bounds))}
	}
	r.add(v)
	return v
}

// With returns the histogram for label values, creating it if needed.
func (v *HistogramVec) With(values ...string) *Histogram { return v.s.with(len(v.labels), values) }

func (v *HistogramVec) write(w io.Writer) error {
	if err := v.header(w); err != nil {
		return err
	}
	return v.s.each(func(values []string, h *Histogram) error {
		var cum uint64
		for i, b := range h.bounds {
			cum += h.counts[i].Load()
			if _, err := fmt.Fprintf(w, "%s_bucket%s %d\n", v.name, labelString(v.labels, values, "le", formatFloat(b)), cum); err != nil {
				return err
			}
		}
		n := h.count.Load()
		if _, err := fmt.Fprintf(w, "%s_bucket%s %d\n", v.name, labelString(v.labels, values, "le", "+Inf"), n); err != nil {
			return err
		}
		ls := labelString(v.labels, values)
		if _, err := fmt.Fprintf(w, "%s_sum%s %s\n", v.name, ls, formatFloat(math.Float64frombits(h.sum.Load()))); err != nil {
			return err
		}
		_, err := fmt.Fprintf(w, "%s_count%s %d\n", v.name, ls, n)
		return err
	})
}

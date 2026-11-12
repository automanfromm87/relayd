package metrics

import (
	"strings"
	"testing"
)

func TestExposition(t *testing.T) {
	r := NewRegistry()
	c := r.Counter("x_total", "A counter.", "target", "result")
	c.With("echo", "ok").Add(3)
	c.With("echo", `we"ird\`).Inc()
	g := r.Gauge("x_active", "A gauge.")
	g.With().Set(-2)
	h := r.Histogram("x_seconds", "A histogram.", []float64{0.1, 1}, "target")
	h.With("echo").Observe(0.05)
	h.With("echo").Observe(0.5)
	h.With("echo").Observe(5)
	r.GaugeFunc("x_func", "Computed.", func() float64 { return 1.5 })
	var b strings.Builder
	if _, err := r.WriteTo(&b); err != nil {
		t.Fatal(err)
	}
	out := b.String()
	for _, want := range []string{
		"# TYPE x_total counter",
		`x_total{target="echo",result="ok"} 3`,
		`x_total{target="echo",result="we\"ird\\"} 1`,
		"x_active -2",
		`x_seconds_bucket{target="echo",le="0.1"} 1`,
		`x_seconds_bucket{target="echo",le="1"} 2`,
		`x_seconds_bucket{target="echo",le="+Inf"} 3`,
		`x_seconds_sum{target="echo"} 5.55`,
		`x_seconds_count{target="echo"} 3`,
		"x_func 1.5",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in:\n%s", want, out)
		}
	}
}

func TestRelayMetricsRegister(t *testing.T) {
	m := NewRelay("v1", func() int64 { return 42 })
	m.StreamsTotal.With("echo", "_other", "ok").Inc()
	var b strings.Builder
	_, _ = m.Registry.WriteTo(&b)
	if !strings.Contains(b.String(), `relayd_build_info{version="v1"`) || !strings.Contains(b.String(), "relayd_buffered_bytes 42") {
		t.Fatalf("relay metrics:\n%s", b.String())
	}
}

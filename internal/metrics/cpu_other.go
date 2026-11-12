//go:build !unix

package metrics

// cpuSeconds is not available here: relayd_cpu_seconds_total is not
// exported.
func cpuSeconds() (float64, bool) { return 0, false }

package detector

import (
	"fmt"
	"math"

	"logdrain/internal/alert"
	"logdrain/internal/parser"
)

type ResponseSizeAnomalyRule struct {
	MinSamples int
	ZThreshold float64
}

func NewResponseSizeAnomalyRule(minSamples int, zThreshold float64) ResponseSizeAnomalyRule {
	return ResponseSizeAnomalyRule {
		MinSamples: minSamples,
		ZThreshold: zThreshold,
	}
}

func (r ResponseSizeAnomalyRule) Name()		string	{ return "response_size_anomaly" }
func (r ResponseSizeAnomalyRule) Severity() string	{ return "medium" }

func (r ResponseSizeAnomalyRule) Analyze(entry parser.LogEntry, state *State) *alert.Alert {
	history := state.SizeHistory[entry.URI]
	if len(history) < r.MinSamples {
		return nil
	}

	mean, stddev := meanStddev(history)
	if stddev == 0 {
		return nil
	}

	z := (float64(entry.BytesSent) - mean) / stddev
	if math.Abs(z) > r.ZThreshold {
		return &alert.Alert {
			Rule:		r.Name(),
			Severity:	r.Severity(),
			SourceIP:	entry.RemoteAddr,
			Timestamp:	entry.Timestamp,
			URI:		entry.URI,
			Evidence:	fmt.Sprintf("bytes_sent=%d mean=%.0f z=%.2f", entry.BytesSent, mean, z),
		}
	}

	return nil
}

func meanStddev(samples []int) (mean, stddev float64) {
	n := float64(len(samples))
	var sum float64
	for _, v := range samples {
		sum += float64(v)
	}
	mean = sum / n

	var sqDiffSum float64
	for _, v := range samples {
		d := float64(v) - mean
		sqDiffSum += d * d
	}

	return mean, math.Sqrt(sqDiffSum / n)
}


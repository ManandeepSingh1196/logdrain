package detector

import (
	"fmt"

	"logdrain/internal/parser"
	"logdrain/internal/alert"
)

type ErrorRateRule struct {
	Multiplier 		float64
	MinRequests		int
}

func NewErrorRateRule(multiplier float64, minRequests int) ErrorRateRule {
	return ErrorRateRule { 
		Multiplier:		multiplier, 
		MinRequests:	minRequests,
	}
}

func (r ErrorRateRule) Name()		string { return "error_rate" }
func (r ErrorRateRule) Severity()	string { return "medium" }

func (r ErrorRateRule) Analyze(entry parser.LogEntry, state *State) *alert.Alert { stats, ok := state.IPs[entry.RemoteAddr]
	if !ok || stats.TotalRequests < r.MinRequests || state.TotalRequests == 0 {
		return nil
	}

	ipRatio := float64(stats.TotalErrors) / float64(stats.TotalRequests)
	globalRatio := float64(state.TotalErrors) / float64(stats.TotalRequests)
	if globalRatio == 0 {
		return nil
	}

	if ipRatio > r.Multiplier * globalRatio {
		return &alert.Alert {
			Rule:		r.Name(),
			Severity:	r.Severity(),
			SourceIP:	entry.RemoteAddr,
			Timestamp:	entry.Timestamp,
			URI:		entry.URI,
			Evidence:	fmt.Sprintf("IP error ratio %.2f vs global %.2f (%.1fx threshold)", ipRatio, globalRatio, r.Multiplier),
		}
	}

	return nil
}

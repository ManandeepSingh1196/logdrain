package detector

import (
	"fmt"
	"sort"
	"time"

	"logdrain/internal/parser"
	"logdrain/internal/alert"
)

type RequestRateRule struct {
	Threshold	int
	Interval	time.Duration
}

func NewRequestRateRule(threshold int, interval time.Duration)	RequestRateRule {
	return RequestRateRule {
		Threshold:	threshold,
		Interval:	interval,
	}
}

func (r RequestRateRule) Name()		string { return "request_rate" }
func (r RequestRateRule) Severity() string { return "high" }

func (r RequestRateRule) Analyze(entry parser.LogEntry, state *State) *alert.Alert {
	stats, ok := state.IPs[entry.RemoteAddr]
	if !ok {
		return nil
	}

	cutoff := entry.Timestamp.Add(-r.Interval)
	times := stats.RequestTimes

	idx := sort.Search(len(times), func(idx int) bool { 
		return !times[idx].Before(cutoff)
	})
	count := len(times) - idx

	if count == r.Threshold { 
		return &alert.Alert {
			Rule:		r.Name(),
			Severity:	r.Severity(),
			SourceIP: 	entry.RemoteAddr,
			Timestamp:	entry.Timestamp,
			URI:		entry.URI,
			Evidence:	fmt.Sprintf("%d requests in %s", count, r.Interval),
		}
	}

	return nil
}

package detector

import (
	"fmt"

	"logdrain/internal/parser"
	"logdrain/internal/alert"
)

type BruteForceRule struct {
	Threshold int
}

func NewBruteForceRule (threshold int) BruteForceRule {
	return BruteForceRule{ Threshold: threshold }
}

func (r BruteForceRule) Name()		string	{ return "brute_force" }
func (r BruteForceRule) Severity()	string	{ return "high" }

func (r BruteForceRule) Analyze(entry parser.LogEntry, state *State) *alert.Alert {
	stats, ok := state.IPs[entry.RemoteAddr]
	if !ok {
		return nil
	}

	if len(stats.LoginFailures) == r.Threshold {
		return &alert.Alert {
			Rule:		r.Name(),
			Severity:	r.Severity(),
			SourceIP:	entry.RemoteAddr,
			Timestamp:	entry.Timestamp,
			URI:		entry.URI,
			Evidence:	fmt.Sprintf("%d login failures in %s window", r.Threshold, state.Window),
		}		
	}

	return nil
}

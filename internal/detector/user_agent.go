package detector

import (
	"strings"

	"logdrain/internal/parser"
	"logdrain/internal/alert"
)

var suspiciousUAPatterns = []string {
	"sqlmap", "nikto", "nmap", "masscan", "zgrab", "dirbuster", "hydra", "curl/",
}

type SuspiciousUserAgentRule struct{}

func (r SuspiciousUserAgentRule) Name()		string { return "suspicious_user_agent" }
func (r SuspiciousUserAgentRule) Severity()	string { return "high" }

func (r SuspiciousUserAgentRule) Analyze(entry parser.LogEntry, state *State) *alert.Alert {
	ua := strings.ToLower(entry.UserAgent)

	if ua == "" {
		return &alert.Alert {
			Rule: 		r.Name(),
			Severity:	"low",
			SourceIP:	entry.RemoteAddr,
			Timestamp:	entry.Timestamp,
			URI:		entry.URI,
			Evidence:	"empty user agent",
		}
	}

	for _, pattern := range suspiciousUAPatterns {
		if strings.Contains(ua, pattern) {
			return &alert.Alert{
				Rule:		r.Name(),
				Severity:	r.Severity(),
				SourceIP:	entry.RemoteAddr,
				Timestamp:	entry.Timestamp,
				Evidence:	"matched tool signature: " + pattern,
			}
		}
	}

	return nil
}

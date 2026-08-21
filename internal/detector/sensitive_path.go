package detector

import (
	"strings"

	"logdrain/internal/alert"
	"logdrain/internal/parser"
)

type SensitivePathsRule struct {}

var sensitivePaths = []string {
	"/.env", "/.git", "/wp-admin", "/admin", "phpinfo", "/.aws", "/etc/passwd", "../",
}

func (r SensitivePathsRule) Name()		string 	{ return "sensitive_path" }
func (r SensitivePathsRule) Severity()	string	{ return "high" }

func (r SensitivePathsRule) Analyze(entry parser.LogEntry, state *State) *alert.Alert {
	for _, path := range sensitivePaths {
		if strings.Contains(entry.URI, path) {
			return &alert.Alert {
				Rule:		r.Name(),
				Severity:	r.Severity(),
				SourceIP:	entry.RemoteAddr,
				Timestamp:	entry.Timestamp,
				URI:		entry.URI,
				Evidence:	"matched blocklist pattern: " + path,
			}
		}
	}

	return nil
}

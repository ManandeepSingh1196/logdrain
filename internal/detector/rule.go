package detector

import (
	"logdrain/internal/parser"
	"logdrain/internal/alert"
)

type Rule interface {
	Name()		string
	Severity()	string
	Analyze(entry parser.LogEntry, state *State) *alert.Alert
}

package alert

import "time"

type Alert struct {
	Rule		string
	Severity	string
	SourceIP	string
	Timestamp	time.Time
	URI			string
	Evidence	string
}

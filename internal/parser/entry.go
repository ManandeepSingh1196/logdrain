package parser

import "time"

type LogEntry struct {
	Timestamp		time.Time	`json:"timestamp"`
	RemoteAddr		string		`json:"remote_addr"`
	Method			string		`json:"method"`
	URI				string		`json:"uri"`
	Status			int			`json:"status"`
	BytesSent		int			`json:"bytes_sent"`
	UserAgent		string		`json:"user_agent"`
}

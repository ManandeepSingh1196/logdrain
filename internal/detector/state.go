package detector

import (
	"time"
	"strings"

	"logdrain/internal/parser"
)

type IP struct {
	RequestTimes	[]time.Time
	LoginFailures	[]time.Time
	ErrorTimes		[]time.Time
	TotalRequests 	int
	TotalErrors		int
}

type State struct {
	IPs				map[string]*IP
	Window			time.Duration
	SizeHistory		map[string][]int
	TotalRequests	int
	TotalErrors		int
}

func NewState (window time.Duration) *State {
	return &State {
		IPs:			make(map[string]*IP),
		Window: 		window,
		SizeHistory: 	make(map[string][]int),
	}
}

var authPaths = []string {"/login", "/signin", "/auth", "/wp-login.php"}

func isAuthPath (uri string) bool {
	for _, path := range authPaths {
		if strings.Contains(uri, path) {
			return true
		}
	}

	return false
}

func (s *State) Update(entry parser.LogEntry) {
	stats, ok := s.IPs[entry.RemoteAddr]
	if !ok {
		stats = &IP{}
		s.IPs[entry.RemoteAddr] = stats
	}

	stats.RequestTimes = append(stats.RequestTimes, entry.Timestamp)
	stats.TotalRequests++

	if entry.Status >= 400 {
		stats.ErrorTimes = append(stats.ErrorTimes, entry.Timestamp)
		stats.TotalErrors++
	}

	if (entry.Status == 401 || entry.Status == 403 && isAuthPath(entry.URI)) {
		stats.LoginFailures = append(stats.LoginFailures, entry.Timestamp)
	}

	const maxSizeHistory = 200	//Memory tradeoff which ages out older traffic
	hist := append(s.SizeHistory[entry.URI], entry.BytesSent)
	if len(hist) > maxSizeHistory {
		hist = hist[len(hist) - maxSizeHistory:]
	}
	s.SizeHistory[entry.URI] = hist

	cutoff := entry.Timestamp.Add(-s.Window)
	stats.RequestTimes = pruneOlderThan(stats.RequestTimes, cutoff)
	stats.ErrorTimes = pruneOlderThan(stats.ErrorTimes, cutoff)
	stats.LoginFailures = pruneOlderThan(stats.LoginFailures, cutoff)
}

func pruneOlderThan(times []time.Time, cutoff time.Time) []time.Time {
	idx := 0
	for idx < len(times) && times[idx].Before(cutoff) {
		idx++
	}

	return times[idx:]
}

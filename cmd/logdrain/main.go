package main

import (
	"bufio"
	"fmt"
	"os"
	"time"

	"logdrain/internal/detector"
	"logdrain/internal/ingest"
)

const maxLineSize = 1 << 20 // 1MB

func main() {

	state := detector.NewState( 60 * time.Second)
	rules := []detector.Rule{
		detector.SensitivePathsRule{},
		detector.NewBruteForceRule(5),
		detector.NewErrorRateRule(3.0, 20),
		detector.NewResponseSizeAnomalyRule(30, 3.0),
		detector.SuspiciousUserAgentRule{},
		detector.NewRequestRateRule(10, time.Second),
	}

	reader := ingest.NewReader(os.Stdin)
	reader.SetBuffer(maxLineSize)

	out := bufio.NewWriter(os.Stdout)
	defer out.Flush()

	alertCount := 0
	for {
		entry, ok := reader.Next()
		if !ok {
			break
		}

		state.Update(entry)
		for _, rule := range rules {
			if a := rule.Analyze(entry, state); a != nil {
				fmt.Fprintf(out, "[%s] %s %s %s - %s\n", a.Severity, a.Rule, a.SourceIP, a.URI, a.Evidence)
				alertCount++
			}
		}
	}

	out.Flush()
	fmt.Fprintf(os.Stderr, "processed: %d requests, %d malformed lines skipped, %d alerts\n",
		state.TotalRequests, reader.Malformed, alertCount)
}

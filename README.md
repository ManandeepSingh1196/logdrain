# logdrain
 
A Go CLI that reads JSON-lines HTTP access logs (nginx / GCP Cloud Logging format) from stdin and flags attack patterns in real time — no external dependencies, no database, just a streaming pipeline over stdin.
 
Built to sharpen Go and log-analysis fundamentals ahead of a Security Engineer internship application.
 
## What it detects
 
| Rule | Trigger | Severity |
|---|---|---|
| **Brute force** | Same IP hits a login/auth path with 401/403 ≥ 5 times inside the tracking window | high |
| **Sensitive path probing** | Request URI matches a blocklist (`/.env`, `/.git`, `/wp-admin`, `/etc/passwd`, `../`, etc.) | high |
| **Elevated error rate** | An IP's error ratio exceeds 3x the global baseline, with ≥20 requests as a floor to avoid noise on low-volume IPs | medium |
| **Response size anomaly** | Response size for a given URI deviates >3 standard deviations from that URI's running mean (z-score, ≥30 samples required) | medium |
| **Suspicious user agent** | UA matches known scanner/tool signatures (`sqlmap`, `nikto`, `nmap`, `hydra`, etc.) or is empty | high / low |
| **Request rate spike** | Same IP exceeds a requests-per-second threshold | high |
 
Each rule runs independently against every log line — a single request can trigger multiple alerts, which is intentional: corroborating signals across unrelated rules are stronger evidence than any one rule firing alone.
 
## How it works
 
```
stdin (JSON lines) → ingest.Reader → parser.LogEntry → detector.State.Update()
                                                              ↓
                                          six detector.Rule implementations, run per entry
                                                              ↓
                                                   alert.Alert → stdout
```
 
`State` maintains a sliding time window per source IP (request timestamps, error timestamps, login failures) plus a running per-URI response-size history, pruning entries older than the window on every update. Rules are a plain Go interface — `Name() string`, `Severity() string`, `Analyze(entry, state) *Alert` — so adding a new detector means implementing three methods, no registration step required.
 
## Quickstart
 
```bash
go build ./...
 
# generate synthetic traffic (background noise + injected attack patterns)
go run ./cmd/gen > testdata/sample_access.log
 
# run the detector over it
go run ./cmd/logdrain < testdata/sample_access.log
 
# or pipe live
tail -f /var/log/nginx/access.log | go run ./cmd/logdrain
```
 
## Example output
 
```
[high] sensitive_path 7.7.7.7 /.env — matched blocklist pattern: /.env
[high] sensitive_path 7.7.7.7 /wp-admin — matched blocklist pattern: /wp-admin
[high] brute_force 6.6.6.6 /login — 5 login failures in 1m0s window
[high] suspicious_user_agent 5.5.5.5 /api/products?id=3' OR '1'='1 — matched tool signature: sqlmap
[high] request_rate 8.8.4.4 /api/products — 10 requests in 1s
processed: 5066 requests, 0 malformed lines skipped, 19 alerts
```
 
## Design notes
 
- **Streaming, not batch.** The pipeline never buffers the full input — it processes one line at a time and holds only a bounded, pruned window of recent state per IP, so it can sit behind a live `tail -f` indefinitely without unbounded memory growth.
- **No concurrency.** The pipeline is I/O-bound on stdin scanning, not CPU-bound on rule evaluation — parallelizing rule checks across a worker pool would add mutex overhead around shared state for no real throughput gain at this log volume. Kept single-goroutine deliberately.
- **`==` vs `>=` on alert firing.** Threshold-crossing rules (brute force, request rate) fire exactly once, on the request that crosses the line, rather than re-alerting on every subsequent qualifying request — avoids alert spam within one window without needing a separate alert-state tracker.
## Project layout
 
```
cmd/logdrain/    — main entrypoint, reads stdin, runs the pipeline
cmd/gen/         — synthetic test-data generator
internal/parser/ — LogEntry struct + JSON unmarshaling
internal/ingest/ — streaming reader over any io.Reader
internal/detector/ — State, Rule interface, six rule implementations
internal/alert/  — Alert struct
testdata/        — sample generated log data
```
 


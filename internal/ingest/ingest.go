package ingest

import (
	"bufio"
	"encoding/json"
	"io"

	"logdrain/internal/parser"
)

const bufferCapacity = 64 * 1024

type Reader struct {
	scanner 	*bufio.Scanner
	Malformed	int
}

func NewReader(r io.Reader) *Reader {
	return &Reader{scanner: bufio.NewScanner(r)}
}

func (r *Reader) Next() (parser.LogEntry, bool) {
	for r.scanner.Scan() {
		var entry parser.LogEntry
		if err := json.Unmarshal(r.scanner.Bytes(), &entry); err != nil {
			r.Malformed++
			continue
		}

		return entry, true
	}

	return parser.LogEntry{}, false
}

func (r *Reader) SetBuffer(max int) {
	buf := make([]byte, 0, bufferCapacity)
	r.scanner.Buffer(buf, max)
}

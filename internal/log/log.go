package log

import (
	"encoding/json"
	"fmt"
	"os"
	"sync"
	"time"
)

type Logger struct {
	mu       sync.Mutex
	path     string
	f        *os.File
	maxBytes int64 // 0 = no rotation
	maxFiles int   // number of .1 ... N backups to keep
	size     int64 // current size of the active file
}

func Open(path string, maxBytes int64, maxFiles int) (*Logger, error) {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o640)
	if err != nil {
		return nil, err
	}
	info, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return nil, err
	}
	return &Logger{
		path:     path,
		f:        f,
		maxBytes: maxBytes,
		maxFiles: maxFiles,
		size:     info.Size(),
	}, nil
}

// Write appends one JSON record. Sets ts if the caller didn't provide one.
func (l *Logger) Write(rec map[string]any) {
	if _, ok := rec["ts"]; !ok {
		rec["ts"] = time.Now().UTC().Format(time.RFC3339)
	}
	line, err := json.Marshal(rec)
	if err != nil {
		return
	}
	l.writeLine(line)
}

// WriteLine appends a pre-serialized JSON line (caller-encoded). Used when
// the same bytes are also fanned out to another writer (e.g. stdout).
func (l *Logger) WriteLine(line []byte) { l.writeLine(line) }

// Event is a convenience wrapper for callers that have a separate event name.
func (l *Logger) Event(event string, fields map[string]any) {
	rec := make(map[string]any, len(fields)+2)
	rec["ts"] = time.Now().UTC().Format(time.RFC3339)
	rec["event"] = event
	for k, v := range fields {
		rec[k] = v
	}
	l.Write(rec)
}

func (l *Logger) writeLine(line []byte) {
	l.mu.Lock()
	defer l.mu.Unlock()

	if l.maxBytes > 0 && l.size > 0 && l.size+int64(len(line))+1 > l.maxBytes {
		if err := l.rotateLocked(); err != nil {
			fmt.Fprintf(os.Stderr, "wafproxy: log rotate failed: %v\n", err)
		}
	}
	line = append(line, '\n')
	n, err := l.f.Write(line)
	if l.maxBytes > 0 {
		l.size += int64(n)
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "wafproxy: log write failed: %v\n", err)
	}
}

func (l *Logger) rotateLocked() error {
	if l.maxFiles <= 0 {
		if err := l.f.Truncate(0); err != nil {
			return err
		}
		if _, err := l.f.Seek(0, 0); err != nil {
			return err
		}
		l.size = 0
		return nil
	}

	for i := l.maxFiles - 1; i >= 1; i-- {
		oldName := fmt.Sprintf("%s.%d", l.path, i)
		newName := fmt.Sprintf("%s.%d", l.path, i+1)
		_ = os.Rename(oldName, newName)
	}
	if err := os.Rename(l.path, l.path+".1"); err != nil {
		return err
	}
	f, err := os.OpenFile(l.path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o640)
	if err != nil {
		return err
	}
	old := l.f
	l.f = f
	l.size = 0
	if err := old.Close(); err != nil {
		fmt.Fprintf(os.Stderr, "wafproxy: close rotated log: %v\n", err)
	}
	return nil
}

func (l *Logger) Close() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.f.Close()
}

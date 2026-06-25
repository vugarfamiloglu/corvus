// Package logx provides structured logging plus an in-memory ring buffer so
// the web admin panel can show a live log monitor without an external sink.
package logx

import (
	"context"
	"log/slog"
	"os"
	"sync"
	"time"
)

// Entry is one captured log line, exposed to the web log monitor.
type Entry struct {
	Time    time.Time `json:"time"`
	Level   string    `json:"level"`
	Source  string    `json:"source"` // smtp, imap, delivery, web...
	Message string    `json:"message"`
}

// ring is a fixed-size circular buffer of recent log entries.
type ring struct {
	mu   sync.RWMutex
	buf  []Entry
	size int
	pos  int
	full bool
}

func newRing(size int) *ring { return &ring{buf: make([]Entry, size), size: size} }

func (r *ring) add(e Entry) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.buf[r.pos] = e
	r.pos = (r.pos + 1) % r.size
	if r.pos == 0 {
		r.full = true
	}
}

func (r *ring) snapshot() []Entry {
	r.mu.RLock()
	defer r.mu.RUnlock()
	var out []Entry
	if r.full {
		out = append(out, r.buf[r.pos:]...)
	}
	out = append(out, r.buf[:r.pos]...)
	return out
}

// handler tees slog records into the ring buffer while delegating real
// formatting to a wrapped text handler on stderr.
type handler struct {
	inner slog.Handler
	ring  *ring
}

func (h *handler) Enabled(ctx context.Context, l slog.Level) bool { return h.inner.Enabled(ctx, l) }

func (h *handler) Handle(ctx context.Context, r slog.Record) error {
	source := ""
	r.Attrs(func(a slog.Attr) bool {
		if a.Key == "src" {
			source = a.Value.String()
			return false
		}
		return true
	})
	h.ring.add(Entry{Time: r.Time, Level: r.Level.String(), Source: source, Message: r.Message})
	return h.inner.Handle(ctx, r)
}

func (h *handler) WithAttrs(as []slog.Attr) slog.Handler {
	return &handler{inner: h.inner.WithAttrs(as), ring: h.ring}
}

func (h *handler) WithGroup(name string) slog.Handler {
	return &handler{inner: h.inner.WithGroup(name), ring: h.ring}
}

// Logger wraps slog and exposes the ring buffer for the web monitor.
type Logger struct {
	*slog.Logger
	ring *ring
}

// New builds a Logger that writes human-readable lines to stderr and keeps the
// most recent `bufferSize` entries in memory.
func New(bufferSize int) *Logger {
	r := newRing(bufferSize)
	text := slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelInfo})
	return &Logger{Logger: slog.New(&handler{inner: text, ring: r}), ring: r}
}

// For returns a child logger tagged with a source component name.
func (l *Logger) For(src string) *slog.Logger { return l.Logger.With("src", src) }

// Recent returns a snapshot of buffered log entries (oldest first).
func (l *Logger) Recent() []Entry { return l.ring.snapshot() }

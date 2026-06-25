// Package delivery runs the outbound queue: it looks up each recipient
// domain's MX, opens an SMTP client connection (opportunistic STARTTLS),
// delivers the message and applies retry/backoff, emitting a DSN bounce when a
// message is finally undeliverable.
package delivery

import (
	"bufio"
	"context"
	"crypto/tls"
	"fmt"
	"log/slog"
	"net"
	"sort"
	"strings"
	"time"

	"github.com/vugarfamiloglu/corvus/internal/config"
	"github.com/vugarfamiloglu/corvus/internal/store"
)

const (
	maxAttempts = 8
	dialTimeout = 20 * time.Second
)

// Worker processes the outbound mail queue.
type Worker struct {
	cfg      *config.Config
	st       *store.Store
	log      *slog.Logger
	interval time.Duration
}

// New constructs a delivery worker.
func New(cfg *config.Config, st *store.Store, log *slog.Logger) *Worker {
	return &Worker{cfg: cfg, st: st, log: log, interval: 15 * time.Second}
}

// Run polls the queue until the context is cancelled.
func (w *Worker) Run(ctx context.Context) error {
	t := time.NewTicker(w.interval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-t.C:
			w.tick(ctx)
		}
	}
}

func (w *Worker) tick(ctx context.Context) {
	items, err := w.st.NextDueQueue(20)
	if err != nil {
		w.log.Error("queue read failed", "err", err)
		return
	}
	for _, it := range items {
		select {
		case <-ctx.Done():
			return
		default:
			w.attempt(it)
		}
	}
}

func (w *Worker) attempt(it store.QueueItem) {
	data, err := w.st.QueueBytes(&it)
	if err != nil {
		_ = w.st.UpdateQueue(it.ID, "failed", it.Attempts+1, time.Now(), "read error: "+err.Error())
		return
	}
	domain := domainOf(it.EnvelopeTo)
	hosts, err := mxHosts(domain)
	if err != nil || len(hosts) == 0 {
		w.fail(it, fmt.Sprintf("no MX for %s: %v", domain, err))
		return
	}
	var lastErr error
	for _, h := range hosts {
		if lastErr = w.deliverTo(h, it.EnvelopeFrom, it.EnvelopeTo, data); lastErr == nil {
			_ = w.st.MarkSent(it.ID)
			w.log.Info("delivered", "to", it.EnvelopeTo, "mx", h)
			return
		}
		w.log.Warn("delivery attempt failed", "to", it.EnvelopeTo, "mx", h, "err", lastErr)
	}
	attempts := it.Attempts + 1
	if attempts >= maxAttempts {
		w.fail(it, fmt.Sprintf("gave up after %d attempts: %v", attempts, lastErr))
		return
	}
	next := time.Now().Add(backoff(attempts))
	_ = w.st.UpdateQueue(it.ID, "deferred", attempts, next, errStr(lastErr))
}

func (w *Worker) fail(it store.QueueItem, reason string) {
	_ = w.st.UpdateQueue(it.ID, "failed", it.Attempts+1, time.Now(), reason)
	w.bounce(it, reason)
}

// bounce delivers a DSN to the (local) sender when delivery permanently fails.
func (w *Worker) bounce(it store.QueueItem, reason string) {
	if it.EnvelopeFrom == "" { // never bounce a bounce
		return
	}
	if _, err := w.st.GetMailbox(it.EnvelopeFrom); err != nil {
		return // sender not local; cannot deliver DSN here
	}
	now := time.Now().UTC().Format(time.RFC1123Z)
	dsn := fmt.Sprintf(""+
		"From: Mail Delivery System <postmaster@%s>\r\n"+
		"To: <%s>\r\n"+
		"Subject: Undelivered Mail Returned to Sender\r\n"+
		"Date: %s\r\n"+
		"Content-Type: text/plain; charset=utf-8\r\n"+
		"\r\n"+
		"This is the Corvus mail system.\r\n\r\n"+
		"Your message to <%s> could not be delivered.\r\n\r\n"+
		"Reason: %s\r\n",
		w.cfg.Hostname, it.EnvelopeFrom, now, it.EnvelopeTo, reason)
	_ = w.st.DeliverLocal(it.EnvelopeFrom, []byte(dsn), "", "INBOX")
}

// deliverTo speaks SMTP to one MX host (minimal from-scratch client).
func (w *Worker) deliverTo(host, from, to string, data []byte) error {
	conn, err := net.DialTimeout("tcp", net.JoinHostPort(host, "25"), dialTimeout)
	if err != nil {
		return err
	}
	defer conn.Close()
	c := &client{conn: conn, r: bufio.NewReader(conn)}
	if _, _, err := c.expect(220); err != nil {
		return err
	}
	if err := c.cmd("EHLO "+w.cfg.Hostname, 250); err != nil {
		if err := c.cmd("HELO "+w.cfg.Hostname, 250); err != nil {
			return err
		}
	}
	// Opportunistic STARTTLS (RFC 7435). Certificate verification is
	// intentionally skipped here: like virtually every MTA, Corvus prefers
	// encrypted-but-unauthenticated delivery over falling back to plaintext
	// when a peer's MX presents a self-signed or name-mismatched certificate.
	// Verified TLS for outbound is the job of MTA-STS / DANE (roadmap P4), not
	// of opportunistic STARTTLS. This flag does NOT affect the server's own
	// inbound/submission TLS, which uses a real certificate.
	if err := c.cmd("STARTTLS", 220); err == nil {
		tconn := tls.Client(conn, &tls.Config{ServerName: host, InsecureSkipVerify: true}) // #nosec G402 -- opportunistic TLS, see comment above
		if err := tconn.Handshake(); err == nil {
			c.conn = tconn
			c.r = bufio.NewReader(tconn)
			_ = c.cmd("EHLO "+w.cfg.Hostname, 250)
		}
	}
	if err := c.cmd("MAIL FROM:<"+from+">", 250); err != nil {
		return err
	}
	if err := c.cmd("RCPT TO:<"+to+">", 250); err != nil {
		return err
	}
	if err := c.cmd("DATA", 354); err != nil {
		return err
	}
	if _, err := c.conn.Write(dotStuff(data)); err != nil {
		return err
	}
	if err := c.cmd(".", 250); err != nil {
		return err
	}
	_ = c.cmd("QUIT", 221)
	return nil
}

type client struct {
	conn net.Conn
	r    *bufio.Reader
}

func (c *client) cmd(line string, want int) error {
	_ = c.conn.SetDeadline(time.Now().Add(60 * time.Second))
	if _, err := fmt.Fprintf(c.conn, "%s\r\n", line); err != nil {
		return err
	}
	code, msg, err := c.expect(want)
	if err != nil {
		return err
	}
	_ = code
	_ = msg
	return nil
}

func (c *client) expect(want int) (int, string, error) {
	_ = c.conn.SetDeadline(time.Now().Add(60 * time.Second))
	var lastCode int
	var msg strings.Builder
	for {
		line, err := c.r.ReadString('\n')
		if err != nil {
			return 0, "", err
		}
		line = strings.TrimRight(line, "\r\n")
		if len(line) < 3 {
			return 0, "", fmt.Errorf("short response: %q", line)
		}
		fmt.Sscanf(line[:3], "%d", &lastCode)
		msg.WriteString(line)
		if len(line) >= 4 && line[3] == '-' {
			continue // multiline continuation
		}
		break
	}
	if lastCode != want {
		return lastCode, msg.String(), fmt.Errorf("expected %d, got %q", want, msg.String())
	}
	return lastCode, msg.String(), nil
}

// dotStuff applies SMTP transparency (lines starting with '.' get an extra '.').
func dotStuff(data []byte) []byte {
	s := strings.ReplaceAll(string(data), "\r\n", "\n")
	lines := strings.Split(s, "\n")
	for i, ln := range lines {
		if strings.HasPrefix(ln, ".") {
			lines[i] = "." + ln
		}
	}
	out := strings.Join(lines, "\r\n")
	if !strings.HasSuffix(out, "\r\n") {
		out += "\r\n"
	}
	return []byte(out)
}

func mxHosts(domain string) ([]string, error) {
	mxs, err := net.LookupMX(domain)
	if err == nil && len(mxs) > 0 {
		sort.Slice(mxs, func(i, j int) bool { return mxs[i].Pref < mxs[j].Pref })
		hosts := make([]string, 0, len(mxs))
		for _, mx := range mxs {
			hosts = append(hosts, strings.TrimSuffix(mx.Host, "."))
		}
		return hosts, nil
	}
	// Fallback: implicit MX is the domain's A record.
	if _, e := net.LookupHost(domain); e == nil {
		return []string{domain}, nil
	}
	return nil, fmt.Errorf("no MX or A record")
}

func backoff(attempts int) time.Duration {
	schedule := []time.Duration{0, 5 * time.Minute, 15 * time.Minute, time.Hour, 4 * time.Hour, 12 * time.Hour, 24 * time.Hour}
	if attempts < len(schedule) {
		return schedule[attempts]
	}
	return 24 * time.Hour
}

func domainOf(addr string) string {
	if i := strings.LastIndex(addr, "@"); i >= 0 {
		return strings.ToLower(addr[i+1:])
	}
	return ""
}

func errStr(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}

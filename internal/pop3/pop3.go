// Package pop3 implements an RFC 1939 POP3 server from scratch (USER/PASS,
// STAT, LIST, UIDL, RETR, TOP, DELE, RSET, NOOP, QUIT) over STARTTLS and
// implicit TLS, serving each mailbox's INBOX.
package pop3

import (
	"bufio"
	"context"
	"crypto/tls"
	"fmt"
	"log/slog"
	"net"
	"strconv"
	"strings"
	"time"

	"github.com/vugarfamiloglu/corvus/internal/config"
	"github.com/vugarfamiloglu/corvus/internal/store"
)

// Server hosts the POP3 listeners.
type Server struct {
	cfg *config.Config
	st  *store.Store
	log *slog.Logger
	tls *tls.Config
}

// New constructs a POP3 server.
func New(cfg *config.Config, st *store.Store, log *slog.Logger, tlsConf *tls.Config) *Server {
	return &Server{cfg: cfg, st: st, log: log, tls: tlsConf}
}

// ListenAndServe starts the STLS and implicit-TLS listeners.
func (s *Server) ListenAndServe(ctx context.Context) error {
	go s.listen(ctx, s.cfg.POP3Addr, false)
	go s.listen(ctx, s.cfg.POP3TLSAddr, true)
	<-ctx.Done()
	return ctx.Err()
}

func (s *Server) listen(ctx context.Context, addr string, implicitTLS bool) {
	var ln net.Listener
	var err error
	if implicitTLS {
		ln, err = tls.Listen("tcp", addr, s.tls)
	} else {
		ln, err = net.Listen("tcp", addr)
	}
	if err != nil {
		s.log.Error("pop3 listen failed", "addr", addr, "err", err)
		return
	}
	defer ln.Close()
	s.log.Info("pop3 listening", "addr", addr, "implicit_tls", implicitTLS)
	go func() { <-ctx.Done(); ln.Close() }()
	for {
		conn, err := ln.Accept()
		if err != nil {
			select {
			case <-ctx.Done():
				return
			default:
				continue
			}
		}
		go (&session{srv: s, conn: conn, tlsActive: implicitTLS}).run()
	}
}

type session struct {
	srv       *Server
	conn      net.Conn
	r         *bufio.Reader
	tlsActive bool
	user      string
	mb        *store.Mailbox
	inbox     *store.Folder
	msgs      []store.Message
	deleted   map[int]bool
}

func (s *session) run() {
	defer s.conn.Close()
	s.r = bufio.NewReader(s.conn)
	s.deleted = map[int]bool{}
	s.ok("Corvus POP3 ready")
	for {
		_ = s.conn.SetReadDeadline(time.Now().Add(10 * time.Minute))
		line, err := s.r.ReadString('\n')
		if err != nil {
			return
		}
		line = strings.TrimRight(line, "\r\n")
		cmd, arg, _ := strings.Cut(line, " ")
		switch strings.ToUpper(cmd) {
		case "CAPA":
			s.capa()
		case "STLS":
			s.stls()
		case "USER":
			s.user = strings.TrimSpace(arg)
			s.ok("send PASS")
		case "PASS":
			s.pass(strings.TrimSpace(arg))
		case "STAT":
			s.stat()
		case "LIST":
			s.list(arg)
		case "UIDL":
			s.uidl(arg)
		case "RETR":
			s.retr(arg)
		case "TOP":
			s.top(arg)
		case "DELE":
			s.dele(arg)
		case "RSET":
			s.deleted = map[int]bool{}
			s.ok("reset")
		case "NOOP":
			s.ok("")
		case "QUIT":
			s.quit()
			return
		default:
			s.err("unknown command")
		}
	}
}

func (s *session) ok(msg string) {
	if msg == "" {
		fmt.Fprint(s.conn, "+OK\r\n")
		return
	}
	fmt.Fprintf(s.conn, "+OK %s\r\n", msg)
}

func (s *session) err(msg string) { fmt.Fprintf(s.conn, "-ERR %s\r\n", msg) }

func (s *session) capa() {
	fmt.Fprint(s.conn, "+OK Capability list follows\r\n")
	if !s.tlsActive {
		fmt.Fprint(s.conn, "STLS\r\n")
	}
	fmt.Fprint(s.conn, "USER\r\nUIDL\r\nTOP\r\n.\r\n")
}

func (s *session) stls() {
	if s.tlsActive {
		s.err("already TLS")
		return
	}
	s.ok("begin TLS")
	tlsConn := tls.Server(s.conn, s.srv.tls)
	if err := tlsConn.Handshake(); err != nil {
		return
	}
	s.conn = tlsConn
	s.r = bufio.NewReader(s.conn)
	s.tlsActive = true
}

func (s *session) pass(pw string) {
	if s.user == "" {
		s.err("USER first")
		return
	}
	mb, ok := s.srv.st.Authenticate(s.user, pw)
	if !ok {
		s.srv.log.Warn("pop3 auth failed", "user", s.user)
		s.err("invalid credentials")
		return
	}
	folder, err := s.srv.st.GetFolder(mb.ID, "INBOX")
	if err != nil {
		s.err("no inbox")
		return
	}
	msgs, _ := s.srv.st.ListMessages(folder.ID)
	s.mb, s.inbox, s.msgs = mb, folder, msgs
	s.srv.log.Info("pop3 login ok", "user", s.user, "messages", len(msgs))
	s.ok(fmt.Sprintf("%d messages", len(msgs)))
}

func (s *session) requireAuth() bool {
	if s.mb == nil {
		s.err("not authenticated")
		return false
	}
	return true
}

func (s *session) stat() {
	if !s.requireAuth() {
		return
	}
	var count int
	var size int64
	for i, m := range s.msgs {
		if !s.deleted[i+1] {
			count++
			size += m.Size
		}
	}
	s.ok(fmt.Sprintf("%d %d", count, size))
}

func (s *session) list(arg string) {
	if !s.requireAuth() {
		return
	}
	if strings.TrimSpace(arg) != "" {
		n, ok := s.index(arg)
		if !ok {
			return
		}
		s.ok(fmt.Sprintf("%d %d", n, s.msgs[n-1].Size))
		return
	}
	fmt.Fprint(s.conn, "+OK scan listing follows\r\n")
	for i, m := range s.msgs {
		if !s.deleted[i+1] {
			fmt.Fprintf(s.conn, "%d %d\r\n", i+1, m.Size)
		}
	}
	fmt.Fprint(s.conn, ".\r\n")
}

func (s *session) uidl(arg string) {
	if !s.requireAuth() {
		return
	}
	uid := func(m store.Message) string {
		if m.MessageID != "" {
			return strings.NewReplacer(" ", "", "<", "", ">", "").Replace(m.MessageID)
		}
		return strconv.FormatInt(m.UID, 10)
	}
	if strings.TrimSpace(arg) != "" {
		n, ok := s.index(arg)
		if !ok {
			return
		}
		s.ok(fmt.Sprintf("%d %s", n, uid(s.msgs[n-1])))
		return
	}
	fmt.Fprint(s.conn, "+OK unique-id listing follows\r\n")
	for i, m := range s.msgs {
		if !s.deleted[i+1] {
			fmt.Fprintf(s.conn, "%d %s\r\n", i+1, uid(m))
		}
	}
	fmt.Fprint(s.conn, ".\r\n")
}

func (s *session) retr(arg string) {
	if !s.requireAuth() {
		return
	}
	n, ok := s.index(arg)
	if !ok {
		return
	}
	raw, err := s.srv.st.MessageBytes(&s.msgs[n-1])
	if err != nil {
		s.err("cannot read message")
		return
	}
	s.ok(fmt.Sprintf("%d octets", len(raw)))
	s.conn.Write(dotStuff(raw))
	fmt.Fprint(s.conn, ".\r\n")
}

func (s *session) top(arg string) {
	if !s.requireAuth() {
		return
	}
	f1, f2, _ := strings.Cut(strings.TrimSpace(arg), " ")
	n, ok := s.index(f1)
	if !ok {
		return
	}
	bodyLines, _ := strconv.Atoi(strings.TrimSpace(f2))
	raw, err := s.srv.st.MessageBytes(&s.msgs[n-1])
	if err != nil {
		s.err("cannot read message")
		return
	}
	header, body := splitHeaderBody(raw)
	var b strings.Builder
	b.Write(header)
	lines := strings.Split(strings.ReplaceAll(string(body), "\r\n", "\n"), "\n")
	for i := 0; i < bodyLines && i < len(lines); i++ {
		b.WriteString(lines[i])
		b.WriteString("\r\n")
	}
	s.ok("top of message follows")
	s.conn.Write(dotStuff([]byte(b.String())))
	fmt.Fprint(s.conn, ".\r\n")
}

func (s *session) dele(arg string) {
	if !s.requireAuth() {
		return
	}
	n, ok := s.index(arg)
	if !ok {
		return
	}
	s.deleted[n] = true
	s.ok(fmt.Sprintf("message %d deleted", n))
}

func (s *session) quit() {
	if s.mb != nil {
		for i, m := range s.msgs {
			if s.deleted[i+1] {
				_ = s.srv.st.SetFlags(m.ID, strings.TrimSpace(m.Flags+` \Deleted`))
			}
		}
		_, _ = s.srv.st.ExpungeDeleted(s.inbox.ID)
	}
	s.ok("Corvus POP3 server signing off")
}

func (s *session) index(arg string) (int, bool) {
	n, err := strconv.Atoi(strings.TrimSpace(arg))
	if err != nil || n < 1 || n > len(s.msgs) || s.deleted[n] {
		s.err("no such message")
		return 0, false
	}
	return n, true
}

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

func splitHeaderBody(raw []byte) (header, body []byte) {
	s := string(raw)
	if i := strings.Index(s, "\r\n\r\n"); i >= 0 {
		return []byte(s[:i+4]), []byte(s[i+4:])
	}
	if i := strings.Index(s, "\n\n"); i >= 0 {
		return []byte(s[:i+2]), []byte(s[i+2:])
	}
	return raw, nil
}

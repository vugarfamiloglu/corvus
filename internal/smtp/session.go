package smtp

import (
	"bufio"
	"crypto/tls"
	"fmt"
	"net"
	"strings"
	"time"

	"github.com/vugarfamiloglu/corvus/internal/auth"
	"github.com/vugarfamiloglu/corvus/internal/dkim"
	"github.com/vugarfamiloglu/corvus/internal/dmarc"
	"github.com/vugarfamiloglu/corvus/internal/mailmsg"
	"github.com/vugarfamiloglu/corvus/internal/spam"
	"github.com/vugarfamiloglu/corvus/internal/spf"
	"github.com/vugarfamiloglu/corvus/internal/store"
)

const maxLineBytes = 1 << 16

type session struct {
	srv        *Server
	conn       net.Conn
	r          *bufio.Reader
	mode       mode
	tlsActive  bool
	helo       string
	remoteIP   string
	remoteHost string
	authed     *store.Mailbox
	mailFrom   string
	rcpts      []string
}

func (s *session) run() {
	defer s.conn.Close()
	s.r = bufio.NewReaderSize(s.conn, maxLineBytes)
	s.reply(220, s.srv.cfg.Hostname+" ESMTP Corvus")
	for {
		_ = s.conn.SetReadDeadline(time.Now().Add(5 * time.Minute))
		line, err := s.readLine()
		if err != nil {
			return
		}
		cmd, arg, _ := strings.Cut(line, " ")
		switch strings.ToUpper(cmd) {
		case "EHLO":
			s.handleEHLO(arg, true)
		case "HELO":
			s.handleEHLO(arg, false)
		case "STARTTLS":
			s.handleSTARTTLS()
		case "AUTH":
			s.handleAUTH(arg)
		case "MAIL":
			s.handleMAIL(arg)
		case "RCPT":
			s.handleRCPT(arg)
		case "DATA":
			s.handleDATA()
		case "RSET":
			s.reset()
			s.reply(250, "2.0.0 OK")
		case "NOOP":
			s.reply(250, "2.0.0 OK")
		case "VRFY":
			s.reply(252, "2.1.5 Cannot VRFY user")
		case "QUIT":
			s.reply(221, "2.0.0 "+s.srv.cfg.Hostname+" closing connection")
			return
		default:
			s.reply(500, "5.5.2 Command not recognized")
		}
	}
}

func (s *session) readLine() (string, error) {
	line, err := s.r.ReadString('\n')
	if err != nil {
		return "", err
	}
	return strings.TrimRight(line, "\r\n"), nil
}

func (s *session) reply(code int, msg string) {
	fmt.Fprintf(s.conn, "%d %s\r\n", code, msg)
}

func (s *session) reset() {
	s.mailFrom = ""
	s.rcpts = nil
}

func (s *session) handleEHLO(arg string, esmtp bool) {
	s.helo = strings.TrimSpace(arg)
	if !esmtp {
		s.reply(250, s.srv.cfg.Hostname)
		return
	}
	lines := []string{
		s.srv.cfg.Hostname + " at your service",
		fmt.Sprintf("SIZE %d", s.srv.cfg.MaxMessageSize),
		"8BITMIME",
		"SMTPUTF8",
		"PIPELINING",
		"ENHANCEDSTATUSCODES",
	}
	if !s.tlsActive {
		lines = append(lines, "STARTTLS")
	}
	if s.mode == modeSubmission && s.tlsActive {
		lines = append(lines, "AUTH PLAIN LOGIN")
	}
	for i, l := range lines {
		sep := "-"
		if i == len(lines)-1 {
			sep = " "
		}
		fmt.Fprintf(s.conn, "250%s%s\r\n", sep, l)
	}
}

func (s *session) handleSTARTTLS() {
	if s.tlsActive {
		s.reply(503, "5.5.1 TLS already active")
		return
	}
	s.reply(220, "2.0.0 Ready to start TLS")
	tlsConn := tls.Server(s.conn, s.srv.tls)
	if err := tlsConn.Handshake(); err != nil {
		s.srv.log.Warn("starttls handshake failed", "ip", s.remoteIP, "err", err)
		return
	}
	s.conn = tlsConn
	s.r = bufio.NewReaderSize(s.conn, maxLineBytes)
	s.tlsActive = true
	s.helo = ""
	s.reset()
}

func (s *session) handleAUTH(arg string) {
	if s.mode != modeSubmission {
		s.reply(502, "5.5.1 AUTH not available")
		return
	}
	if !s.tlsActive {
		s.reply(538, "5.7.11 Encryption required for AUTH")
		return
	}
	mech, rest, _ := strings.Cut(strings.TrimSpace(arg), " ")
	switch strings.ToUpper(mech) {
	case "PLAIN":
		token := rest
		if token == "" {
			s.reply(334, "")
			token, _ = s.readLine()
		}
		login, pass, err := auth.DecodePlain(token)
		if err != nil {
			s.reply(535, "5.7.8 Authentication failed")
			return
		}
		s.finishAuth(login, pass)
	case "LOGIN":
		s.reply(334, "VXNlcm5hbWU6") // "Username:"
		ub, _ := s.readLine()
		user, _ := auth.DecodeBase64(ub)
		s.reply(334, "UGFzc3dvcmQ6") // "Password:"
		pb, _ := s.readLine()
		pass, _ := auth.DecodeBase64(pb)
		s.finishAuth(user, pass)
	default:
		s.reply(504, "5.5.4 Unsupported authentication mechanism")
	}
}

func (s *session) finishAuth(login, pass string) {
	mb, ok := s.srv.st.Authenticate(login, pass)
	if !ok {
		s.srv.log.Warn("auth failed", "user", login, "ip", s.remoteIP)
		s.reply(535, "5.7.8 Authentication credentials invalid")
		return
	}
	s.authed = mb
	s.srv.log.Info("auth ok", "user", login, "ip", s.remoteIP)
	s.reply(235, "2.7.0 Authentication successful")
}

func (s *session) handleMAIL(arg string) {
	if s.mode == modeSubmission && s.authed == nil {
		s.reply(530, "5.7.0 Authentication required")
		return
	}
	addr := extractAddr(arg, "FROM:")
	if addr == "" && !strings.Contains(strings.ToUpper(arg), "FROM:<>") {
		s.reply(501, "5.5.4 Syntax: MAIL FROM:<address>")
		return
	}
	s.reset()
	s.mailFrom = addr
	s.reply(250, "2.1.0 Sender OK")
}

func (s *session) handleRCPT(arg string) {
	if s.mailFrom == "" && len(s.rcpts) == 0 {
		s.reply(503, "5.5.1 Need MAIL before RCPT")
		return
	}
	addr := extractAddr(arg, "TO:")
	if addr == "" {
		s.reply(501, "5.5.4 Syntax: RCPT TO:<address>")
		return
	}
	if s.mode == modeInbound {
		if _, _, ok := s.srv.st.ResolveRecipient(addr); !ok {
			s.reply(550, "5.7.1 Relay access denied / no such user")
			return
		}
		if s.srv.cfg.GreylistMinutes > 0 && s.authed == nil {
			triplet := s.remoteIP + "|" + s.mailFrom + "|" + addr
			delay := time.Duration(s.srv.cfg.GreylistMinutes) * time.Minute
			if !s.srv.st.Greylist(triplet, delay) {
				s.reply(451, "4.7.1 Greylisted, please retry shortly")
				return
			}
		}
	}
	s.rcpts = append(s.rcpts, addr)
	s.reply(250, "2.1.5 Recipient OK")
}

func (s *session) handleDATA() {
	if len(s.rcpts) == 0 {
		s.reply(503, "5.5.1 Need RCPT before DATA")
		return
	}
	s.reply(354, "Start mail input; end with <CRLF>.<CRLF>")
	raw, err := s.readData()
	if err != nil {
		s.reply(554, "5.3.0 Error reading message data")
		return
	}
	if int64(len(raw)) > s.srv.cfg.MaxMessageSize {
		s.reply(552, "5.3.4 Message exceeds maximum size")
		return
	}
	if s.mode == modeSubmission {
		s.processSubmission(raw)
	} else {
		s.processInbound(raw)
	}
}

func (s *session) readData() ([]byte, error) {
	var b strings.Builder
	for {
		line, err := s.r.ReadString('\n')
		if err != nil {
			return nil, err
		}
		trimmed := strings.TrimRight(line, "\r\n")
		if trimmed == "." {
			break
		}
		if strings.HasPrefix(trimmed, ".") { // dot-unstuffing
			trimmed = trimmed[1:]
		}
		b.WriteString(trimmed)
		b.WriteString("\r\n")
		if int64(b.Len()) > s.srv.cfg.MaxMessageSize+4096 {
			return nil, fmt.Errorf("message too large")
		}
	}
	return []byte(b.String()), nil
}

// extractAddr pulls the <addr> out of "FROM:<a@b>" / "TO:<a@b>" style args.
func extractAddr(arg, prefix string) string {
	up := strings.ToUpper(arg)
	i := strings.Index(up, prefix)
	if i < 0 {
		return ""
	}
	rest := strings.TrimSpace(arg[i+len(prefix):])
	if lt := strings.IndexByte(rest, '<'); lt >= 0 {
		if gt := strings.IndexByte(rest, '>'); gt > lt {
			return strings.TrimSpace(rest[lt+1 : gt])
		}
	}
	// bare address form
	if sp := strings.IndexByte(rest, ' '); sp >= 0 {
		rest = rest[:sp]
	}
	return strings.TrimSpace(rest)
}

// processSubmission signs an authenticated user's message with DKIM and either
// delivers it locally or queues it for outbound delivery.
func (s *session) processSubmission(raw []byte) {
	received := mailmsg.BuildReceived(orHost(s.helo), s.remoteIP, s.srv.cfg.Hostname,
		tlsProto(s.tlsActive)+" (submission)", s.authed.Address, time.Now())
	msg := append([]byte(received), raw...)

	domain := domainOf(s.authed.Address)
	signed := msg
	if key, err := s.srv.st.GetDKIMByDomainName(domain); err == nil {
		if out, err := dkim.Sign(key.PrivateKey, domain, key.Selector, msg); err == nil {
			signed = out
		} else {
			s.srv.log.Warn("dkim sign failed", "domain", domain, "err", err)
		}
	}

	var queued, delivered int
	for _, rcpt := range s.rcpts {
		if locals, externals, ok := s.srv.st.ResolveRecipient(rcpt); ok && len(locals) > 0 {
			for _, l := range locals {
				if err := s.srv.st.DeliverLocal(l, signed, "", "INBOX"); err == nil {
					delivered++
				}
			}
			for _, ext := range externals {
				_ = s.srv.st.Enqueue(s.authed.Address, ext, signed, true)
				queued++
			}
		} else {
			_ = s.srv.st.Enqueue(s.authed.Address, rcpt, signed, true)
			queued++
		}
	}
	s.srv.log.Info("message submitted", "from", s.authed.Address, "delivered", delivered, "queued", queued)
	s.reply(250, "2.0.0 Message accepted for delivery")
	s.reset()
}

// processInbound authenticates the message (SPF/DKIM/DMARC), scores it for spam
// and delivers it into local mailboxes (INBOX or Junk).
func (s *session) processInbound(raw []byte) {
	ip := net.ParseIP(s.remoteIP)
	fromDomain := domainOf(s.mailFrom)

	spfResult, spfReason := spf.Check(ip, fromDomain)
	dkimErr := dkim.Verify(raw)
	dkimValid := dkimErr == nil
	hasPTR := false
	if names, err := net.LookupAddr(s.remoteIP); err == nil && len(names) > 0 {
		hasPTR = true
	}

	hdrDomain := headerFromDomain(raw)
	dm := dmarc.Evaluate(hdrDomain, spfResult == spf.Pass, fromDomain, dkimValid, dkimDomainOf(raw))

	verdict := spam.Score(spam.Signals{
		SPFPass:    spfResult == spf.Pass,
		SPFNone:    spfResult == spf.None,
		DKIMValid:  dkimValid,
		DMARCAlign: dm.Aligned,
		HasPTR:     hasPTR,
		Body:       raw,
	}, s.srv.cfg.SpamThreshold)

	ar := fmt.Sprintf("Authentication-Results: %s;\r\n\tspf=%s smtp.mailfrom=%s;\r\n\tdkim=%s;\r\n\tdmarc=%s\r\n",
		s.srv.cfg.Hostname, spfResult, fromDomain, dkimResultStr(dkimValid), dm.Disposition())
	received := mailmsg.BuildReceived(orHost(s.helo), s.remoteIP, s.srv.cfg.Hostname, tlsProto(s.tlsActive), strings.Join(s.rcpts, ","), time.Now())
	final := append([]byte(received+ar), raw...)

	folder := "INBOX"
	if verdict.IsSpam || dm.Disposition() == dmarc.Quarantine {
		folder = "Junk"
	}
	if dm.Disposition() == dmarc.Reject {
		s.srv.log.Warn("dmarc reject", "from", s.mailFrom, "domain", hdrDomain)
		s.reply(550, "5.7.1 Rejected by DMARC policy")
		return
	}

	delivered := 0
	for _, rcpt := range s.rcpts {
		locals, _, _ := s.srv.st.ResolveRecipient(rcpt)
		for _, l := range locals {
			if err := s.srv.st.DeliverLocal(l, final, "", folder); err == nil {
				delivered++
			}
		}
	}
	s.srv.log.Info("inbound delivered", "from", s.mailFrom, "to", strings.Join(s.rcpts, ","),
		"spf", spfResult, "spf_reason", spfReason, "dkim", dkimValid, "spam_score", verdict.Score, "folder", folder)
	s.reply(250, "2.0.0 OK: message accepted")
	s.reset()
}

func orHost(h string) string {
	if h == "" {
		return "unknown"
	}
	return h
}

func tlsProto(active bool) string {
	if active {
		return "ESMTPS"
	}
	return "ESMTP"
}

func domainOf(addr string) string {
	if i := strings.LastIndex(addr, "@"); i >= 0 {
		return strings.ToLower(addr[i+1:])
	}
	return ""
}

func dkimResultStr(valid bool) string {
	if valid {
		return "pass"
	}
	return "fail"
}

func headerFromDomain(raw []byte) string {
	sum := mailmsg.Summarize(raw)
	return domainOf(strings.Trim(addrFromHeader(sum.From), "<>"))
}

// addrFromHeader extracts the bare address from a "Name <a@b>" header value.
func addrFromHeader(v string) string {
	if lt := strings.IndexByte(v, '<'); lt >= 0 {
		if gt := strings.IndexByte(v, '>'); gt > lt {
			return v[lt+1 : gt]
		}
	}
	return strings.TrimSpace(v)
}

func dkimDomainOf(raw []byte) string {
	header, _ := mailmsg.SplitHeaderBody(raw)
	for _, line := range strings.Split(strings.ReplaceAll(string(header), "\r\n", "\n"), "\n") {
		if strings.HasPrefix(strings.ToLower(line), "dkim-signature") {
			for _, part := range strings.Split(line, ";") {
				k, v, ok := strings.Cut(strings.TrimSpace(part), "=")
				if ok && strings.TrimSpace(k) == "d" {
					return strings.TrimSpace(v)
				}
			}
		}
	}
	return ""
}

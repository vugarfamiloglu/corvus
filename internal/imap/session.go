package imap

import (
	"bufio"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"time"

	"github.com/vugarfamiloglu/corvus/internal/auth"
	"github.com/vugarfamiloglu/corvus/internal/store"
)

type state int

const (
	stateNotAuth state = iota
	stateAuth
	stateSelected
)

type session struct {
	srv       *Server
	conn      net.Conn
	r         *bufio.Reader
	tlsActive bool
	state     state
	mb        *store.Mailbox
	folder    *store.Folder
	readonly  bool
}

func (s *session) run() {
	defer s.conn.Close()
	s.r = bufio.NewReaderSize(s.conn, 1<<20)
	s.writeln("* OK [CAPABILITY " + s.capability() + "] Corvus IMAP ready")
	for {
		_ = s.conn.SetReadDeadline(time.Now().Add(30 * time.Minute))
		line, err := s.readLine()
		if err != nil {
			return
		}
		tag, rest, ok := strings.Cut(line, " ")
		if !ok {
			s.writeln("* BAD missing command")
			continue
		}
		cmd, args, _ := strings.Cut(rest, " ")
		cmd = strings.ToUpper(cmd)
		if cmd == "LOGOUT" {
			s.writeln("* BYE Corvus logging out")
			s.tagged(tag, "OK", "LOGOUT completed")
			return
		}
		s.dispatch(tag, cmd, args)
	}
}

func (s *session) dispatch(tag, cmd, args string) {
	switch cmd {
	case "CAPABILITY":
		s.untagged("CAPABILITY " + s.capability())
		s.tagged(tag, "OK", "CAPABILITY completed")
	case "NOOP", "CHECK":
		s.tagged(tag, "OK", cmd+" completed")
	case "STARTTLS":
		s.doSTARTTLS(tag)
	case "LOGIN":
		s.doLOGIN(tag, args)
	case "AUTHENTICATE":
		s.doAUTHENTICATE(tag, args)
	case "LIST", "LSUB":
		s.doLIST(tag, args)
	case "SELECT", "EXAMINE":
		s.doSELECT(tag, args, cmd == "EXAMINE")
	case "STATUS":
		s.doSTATUS(tag, args)
	case "CREATE":
		s.requireAuth(tag, func() { s.doCREATE(tag, args) })
	case "DELETE":
		s.requireAuth(tag, func() { s.doDELETE(tag, args) })
	case "RENAME":
		s.requireAuth(tag, func() { s.doRENAME(tag, args) })
	case "SUBSCRIBE", "UNSUBSCRIBE":
		s.tagged(tag, "OK", cmd+" completed")
	case "APPEND":
		s.requireAuth(tag, func() { s.doAPPEND(tag, args) })
	case "FETCH":
		s.doFETCH(tag, args, false)
	case "STORE":
		s.doSTORE(tag, args, false)
	case "SEARCH":
		s.doSEARCH(tag, args, false)
	case "COPY":
		s.doCOPY(tag, args, false)
	case "EXPUNGE":
		s.doEXPUNGE(tag)
	case "CLOSE":
		s.doCLOSE(tag)
	case "IDLE":
		s.doIDLE(tag)
	case "UID":
		s.doUID(tag, args)
	default:
		s.tagged(tag, "BAD", "Unknown command "+cmd)
	}
}

func (s *session) capability() string {
	caps := "IMAP4rev1 UIDPLUS IDLE LITERAL+"
	if !s.tlsActive {
		caps += " STARTTLS"
	}
	caps += " AUTH=PLAIN"
	return caps
}

func (s *session) readLine() (string, error) {
	line, err := s.r.ReadString('\n')
	if err != nil {
		return "", err
	}
	return strings.TrimRight(line, "\r\n"), nil
}

func (s *session) writeln(format string, a ...any) {
	fmt.Fprintf(s.conn, format+"\r\n", a...)
}

func (s *session) untagged(format string, a ...any) {
	fmt.Fprintf(s.conn, "* "+format+"\r\n", a...)
}

func (s *session) tagged(tag, status, msg string) {
	fmt.Fprintf(s.conn, "%s %s %s\r\n", tag, status, msg)
}

func (s *session) requireAuth(tag string, fn func()) {
	if s.state == stateNotAuth {
		s.tagged(tag, "NO", "Not authenticated")
		return
	}
	fn()
}

func (s *session) requireSelected(tag string) bool {
	if s.state != stateSelected {
		s.tagged(tag, "NO", "No mailbox selected")
		return false
	}
	return true
}

func (s *session) doSTARTTLS(tag string) {
	if s.tlsActive {
		s.tagged(tag, "NO", "TLS already active")
		return
	}
	s.tagged(tag, "OK", "Begin TLS negotiation now")
	tlsConn := tls.Server(s.conn, s.srv.tls)
	if err := tlsConn.Handshake(); err != nil {
		return
	}
	s.conn = tlsConn
	s.r = bufio.NewReaderSize(s.conn, 1<<20)
	s.tlsActive = true
}

func (s *session) doLOGIN(tag, args string) {
	parts := tokenize(args)
	if len(parts) != 2 {
		s.tagged(tag, "BAD", "LOGIN expects username and password")
		return
	}
	mb, ok := s.srv.st.Authenticate(parts[0], parts[1])
	if !ok {
		s.srv.log.Warn("imap login failed", "user", parts[0])
		s.tagged(tag, "NO", "[AUTHENTICATIONFAILED] Invalid credentials")
		return
	}
	s.mb = mb
	s.state = stateAuth
	s.srv.log.Info("imap login ok", "user", parts[0])
	s.tagged(tag, "OK", "LOGIN completed")
}

func (s *session) doAUTHENTICATE(tag, args string) {
	if !strings.EqualFold(strings.TrimSpace(args), "PLAIN") {
		s.tagged(tag, "NO", "Unsupported SASL mechanism")
		return
	}
	s.writeln("+ ")
	token, err := s.readLine()
	if err != nil {
		return
	}
	login, pass, err := auth.DecodePlain(token)
	if err != nil {
		s.tagged(tag, "BAD", "Invalid SASL token")
		return
	}
	mb, ok := s.srv.st.Authenticate(login, pass)
	if !ok {
		s.tagged(tag, "NO", "[AUTHENTICATIONFAILED] Invalid credentials")
		return
	}
	s.mb = mb
	s.state = stateAuth
	s.tagged(tag, "OK", "AUTHENTICATE completed")
}

func (s *session) doLIST(tag, args string) {
	if s.state == stateNotAuth {
		s.tagged(tag, "NO", "Not authenticated")
		return
	}
	folders, _ := s.srv.st.ListFolders(s.mb.ID)
	for _, f := range folders {
		attr := ""
		switch f.Name {
		case "Sent":
			attr = `\Sent `
		case "Drafts":
			attr = `\Drafts `
		case "Trash":
			attr = `\Trash `
		case "Junk":
			attr = `\Junk `
		}
		s.untagged(`LIST (%s) "/" "%s"`, strings.TrimSpace(attr), f.Name)
	}
	s.tagged(tag, "OK", "LIST completed")
}

func (s *session) doSELECT(tag, args string, examine bool) {
	if s.state == stateNotAuth {
		s.tagged(tag, "NO", "Not authenticated")
		return
	}
	name := unquote(strings.TrimSpace(args))
	f, err := s.srv.st.GetFolder(s.mb.ID, name)
	if err != nil {
		s.tagged(tag, "NO", "Mailbox does not exist")
		return
	}
	total, unseen, _ := s.srv.st.FolderCounts(f.ID)
	s.untagged("%d EXISTS", total)
	s.untagged("0 RECENT")
	s.untagged(`FLAGS (\Answered \Flagged \Deleted \Seen \Draft)`)
	s.untagged(`OK [PERMANENTFLAGS (\Answered \Flagged \Deleted \Seen \Draft)] Limited`)
	s.untagged("OK [UIDVALIDITY %d] UIDs valid", f.UIDValidity)
	s.untagged("OK [UIDNEXT %d] Predicted next UID", f.UIDNext)
	if unseen > 0 {
		s.untagged("OK [UNSEEN %d] First unseen", firstUnseenSeq(s.srv.st, f.ID))
	}
	s.folder = f
	s.state = stateSelected
	s.readonly = examine
	mode := "READ-WRITE"
	if examine {
		mode = "READ-ONLY"
	}
	s.tagged(tag, "OK", "["+mode+"] "+map[bool]string{true: "EXAMINE", false: "SELECT"}[examine]+" completed")
}

func (s *session) doSTATUS(tag, args string) {
	if s.state == stateNotAuth {
		s.tagged(tag, "NO", "Not authenticated")
		return
	}
	name, items, _ := strings.Cut(args, " ")
	f, err := s.srv.st.GetFolder(s.mb.ID, unquote(name))
	if err != nil {
		s.tagged(tag, "NO", "Mailbox does not exist")
		return
	}
	total, unseen, _ := s.srv.st.FolderCounts(f.ID)
	items = strings.Trim(items, "()")
	var out []string
	for _, it := range strings.Fields(items) {
		switch strings.ToUpper(it) {
		case "MESSAGES":
			out = append(out, fmt.Sprintf("MESSAGES %d", total))
		case "UNSEEN":
			out = append(out, fmt.Sprintf("UNSEEN %d", unseen))
		case "UIDNEXT":
			out = append(out, fmt.Sprintf("UIDNEXT %d", f.UIDNext))
		case "UIDVALIDITY":
			out = append(out, fmt.Sprintf("UIDVALIDITY %d", f.UIDValidity))
		case "RECENT":
			out = append(out, "RECENT 0")
		}
	}
	s.untagged(`STATUS "%s" (%s)`, f.Name, strings.Join(out, " "))
	s.tagged(tag, "OK", "STATUS completed")
}

func (s *session) doCREATE(tag, args string) {
	name := unquote(strings.TrimSpace(args))
	if err := s.srv.st.CreateFolder(s.mb.ID, name); err != nil {
		s.tagged(tag, "NO", "CREATE failed")
		return
	}
	s.tagged(tag, "OK", "CREATE completed")
}

func (s *session) doDELETE(tag, args string) {
	name := unquote(strings.TrimSpace(args))
	_ = s.srv.st.DeleteFolder(s.mb.ID, name)
	s.tagged(tag, "OK", "DELETE completed")
}

func (s *session) doRENAME(tag, args string) {
	parts := tokenize(args)
	if len(parts) != 2 {
		s.tagged(tag, "BAD", "RENAME expects two names")
		return
	}
	if _, err := s.srv.st.DB().Exec(`UPDATE folders SET name=? WHERE mailbox_id=? AND name=?`, parts[1], s.mb.ID, parts[0]); err != nil {
		s.tagged(tag, "NO", "RENAME failed")
		return
	}
	s.tagged(tag, "OK", "RENAME completed")
}

func (s *session) doAPPEND(tag, args string) {
	// APPEND <folder> [(flags)] ["date"] {size}
	rest := strings.TrimSpace(args)
	folderName := nextToken(&rest)
	flags := ""
	if strings.HasPrefix(strings.TrimSpace(rest), "(") {
		seg := rest[strings.IndexByte(rest, '(')+1:]
		end := strings.IndexByte(seg, ')')
		if end >= 0 {
			flags = seg[:end]
			rest = strings.TrimSpace(seg[end+1:])
		}
	}
	lb := strings.LastIndex(rest, "{")
	if lb < 0 || !strings.HasSuffix(strings.TrimSpace(rest), "}") {
		s.tagged(tag, "BAD", "APPEND expects a literal")
		return
	}
	sizeStr := strings.TrimRight(rest[lb+1:], "}")
	plus := strings.HasSuffix(sizeStr, "+")
	sizeStr = strings.TrimSuffix(sizeStr, "+")
	size, err := strconv.Atoi(strings.TrimSpace(sizeStr))
	if err != nil {
		s.tagged(tag, "BAD", "Invalid literal size")
		return
	}
	if !plus {
		s.writeln("+ Ready for literal data")
	}
	data, err := s.readLiteral(size)
	if err != nil {
		s.tagged(tag, "BAD", "Error reading literal")
		return
	}
	_, _ = s.readLine() // trailing CRLF after literal
	f, err := s.srv.st.GetFolder(s.mb.ID, unquote(folderName))
	if err != nil {
		s.tagged(tag, "NO", "[TRYCREATE] Mailbox does not exist")
		return
	}
	if err := s.srv.st.DeliverLocal(s.mb.Address, data, normalizeFlags(flags), f.Name); err != nil {
		s.tagged(tag, "NO", "APPEND failed: "+err.Error())
		return
	}
	s.tagged(tag, "OK", "APPEND completed")
}

func (s *session) readLiteral(n int) ([]byte, error) {
	buf := make([]byte, n)
	_, err := io.ReadFull(s.r, buf)
	return buf, err
}

func (s *session) doEXPUNGE(tag string) {
	if !s.requireSelected(tag) {
		return
	}
	uids, _ := s.srv.st.ExpungeDeleted(s.folder.ID)
	// Report by descending sequence after deletions per RFC; simplified here.
	for range uids {
		s.untagged("1 EXPUNGE")
	}
	s.tagged(tag, "OK", "EXPUNGE completed")
}

func (s *session) doCLOSE(tag string) {
	if s.state != stateSelected {
		s.tagged(tag, "NO", "No mailbox selected")
		return
	}
	if !s.readonly {
		_, _ = s.srv.st.ExpungeDeleted(s.folder.ID)
	}
	s.folder = nil
	s.state = stateAuth
	s.tagged(tag, "OK", "CLOSE completed")
}

func (s *session) doIDLE(tag string) {
	if s.state != stateSelected {
		s.tagged(tag, "NO", "No mailbox selected")
		return
	}
	s.writeln("+ idling")
	for {
		line, err := s.readLine()
		if err != nil {
			return
		}
		if strings.EqualFold(strings.TrimSpace(line), "DONE") {
			s.tagged(tag, "OK", "IDLE terminated")
			return
		}
	}
}

func (s *session) doUID(tag, args string) {
	sub, rest, _ := strings.Cut(args, " ")
	switch strings.ToUpper(sub) {
	case "FETCH":
		s.doFETCH(tag, rest, true)
	case "STORE":
		s.doSTORE(tag, rest, true)
	case "SEARCH":
		s.doSEARCH(tag, rest, true)
	case "COPY":
		s.doCOPY(tag, rest, true)
	default:
		s.tagged(tag, "BAD", "Unknown UID command")
	}
}

// --- small parsing helpers -------------------------------------------------

func tokenize(s string) []string {
	var out []string
	rest := strings.TrimSpace(s)
	for rest != "" {
		out = append(out, nextToken(&rest))
	}
	return out
}

// nextToken pops the next atom or quoted string from *s.
func nextToken(s *string) string {
	str := strings.TrimSpace(*s)
	if str == "" {
		*s = ""
		return ""
	}
	if str[0] == '"' {
		end := strings.IndexByte(str[1:], '"')
		if end >= 0 {
			tok := str[1 : 1+end]
			*s = strings.TrimSpace(str[end+2:])
			return tok
		}
	}
	sp := strings.IndexByte(str, ' ')
	if sp < 0 {
		*s = ""
		return str
	}
	tok := str[:sp]
	*s = strings.TrimSpace(str[sp+1:])
	return tok
}

func unquote(s string) string { return strings.Trim(strings.TrimSpace(s), `"`) }

func firstUnseenSeq(st *store.Store, folderID int64) int {
	msgs, _ := st.ListMessages(folderID)
	for i, m := range msgs {
		if !strings.Contains(m.Flags, `\Seen`) {
			return i + 1
		}
	}
	return 1
}

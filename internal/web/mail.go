package web

import (
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/vugarfamiloglu/corvus/internal/mailmsg"
	"github.com/vugarfamiloglu/corvus/internal/store"
)

type mailRow struct {
	ID      int64
	Subject string
	From    string
	Date    string
	Seen    bool
}

func (s *Server) mail(w http.ResponseWriter, r *http.Request, mb *store.Mailbox) {
	folderName := r.URL.Query().Get("folder")
	if folderName == "" {
		folderName = "INBOX"
	}
	folders, _ := s.st.ListFolders(mb.ID)
	f, err := s.st.GetFolder(mb.ID, folderName)
	if err != nil {
		http.Error(w, "no such folder", http.StatusNotFound)
		return
	}
	msgs, _ := s.st.ListMessages(f.ID)
	rows := make([]mailRow, 0, len(msgs))
	for i := len(msgs) - 1; i >= 0; i-- { // newest first
		m := msgs[i]
		rows = append(rows, mailRow{
			ID: m.ID, Subject: orDash(m.Subject), From: m.From,
			Date: m.InternalDate.Format("2006-01-02 15:04"),
			Seen: strings.Contains(m.Flags, `\Seen`),
		})
	}
	pd := s.base(mb, "Mail · "+folderName, "mail")
	pd.Data = map[string]any{"Folders": folders, "Folder": folderName, "Rows": rows}
	s.render(w, "mail", pd)
}

func (s *Server) mailView(w http.ResponseWriter, r *http.Request, mb *store.Mailbox) {
	id, _ := strconv.ParseInt(r.URL.Query().Get("id"), 10, 64)
	m, err := s.st.GetMessage(id)
	if err != nil {
		http.Error(w, "message not found", http.StatusNotFound)
		return
	}
	if !s.ownsMessage(mb, m) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	raw, _ := s.st.MessageBytes(m)
	_, body := mailmsg.SplitHeaderBody(raw)
	env := mailmsg.ParseEnvelope(raw)
	if !strings.Contains(m.Flags, `\Seen`) {
		_ = s.st.SetFlags(m.ID, strings.TrimSpace(m.Flags+` \Seen`))
	}
	pd := s.base(mb, orDash(m.Subject), "mail")
	pd.Data = map[string]any{
		"Msg":  m,
		"From": m.From,
		"To":   m.To,
		"Date": env.Date,
		"Body": string(body),
	}
	s.render(w, "view", pd)
}

func (s *Server) compose(w http.ResponseWriter, r *http.Request, mb *store.Mailbox) {
	pd := s.base(mb, "Compose", "mail")
	pd.Data = map[string]any{
		"To":      r.URL.Query().Get("to"),
		"Subject": r.URL.Query().Get("subject"),
	}
	s.render(w, "compose", pd)
}

func (s *Server) send(w http.ResponseWriter, r *http.Request, mb *store.Mailbox) {
	to := strings.TrimSpace(r.FormValue("to"))
	subject := r.FormValue("subject")
	body := r.FormValue("body")
	if to == "" {
		redirect(w, r, "/mail/compose?err=recipient+required")
		return
	}
	recipients := splitRecipients(to)
	raw := buildMessage(mb.Address, recipients, subject, body, s.cfg.Hostname)
	if err := s.st.Submit(mb.Address, recipients, raw); err != nil {
		redirect(w, r, "/mail/compose?err="+err.Error())
		return
	}
	s.log.For("web").Info("webmail sent", "from", mb.Address, "to", to)
	redirect(w, r, "/mail?folder=Sent")
}

func (s *Server) ownsMessage(mb *store.Mailbox, m *store.Message) bool {
	folders, _ := s.st.ListFolders(mb.ID)
	for _, f := range folders {
		if f.ID == m.FolderID {
			return true
		}
	}
	return false
}

func buildMessage(from string, to []string, subject, body, host string) []byte {
	now := time.Now().UTC().Format(time.RFC1123Z)
	msgID := fmt.Sprintf("<%d.%s@%s>", time.Now().UnixNano(), randToken(), host)
	var b strings.Builder
	fmt.Fprintf(&b, "From: <%s>\r\n", from)
	fmt.Fprintf(&b, "To: %s\r\n", strings.Join(to, ", "))
	fmt.Fprintf(&b, "Subject: %s\r\n", subject)
	fmt.Fprintf(&b, "Date: %s\r\n", now)
	fmt.Fprintf(&b, "Message-ID: %s\r\n", msgID)
	b.WriteString("MIME-Version: 1.0\r\n")
	b.WriteString("Content-Type: text/plain; charset=utf-8\r\n")
	b.WriteString("\r\n")
	b.WriteString(strings.ReplaceAll(body, "\n", "\r\n"))
	if !strings.HasSuffix(b.String(), "\r\n") {
		b.WriteString("\r\n")
	}
	return []byte(b.String())
}

func splitRecipients(s string) []string {
	var out []string
	for _, p := range strings.FieldsFunc(s, func(r rune) bool { return r == ',' || r == ';' || r == ' ' }) {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}

func orDash(s string) string {
	if strings.TrimSpace(s) == "" {
		return "(no subject)"
	}
	return s
}

func randToken() string {
	return strconv.FormatInt(time.Now().UnixNano()%1000000, 36)
}

// Package web serves the Corvus admin panel (domains, mailboxes, aliases,
// queue, DKIM/DNS wizard, live logs) and a minimal webmail client, rendered
// server-side with html/template and embedded assets — no build step.
package web

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"embed"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"html/template"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/vugarfamiloglu/corvus/internal/config"
	"github.com/vugarfamiloglu/corvus/internal/dkim"
	"github.com/vugarfamiloglu/corvus/internal/logx"
	"github.com/vugarfamiloglu/corvus/internal/store"
)

//go:embed templates/*.html static/*
var assets embed.FS

const cookieName = "corvus_session"

// Server is the HTTP server for the admin panel and webmail.
type Server struct {
	cfg     *config.Config
	st      *store.Store
	log     *logx.Logger
	tmpl    map[string]*template.Template
	hmacKey []byte
}

// New parses templates and constructs the web server.
func New(cfg *config.Config, st *store.Store, lg *logx.Logger) (*Server, error) {
	pages := []string{"login", "dashboard", "domains", "mailboxes", "aliases", "queue", "dns", "logs", "mail", "view", "compose"}
	tmpl := map[string]*template.Template{}
	funcs := template.FuncMap{
		"bytes": humanBytes,
		"since": func(t time.Time) string { return t.Format("2006-01-02 15:04") },
	}
	for _, p := range pages {
		t, err := template.New("base.html").Funcs(funcs).ParseFS(assets, "templates/base.html", "templates/"+p+".html")
		if err != nil {
			return nil, fmt.Errorf("parse template %s: %w", p, err)
		}
		tmpl[p] = t
	}
	return &Server{cfg: cfg, st: st, log: lg, tmpl: tmpl, hmacKey: st.HMACKey()}, nil
}

type pageData struct {
	Title   string
	Active  string
	User    *store.Mailbox
	IsAdmin bool
	Msg     string
	Err     string
	Data    any
}

// Routes returns the configured HTTP handler.
func (s *Server) Routes() http.Handler {
	mux := http.NewServeMux()
	static, _ := assets.Open("static") // ensure embed retained
	_ = static
	mux.Handle("GET /static/", http.FileServerFS(assets))

	mux.HandleFunc("GET /login", s.getLogin)
	mux.HandleFunc("POST /login", s.postLogin)
	mux.HandleFunc("POST /logout", s.postLogout)

	mux.HandleFunc("GET /{$}", s.auth(s.dashboard))
	mux.HandleFunc("GET /domains", s.admin(s.domains))
	mux.HandleFunc("POST /domains", s.admin(s.addDomain))
	mux.HandleFunc("POST /domains/delete", s.admin(s.deleteDomain))
	mux.HandleFunc("GET /mailboxes", s.admin(s.mailboxes))
	mux.HandleFunc("POST /mailboxes", s.admin(s.addMailbox))
	mux.HandleFunc("POST /mailboxes/delete", s.admin(s.deleteMailbox))
	mux.HandleFunc("GET /aliases", s.admin(s.aliases))
	mux.HandleFunc("POST /aliases", s.admin(s.addAlias))
	mux.HandleFunc("POST /aliases/delete", s.admin(s.deleteAlias))
	mux.HandleFunc("GET /queue", s.admin(s.queue))
	mux.HandleFunc("POST /queue/retry", s.admin(s.retryQueue))
	mux.HandleFunc("GET /dns", s.admin(s.dns))
	mux.HandleFunc("GET /logs", s.admin(s.logs))
	mux.HandleFunc("GET /logs.json", s.admin(s.logsJSON))

	mux.HandleFunc("GET /mail", s.auth(s.mail))
	mux.HandleFunc("GET /mail/view", s.auth(s.mailView))
	mux.HandleFunc("GET /mail/compose", s.auth(s.compose))
	mux.HandleFunc("POST /mail/send", s.auth(s.send))
	return mux
}

// ListenAndServe runs the HTTP server until the context is cancelled.
func (s *Server) ListenAndServe(ctx context.Context) error {
	srv := &http.Server{Addr: s.cfg.WebAddr, Handler: s.Routes()}
	go func() { <-ctx.Done(); _ = srv.Close() }()
	s.log.For("web").Info("web listening", "addr", s.cfg.WebAddr)
	if err := srv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
		return err
	}
	return nil
}

// --- sessions --------------------------------------------------------------

func (s *Server) sign(address string) string {
	mac := hmac.New(sha256.New, s.hmacKey)
	mac.Write([]byte(address))
	return base64.URLEncoding.EncodeToString([]byte(address)) + "." + hex.EncodeToString(mac.Sum(nil))
}

func (s *Server) verify(token string) (string, bool) {
	b64, sig, ok := strings.Cut(token, ".")
	if !ok {
		return "", false
	}
	raw, err := base64.URLEncoding.DecodeString(b64)
	if err != nil {
		return "", false
	}
	mac := hmac.New(sha256.New, s.hmacKey)
	mac.Write(raw)
	want := hex.EncodeToString(mac.Sum(nil))
	if !hmac.Equal([]byte(sig), []byte(want)) {
		return "", false
	}
	return string(raw), true
}

func (s *Server) currentUser(r *http.Request) (*store.Mailbox, bool) {
	c, err := r.Cookie(cookieName)
	if err != nil {
		return nil, false
	}
	addr, ok := s.verify(c.Value)
	if !ok {
		return nil, false
	}
	mb, err := s.st.GetMailbox(addr)
	if err != nil {
		return nil, false
	}
	return mb, true
}

func (s *Server) auth(h func(http.ResponseWriter, *http.Request, *store.Mailbox)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		mb, ok := s.currentUser(r)
		if !ok {
			http.Redirect(w, r, "/login", http.StatusSeeOther)
			return
		}
		h(w, r, mb)
	}
}

func (s *Server) admin(h func(http.ResponseWriter, *http.Request, *store.Mailbox)) http.HandlerFunc {
	return s.auth(func(w http.ResponseWriter, r *http.Request, mb *store.Mailbox) {
		if !mb.IsAdmin {
			http.Error(w, "admin only", http.StatusForbidden)
			return
		}
		h(w, r, mb)
	})
}

// --- rendering -------------------------------------------------------------

func (s *Server) render(w http.ResponseWriter, page string, pd pageData) {
	t, ok := s.tmpl[page]
	if !ok {
		http.Error(w, "no template "+page, http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	if err := t.Execute(w, pd); err != nil {
		s.log.For("web").Error("render failed", "page", page, "err", err)
	}
}

// --- auth handlers ---------------------------------------------------------

func (s *Server) getLogin(w http.ResponseWriter, r *http.Request) {
	s.render(w, "login", pageData{Title: "Sign in"})
}

func (s *Server) postLogin(w http.ResponseWriter, r *http.Request) {
	addr := strings.TrimSpace(r.FormValue("address"))
	mb, ok := s.st.Authenticate(addr, r.FormValue("password"))
	if !ok {
		s.render(w, "login", pageData{Title: "Sign in", Err: "Invalid credentials"})
		return
	}
	http.SetCookie(w, &http.Cookie{
		Name: cookieName, Value: s.sign(mb.Address), Path: "/",
		HttpOnly: true, SameSite: http.SameSiteLaxMode, Expires: time.Now().Add(12 * time.Hour),
	})
	dst := "/mail"
	if mb.IsAdmin {
		dst = "/"
	}
	http.Redirect(w, r, dst, http.StatusSeeOther)
}

func (s *Server) postLogout(w http.ResponseWriter, r *http.Request) {
	http.SetCookie(w, &http.Cookie{Name: cookieName, Value: "", Path: "/", MaxAge: -1})
	http.Redirect(w, r, "/login", http.StatusSeeOther)
}

func (s *Server) base(mb *store.Mailbox, title, active string) pageData {
	return pageData{Title: title, Active: active, User: mb, IsAdmin: mb.IsAdmin}
}

// --- admin handlers --------------------------------------------------------

func (s *Server) dashboard(w http.ResponseWriter, r *http.Request, mb *store.Mailbox) {
	if !mb.IsAdmin {
		http.Redirect(w, r, "/mail", http.StatusSeeOther)
		return
	}
	st, _ := s.st.Stats()
	pd := s.base(mb, "Dashboard", "dashboard")
	pd.Data = map[string]any{"Stats": st, "Logs": tail(s.log.Recent(), 12)}
	s.render(w, "dashboard", pd)
}

func (s *Server) domains(w http.ResponseWriter, r *http.Request, mb *store.Mailbox) {
	doms, _ := s.st.ListDomains()
	pd := s.base(mb, "Domains", "domains")
	pd.Msg, pd.Err = r.URL.Query().Get("msg"), r.URL.Query().Get("err")
	pd.Data = doms
	s.render(w, "domains", pd)
}

func (s *Server) addDomain(w http.ResponseWriter, r *http.Request, mb *store.Mailbox) {
	if _, err := s.st.CreateDomain(r.FormValue("name")); err != nil {
		redirect(w, r, "/domains?err="+err.Error())
		return
	}
	s.st.Audit(mb.Address, "create_domain", r.FormValue("name"), r.RemoteAddr)
	redirect(w, r, "/domains?msg=Domain+added+with+DKIM+key")
}

func (s *Server) deleteDomain(w http.ResponseWriter, r *http.Request, mb *store.Mailbox) {
	id, _ := strconv.ParseInt(r.FormValue("id"), 10, 64)
	_ = s.st.DeleteDomain(id)
	s.st.Audit(mb.Address, "delete_domain", r.FormValue("id"), r.RemoteAddr)
	redirect(w, r, "/domains?msg=Domain+deleted")
}

func (s *Server) mailboxes(w http.ResponseWriter, r *http.Request, mb *store.Mailbox) {
	boxes, _ := s.st.ListMailboxes(0)
	doms, _ := s.st.ListDomains()
	pd := s.base(mb, "Mailboxes", "mailboxes")
	pd.Msg, pd.Err = r.URL.Query().Get("msg"), r.URL.Query().Get("err")
	pd.Data = map[string]any{"Mailboxes": boxes, "Domains": doms}
	s.render(w, "mailboxes", pd)
}

func (s *Server) addMailbox(w http.ResponseWriter, r *http.Request, mb *store.Mailbox) {
	quota, _ := strconv.ParseInt(r.FormValue("quota_mb"), 10, 64)
	addr := r.FormValue("local") + "@" + r.FormValue("domain")
	if _, err := s.st.CreateMailbox(addr, r.FormValue("password"), quota*1024*1024, r.FormValue("admin") == "on"); err != nil {
		redirect(w, r, "/mailboxes?err="+err.Error())
		return
	}
	s.st.Audit(mb.Address, "create_mailbox", addr, r.RemoteAddr)
	redirect(w, r, "/mailboxes?msg=Mailbox+created")
}

func (s *Server) deleteMailbox(w http.ResponseWriter, r *http.Request, mb *store.Mailbox) {
	id, _ := strconv.ParseInt(r.FormValue("id"), 10, 64)
	_ = s.st.DeleteMailbox(id)
	s.st.Audit(mb.Address, "delete_mailbox", r.FormValue("id"), r.RemoteAddr)
	redirect(w, r, "/mailboxes?msg=Mailbox+deleted")
}

func (s *Server) aliases(w http.ResponseWriter, r *http.Request, mb *store.Mailbox) {
	al, _ := s.st.ListAliases(0)
	doms, _ := s.st.ListDomains()
	pd := s.base(mb, "Aliases", "aliases")
	pd.Msg, pd.Err = r.URL.Query().Get("msg"), r.URL.Query().Get("err")
	pd.Data = map[string]any{"Aliases": al, "Domains": doms}
	s.render(w, "aliases", pd)
}

func (s *Server) addAlias(w http.ResponseWriter, r *http.Request, mb *store.Mailbox) {
	if _, err := s.st.CreateAlias(r.FormValue("source"), r.FormValue("destination"), r.FormValue("catchall") == "on"); err != nil {
		redirect(w, r, "/aliases?err="+err.Error())
		return
	}
	redirect(w, r, "/aliases?msg=Alias+added")
}

func (s *Server) deleteAlias(w http.ResponseWriter, r *http.Request, mb *store.Mailbox) {
	id, _ := strconv.ParseInt(r.FormValue("id"), 10, 64)
	_ = s.st.DeleteAlias(id)
	redirect(w, r, "/aliases?msg=Alias+deleted")
}

func (s *Server) queue(w http.ResponseWriter, r *http.Request, mb *store.Mailbox) {
	items, _ := s.st.ListQueue()
	pd := s.base(mb, "Outbound queue", "queue")
	pd.Data = items
	s.render(w, "queue", pd)
}

func (s *Server) retryQueue(w http.ResponseWriter, r *http.Request, mb *store.Mailbox) {
	id, _ := strconv.ParseInt(r.FormValue("id"), 10, 64)
	_ = s.st.UpdateQueue(id, "queued", 0, time.Now(), "")
	redirect(w, r, "/queue?msg=Requeued")
}

func (s *Server) dns(w http.ResponseWriter, r *http.Request, mb *store.Mailbox) {
	name := r.URL.Query().Get("domain")
	dom, err := s.st.GetDomain(name)
	if err != nil {
		http.Error(w, "domain not found", http.StatusNotFound)
		return
	}
	key, _ := s.st.GetDKIM(dom.ID)
	pd := s.base(mb, "DNS for "+name, "domains")
	pd.Data = map[string]any{"Domain": dom, "Records": s.dnsRecords(dom, key)}
	s.render(w, "dns", pd)
}

func (s *Server) logs(w http.ResponseWriter, r *http.Request, mb *store.Mailbox) {
	pd := s.base(mb, "Logs", "logs")
	s.render(w, "logs", pd)
}

func (s *Server) logsJSON(w http.ResponseWriter, r *http.Request, mb *store.Mailbox) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(tail(s.log.Recent(), 200))
}

// --- helpers ---------------------------------------------------------------

type dnsRecord struct{ Type, Host, Value string }

func (s *Server) dnsRecords(d *store.Domain, key *store.DKIMKey) []dnsRecord {
	recs := []dnsRecord{
		{"MX", d.Name + ".", "10 " + s.cfg.Hostname + "."},
		{"TXT (SPF)", d.Name + ".", `"v=spf1 mx -all"`},
		{"TXT (DMARC)", "_dmarc." + d.Name + ".", `"v=DMARC1; p=quarantine; rua=mailto:postmaster@` + d.Name + `"`},
	}
	if key != nil {
		recs = append(recs, dnsRecord{
			"TXT (DKIM)", key.Selector + "._domainkey." + d.Name + ".",
			`"` + dkim.DNSRecord(key.PublicKey) + `"`,
		})
	}
	recs = append(recs, dnsRecord{"PTR (at your VPS)", "<server-ip>", s.cfg.Hostname + "."})
	return recs
}

func redirect(w http.ResponseWriter, r *http.Request, to string) {
	http.Redirect(w, r, to, http.StatusSeeOther)
}

func humanBytes(n int64) string {
	const unit = 1024
	if n < unit {
		return fmt.Sprintf("%d B", n)
	}
	div, exp := int64(unit), 0
	for x := n / unit; x >= unit; x /= unit {
		div *= unit
		exp++
	}
	return fmt.Sprintf("%.1f %cB", float64(n)/float64(div), "KMGT"[exp])
}

func tail[T any](s []T, n int) []T {
	if len(s) <= n {
		return s
	}
	return s[len(s)-n:]
}

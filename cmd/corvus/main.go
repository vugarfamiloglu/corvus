// Command corvus is a self-hosted mail server: SMTP (inbound + submission),
// IMAP, POP3, an outbound delivery queue and a web admin panel + webmail, all
// in a single binary with the mail protocols implemented from scratch.
package main

import (
	"context"
	"fmt"
	"os"
	"os/signal"
	"syscall"

	"github.com/vugarfamiloglu/corvus/internal/config"
	"github.com/vugarfamiloglu/corvus/internal/delivery"
	"github.com/vugarfamiloglu/corvus/internal/dkim"
	"github.com/vugarfamiloglu/corvus/internal/imap"
	"github.com/vugarfamiloglu/corvus/internal/logx"
	"github.com/vugarfamiloglu/corvus/internal/pop3"
	"github.com/vugarfamiloglu/corvus/internal/smtp"
	"github.com/vugarfamiloglu/corvus/internal/store"
	"github.com/vugarfamiloglu/corvus/internal/tlsx"
	"github.com/vugarfamiloglu/corvus/internal/web"
)

const version = "0.1.0"

func main() {
	cmd := "serve"
	if len(os.Args) > 1 {
		cmd = os.Args[1]
	}
	cfg := config.Load()
	switch cmd {
	case "serve":
		mustRun(serve(cfg))
	case "seed":
		mustRun(seed(cfg))
	case "dkim-gen":
		mustRun(dkimGen(cfg, arg(2)))
	case "passwd":
		mustRun(passwd(cfg, arg(2), arg(3)))
	case "version", "-v", "--version":
		fmt.Println("corvus", version)
	default:
		fmt.Fprintf(os.Stderr, "usage: corvus [serve|seed|dkim-gen <domain>|passwd <addr> <pass>|version]\n")
		os.Exit(2)
	}
}

func arg(i int) string {
	if len(os.Args) > i {
		return os.Args[i]
	}
	return ""
}

func mustRun(err error) {
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
}

func openStore(cfg *config.Config) (*store.Store, error) {
	return store.Open(cfg.DataDir, cfg.DBPath, cfg.MaildirPath)
}

// serve starts every listener and the delivery worker until interrupted.
func serve(cfg *config.Config) error {
	log := logx.New(500)
	st, err := openStore(cfg)
	if err != nil {
		return err
	}
	defer st.Close()

	tlsConf, err := tlsx.Load(cfg.Hostname, cfg.DataDir, cfg.TLSCert, cfg.TLSKey)
	if err != nil {
		return err
	}

	webSrv, err := web.New(cfg, st, log)
	if err != nil {
		return err
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	log.Logger.Info("corvus starting", "version", version, "hostname", cfg.Hostname)
	run := func(name string, fn func(context.Context) error) {
		go func() {
			if err := fn(ctx); err != nil && ctx.Err() == nil {
				log.For(name).Error("server stopped", "err", err)
			}
		}()
	}
	run("smtp", smtp.New(cfg, st, log.For("smtp"), tlsConf).ListenAndServe)
	run("imap", imap.New(cfg, st, log.For("imap"), tlsConf).ListenAndServe)
	run("pop3", pop3.New(cfg, st, log.For("pop3"), tlsConf).ListenAndServe)
	run("delivery", delivery.New(cfg, st, log.For("delivery")).Run)
	run("web", webSrv.ListenAndServe)

	printBanner(cfg)
	<-ctx.Done()
	log.Logger.Info("corvus shutting down")
	return nil
}

func printBanner(cfg *config.Config) {
	fmt.Printf(`
  Corvus mail server %s
  ─────────────────────────────────────────────
  hostname    %s
  SMTP        %s   submission %s / %s (TLS)
  IMAP        %s / %s (TLS)
  POP3        %s / %s (TLS)
  Web/webmail http://localhost%s
  ─────────────────────────────────────────────
  run "corvus seed" first to create the demo domain + accounts.

`, version, cfg.Hostname, cfg.SMTPAddr, cfg.SubmissionAddr, cfg.SubmissionTLSAddr,
		cfg.IMAPAddr, cfg.IMAPTLSAddr, cfg.POP3Addr, cfg.POP3TLSAddr, cfg.WebAddr)
}

// seed creates the demo domain, an admin account and two test mailboxes.
func seed(cfg *config.Config) error {
	st, err := openStore(cfg)
	if err != nil {
		return err
	}
	defer st.Close()

	domain := cfg.PrimaryDomain()
	if _, err := st.GetDomain(domain); err != nil {
		if _, err := st.CreateDomain(domain); err != nil {
			return fmt.Errorf("create domain: %w", err)
		}
		fmt.Println("created domain", domain)
	}
	admin := cfg.AdminEmail
	if _, err := st.GetMailbox(admin); err != nil {
		if _, err := st.CreateMailbox(admin, cfg.AdminPassword, 0, true); err != nil {
			return fmt.Errorf("create admin: %w", err)
		}
		fmt.Printf("created admin %s (password: %s)\n", admin, cfg.AdminPassword)
	}
	for _, u := range []string{"alice@" + domain, "bob@" + domain} {
		if _, err := st.GetMailbox(u); err != nil {
			if _, err := st.CreateMailbox(u, "Corvus2026!", 0, false); err == nil {
				fmt.Printf("created mailbox %s (password: Corvus2026!)\n", u)
			}
		}
	}
	welcome := "From: Corvus <" + admin + ">\r\n" +
		"To: <" + admin + ">\r\n" +
		"Subject: Welcome to Corvus\r\n" +
		"Date: Mon, 01 Jan 2026 09:00:00 +0000\r\n" +
		"Message-ID: <welcome@" + domain + ">\r\n" +
		"MIME-Version: 1.0\r\nContent-Type: text/plain; charset=utf-8\r\n\r\n" +
		"Your Corvus mail server is running.\r\n\r\n" +
		"Sign in to the web panel, add domains and mailboxes, then connect a\r\n" +
		"real IMAP client or use the built-in webmail.\r\n"
	_ = st.DeliverLocal(admin, []byte(welcome), "", "INBOX")
	fmt.Println("seed complete.")
	return nil
}

func dkimGen(cfg *config.Config, domainName string) error {
	if domainName == "" {
		return fmt.Errorf("usage: corvus dkim-gen <domain>")
	}
	st, err := openStore(cfg)
	if err != nil {
		return err
	}
	defer st.Close()
	dom, err := st.GetDomain(domainName)
	if err != nil {
		return fmt.Errorf("domain %q not found (add it first)", domainName)
	}
	key, err := st.EnsureDKIM(dom.ID, dom.DKIMSelector)
	if err != nil {
		return err
	}
	fmt.Printf("DKIM DNS record for %s:\n\n%s._domainkey.%s. TXT \"%s\"\n",
		domainName, key.Selector, domainName, dkim.DNSRecord(key.PublicKey))
	return nil
}

func passwd(cfg *config.Config, address, password string) error {
	if address == "" || password == "" {
		return fmt.Errorf("usage: corvus passwd <address> <password>")
	}
	st, err := openStore(cfg)
	if err != nil {
		return err
	}
	defer st.Close()
	if err := st.SetPassword(address, password); err != nil {
		return err
	}
	fmt.Println("password updated for", address)
	return nil
}

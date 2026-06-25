// Package config loads Corvus runtime configuration from environment
// variables with sensible, non-root-friendly defaults so the server runs
// out of the box on a developer machine and only needs privileged ports
// (25/587/465/143/993/110/995) in production.
package config

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// Config is the fully-resolved server configuration.
type Config struct {
	// Hostname is the server's mail hostname (EHLO name, TLS cert CN,
	// Received headers). Example: mail.example.com.
	Hostname string

	// DataDir holds the SQLite database, Maildir tree and vault key.
	DataDir     string
	DBPath      string
	MaildirPath string

	// Listen addresses. Defaults are unprivileged so the server runs
	// without root; map to the standard ports in production.
	SMTPAddr          string // inbound MTA (prod :25)
	SubmissionAddr    string // STARTTLS submission (prod :587)
	SubmissionTLSAddr string // implicit-TLS submission (prod :465)
	IMAPAddr          string // STARTTLS IMAP (prod :143)
	IMAPTLSAddr       string // implicit-TLS IMAP (prod :993)
	POP3Addr          string // STLS POP3 (prod :110)
	POP3TLSAddr       string // implicit-TLS POP3 (prod :995)
	WebAddr           string // admin panel + webmail

	// TLS certificate/key (PEM). When empty, Corvus generates a
	// self-signed pair into DataDir so TLS works locally.
	TLSCert string
	TLSKey  string

	// Limits and policy.
	MaxMessageSize  int64 // bytes; SMTP SIZE extension
	GreylistMinutes int   // delay before a greylisted triplet is accepted
	SpamThreshold   float64

	// AdminEmail is the bootstrap postmaster account created by `seed`.
	AdminEmail    string
	AdminPassword string
}

func env(key, def string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return def
}

func envInt(key string, def int) int {
	if v := os.Getenv(key); v != "" {
		if n, err := strconv.Atoi(v); err == nil {
			return n
		}
	}
	return def
}

func envInt64(key string, def int64) int64 {
	if v := os.Getenv(key); v != "" {
		if n, err := strconv.ParseInt(v, 10, 64); err == nil {
			return n
		}
	}
	return def
}

func envFloat(key string, def float64) float64 {
	if v := os.Getenv(key); v != "" {
		if n, err := strconv.ParseFloat(v, 64); err == nil {
			return n
		}
	}
	return def
}

// Load resolves configuration from COR_* environment variables.
func Load() *Config {
	dataDir := env("COR_DATA_DIR", "data")
	c := &Config{
		Hostname:          strings.ToLower(env("COR_HOSTNAME", "mail.corvus.local")),
		DataDir:           dataDir,
		DBPath:            filepath.Join(dataDir, "corvus.db"),
		MaildirPath:       filepath.Join(dataDir, "mail"),
		SMTPAddr:          env("COR_SMTP_ADDR", ":2525"),
		SubmissionAddr:    env("COR_SUBMISSION_ADDR", ":5870"),
		SubmissionTLSAddr: env("COR_SUBMISSION_TLS_ADDR", ":4650"),
		IMAPAddr:          env("COR_IMAP_ADDR", ":1430"),
		IMAPTLSAddr:       env("COR_IMAP_TLS_ADDR", ":9930"),
		POP3Addr:          env("COR_POP3_ADDR", ":1100"),
		POP3TLSAddr:       env("COR_POP3_TLS_ADDR", ":9950"),
		WebAddr:           env("COR_WEB_ADDR", ":8025"),
		TLSCert:           env("COR_TLS_CERT", ""),
		TLSKey:            env("COR_TLS_KEY", ""),
		MaxMessageSize:    envInt64("COR_MAX_MESSAGE_SIZE", 26214400), // 25 MiB
		GreylistMinutes:   envInt("COR_GREYLIST_MINUTES", 1),
		SpamThreshold:     envFloat("COR_SPAM_THRESHOLD", 5.0),
		AdminEmail:        env("COR_ADMIN_EMAIL", "postmaster@corvus.local"),
		AdminPassword:     env("COR_ADMIN_PASSWORD", "Corvus2026!"),
	}
	return c
}

// PrimaryDomain returns the domain part of the configured hostname's parent,
// used as a hint when seeding (mail.example.com -> example.com).
func (c *Config) PrimaryDomain() string {
	parts := strings.SplitN(c.Hostname, ".", 2)
	if len(parts) == 2 && strings.Contains(parts[1], ".") {
		return parts[1]
	}
	return c.Hostname
}

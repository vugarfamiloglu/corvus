// Package store is Corvus's persistence layer: a SQLite database for metadata
// (domains, mailboxes, folders, message index, outbound queue, DKIM keys) and
// a Maildir-style tree on disk for raw message bodies.
package store

import (
	"database/sql"
	"fmt"
	"os"
	"time"

	_ "modernc.org/sqlite"
)

// Domain is a mail domain Corvus is authoritative for.
type Domain struct {
	ID           int64
	Name         string
	Active       bool
	DKIMSelector string
	CreatedAt    time.Time
}

// Mailbox is a local user account / mail destination.
type Mailbox struct {
	ID           int64
	DomainID     int64
	LocalPart    string
	Address      string
	PasswordHash string
	QuotaBytes   int64
	UsedBytes    int64
	IsAdmin      bool
	Active       bool
	CreatedAt    time.Time
}

// Alias maps a source address to one destination (real mailbox or external).
type Alias struct {
	ID          int64
	DomainID    int64
	Source      string
	Destination string
	IsCatchall  bool
}

// Folder is an IMAP mailbox folder (INBOX, Sent, ...).
type Folder struct {
	ID          int64
	MailboxID   int64
	Name        string
	UIDValidity int64
	UIDNext     int64
	Subscribed  bool
}

// Message is the metadata index for one stored message; the body lives at Path.
type Message struct {
	ID           int64
	FolderID     int64
	UID          int64
	Path         string
	Size         int64
	InternalDate time.Time
	Flags        string
	Subject      string
	From         string
	To           string
	MessageID    string
}

// QueueItem is one outbound delivery attempt record.
type QueueItem struct {
	ID           int64
	EnvelopeFrom string
	EnvelopeTo   string
	Path         string
	Status       string
	Attempts     int
	LastError    string
	NextRetryAt  time.Time
	DKIMSigned   bool
	CreatedAt    time.Time
}

// DKIMKey is a domain's signing key (private key stored encrypted).
type DKIMKey struct {
	ID         int64
	DomainID   int64
	Selector   string
	Algo       string
	PrivateKey []byte // PEM, decrypted on read
	PublicKey  string // base64 DER (for the DNS TXT record)
	CreatedAt  time.Time
}

// Store wraps the database and the on-disk mail tree.
type Store struct {
	db       *sql.DB
	maildir  string
	vaultKey []byte
	now      func() time.Time
}

// Open initialises the data directory, opens SQLite (WAL, foreign keys),
// applies the schema and loads the vault key.
func Open(dataDir, dbPath, maildir string) (*Store, error) {
	if err := os.MkdirAll(dataDir, 0o755); err != nil {
		return nil, fmt.Errorf("create data dir: %w", err)
	}
	if err := os.MkdirAll(maildir, 0o755); err != nil {
		return nil, fmt.Errorf("create maildir: %w", err)
	}
	dsn := "file:" + dbPath + "?_pragma=busy_timeout(5000)&_pragma=journal_mode(WAL)&_pragma=foreign_keys(ON)"
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, fmt.Errorf("open sqlite: %w", err)
	}
	// WAL allows concurrent readers with a single writer; busy_timeout (set in
	// the DSN) absorbs write contention. A small pool lets one query run while
	// another result set is still being iterated.
	db.SetMaxOpenConns(8)
	if _, err := db.Exec(schemaSQL); err != nil {
		return nil, fmt.Errorf("apply schema: %w", err)
	}
	key, err := loadOrCreateVaultKey(dataDir)
	if err != nil {
		return nil, err
	}
	return &Store{db: db, maildir: maildir, vaultKey: key, now: time.Now}, nil
}

// Close closes the database.
func (s *Store) Close() error { return s.db.Close() }

// DB exposes the raw handle for advanced callers (stats queries).
func (s *Store) DB() *sql.DB { return s.db }

func ts(t time.Time) string { return t.UTC().Format(time.RFC3339Nano) }

func parseTS(v string) time.Time {
	t, err := time.Parse(time.RFC3339Nano, v)
	if err != nil {
		return time.Time{}
	}
	return t
}

// Audit records an administrative action.
func (s *Store) Audit(actor, action, target, ip string) {
	_, _ = s.db.Exec(`INSERT INTO audit_log(actor,action,target,ip,at) VALUES(?,?,?,?,?)`,
		actor, action, target, ip, ts(s.now()))
}

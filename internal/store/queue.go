package store

import (
	"database/sql"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/vugarfamiloglu/corvus/internal/dkim"
)

func (s *Store) queueDir() (string, error) {
	dir := filepath.Join(filepath.Dir(s.maildir), "queue")
	return dir, os.MkdirAll(dir, 0o755)
}

// EnsureDKIM returns the domain's DKIM key, generating and storing one
// (private key encrypted in the vault) on first use.
func (s *Store) EnsureDKIM(domainID int64, selector string) (*DKIMKey, error) {
	if k, err := s.GetDKIM(domainID); err == nil {
		return k, nil
	}
	privPEM, pubB64, err := dkim.GenerateKey()
	if err != nil {
		return nil, err
	}
	enc, err := encryptSecret(s.vaultKey, privPEM)
	if err != nil {
		return nil, err
	}
	_, err = s.db.Exec(`INSERT INTO dkim_keys(domain_id,selector,algo,private_key_enc,public_key,created_at)
		VALUES(?,?,'rsa',?,?,?)`, domainID, selector, enc, pubB64, ts(s.now()))
	if err != nil {
		return nil, fmt.Errorf("store dkim key: %w", err)
	}
	return s.GetDKIM(domainID)
}

// GetDKIM fetches and decrypts a domain's DKIM key.
func (s *Store) GetDKIM(domainID int64) (*DKIMKey, error) {
	row := s.db.QueryRow(`SELECT id,domain_id,selector,algo,private_key_enc,public_key,created_at FROM dkim_keys WHERE domain_id=?`, domainID)
	var k DKIMKey
	var enc, created string
	err := row.Scan(&k.ID, &k.DomainID, &k.Selector, &k.Algo, &enc, &k.PublicKey, &created)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	priv, err := decryptSecret(s.vaultKey, enc)
	if err != nil {
		return nil, fmt.Errorf("decrypt dkim key: %w", err)
	}
	k.PrivateKey = priv
	k.CreatedAt = parseTS(created)
	return &k, nil
}

// GetDKIMByDomainName is a convenience used by the outbound signer.
func (s *Store) GetDKIMByDomainName(name string) (*DKIMKey, error) {
	d, err := s.GetDomain(name)
	if err != nil {
		return nil, err
	}
	return s.GetDKIM(d.ID)
}

// Enqueue persists a raw message for outbound delivery.
func (s *Store) Enqueue(from, to string, raw []byte, dkimSigned bool) error {
	dir, err := s.queueDir()
	if err != nil {
		return err
	}
	name := fmt.Sprintf("%d-%s.eml", s.now().UnixNano(), safeName(to))
	path := filepath.Join(dir, name)
	if err := os.WriteFile(path, raw, 0o644); err != nil {
		return fmt.Errorf("write queue file: %w", err)
	}
	signed := 0
	if dkimSigned {
		signed = 1
	}
	_, err = s.db.Exec(`INSERT INTO queue(envelope_from,envelope_to,path,status,attempts,next_retry_at,dkim_signed,created_at)
		VALUES(?,?,?,'queued',0,?,?,?)`, from, to, path, ts(s.now()), signed, ts(s.now()))
	return err
}

func scanQueue(row interface{ Scan(...any) error }) (*QueueItem, error) {
	var q QueueItem
	var next, created string
	var signed int
	if err := row.Scan(&q.ID, &q.EnvelopeFrom, &q.EnvelopeTo, &q.Path, &q.Status,
		&q.Attempts, &q.LastError, &next, &signed, &created); err != nil {
		return nil, err
	}
	q.NextRetryAt = parseTS(next)
	q.CreatedAt = parseTS(created)
	q.DKIMSigned = signed == 1
	return &q, nil
}

const queueCols = `id,envelope_from,envelope_to,path,status,attempts,last_error,next_retry_at,dkim_signed,created_at`

// NextDueQueue returns due queued/deferred items (up to limit).
func (s *Store) NextDueQueue(limit int) ([]QueueItem, error) {
	rows, err := s.db.Query(`SELECT `+queueCols+` FROM queue
		WHERE status IN ('queued','deferred') AND next_retry_at<=? ORDER BY next_retry_at LIMIT ?`,
		ts(s.now()), limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []QueueItem
	for rows.Next() {
		q, err := scanQueue(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *q)
	}
	return out, rows.Err()
}

// ListQueue returns all queue items (newest first) for the admin panel.
func (s *Store) ListQueue() ([]QueueItem, error) {
	rows, err := s.db.Query(`SELECT ` + queueCols + ` FROM queue ORDER BY id DESC LIMIT 500`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []QueueItem
	for rows.Next() {
		q, err := scanQueue(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *q)
	}
	return out, rows.Err()
}

// QueueBytes reads a queued message body.
func (s *Store) QueueBytes(q *QueueItem) ([]byte, error) { return os.ReadFile(q.Path) }

// UpdateQueue records the outcome of a delivery attempt.
func (s *Store) UpdateQueue(id int64, status string, attempts int, nextRetry time.Time, lastErr string) error {
	_, err := s.db.Exec(`UPDATE queue SET status=?,attempts=?,next_retry_at=?,last_error=? WHERE id=?`,
		status, attempts, ts(nextRetry), lastErr, id)
	return err
}

// MarkSent flags a queue item delivered.
func (s *Store) MarkSent(id int64) error {
	_, err := s.db.Exec(`UPDATE queue SET status='sent' WHERE id=?`, id)
	return err
}

// Stats are the headline counts for the admin dashboard.
type Stats struct {
	Domains, Mailboxes, Aliases, Messages int
	QueueQueued, QueueSent, QueueFailed   int
	UsedBytes                             int64
}

// Stats computes dashboard counters.
func (s *Store) Stats() (Stats, error) {
	var st Stats
	q := func(dst *int, query string) {
		_ = s.db.QueryRow(query).Scan(dst)
	}
	q(&st.Domains, `SELECT COUNT(*) FROM domains`)
	q(&st.Mailboxes, `SELECT COUNT(*) FROM mailboxes`)
	q(&st.Aliases, `SELECT COUNT(*) FROM aliases`)
	q(&st.Messages, `SELECT COUNT(*) FROM messages`)
	q(&st.QueueQueued, `SELECT COUNT(*) FROM queue WHERE status IN('queued','deferred')`)
	q(&st.QueueSent, `SELECT COUNT(*) FROM queue WHERE status='sent'`)
	q(&st.QueueFailed, `SELECT COUNT(*) FROM queue WHERE status='failed'`)
	_ = s.db.QueryRow(`SELECT COALESCE(SUM(used_bytes),0) FROM mailboxes`).Scan(&st.UsedBytes)
	return st, nil
}

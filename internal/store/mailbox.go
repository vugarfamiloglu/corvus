package store

import (
	"database/sql"
	"errors"
	"fmt"
	"strings"

	"github.com/vugarfamiloglu/corvus/internal/auth"
)

// ErrNotFound is returned when a requested row does not exist.
var ErrNotFound = errors.New("not found")

// defaultFolders are created for every new mailbox.
var defaultFolders = []string{"INBOX", "Sent", "Drafts", "Trash", "Junk"}

// CreateDomain inserts a domain and provisions its DKIM signing key.
func (s *Store) CreateDomain(name string) (*Domain, error) {
	name = strings.ToLower(strings.TrimSpace(name))
	if name == "" {
		return nil, fmt.Errorf("empty domain name")
	}
	res, err := s.db.Exec(`INSERT INTO domains(name,active,dkim_selector,created_at) VALUES(?,1,'cv1',?)`,
		name, ts(s.now()))
	if err != nil {
		return nil, fmt.Errorf("insert domain: %w", err)
	}
	id, _ := res.LastInsertId()
	if _, err := s.EnsureDKIM(id, "cv1"); err != nil {
		return nil, fmt.Errorf("provision dkim: %w", err)
	}
	return s.GetDomainByID(id)
}

func scanDomain(row interface{ Scan(...any) error }) (*Domain, error) {
	var d Domain
	var created string
	var active int
	if err := row.Scan(&d.ID, &d.Name, &active, &d.DKIMSelector, &created); err != nil {
		return nil, err
	}
	d.Active = active == 1
	d.CreatedAt = parseTS(created)
	return &d, nil
}

// GetDomain looks up a domain by name.
func (s *Store) GetDomain(name string) (*Domain, error) {
	row := s.db.QueryRow(`SELECT id,name,active,dkim_selector,created_at FROM domains WHERE name=?`,
		strings.ToLower(name))
	d, err := scanDomain(row)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	return d, err
}

// GetDomainByID looks up a domain by id.
func (s *Store) GetDomainByID(id int64) (*Domain, error) {
	row := s.db.QueryRow(`SELECT id,name,active,dkim_selector,created_at FROM domains WHERE id=?`, id)
	d, err := scanDomain(row)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	return d, err
}

// ListDomains returns all domains ordered by name.
func (s *Store) ListDomains() ([]Domain, error) {
	rows, err := s.db.Query(`SELECT id,name,active,dkim_selector,created_at FROM domains ORDER BY name`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Domain
	for rows.Next() {
		d, err := scanDomain(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *d)
	}
	return out, rows.Err()
}

// DeleteDomain removes a domain and (via cascade) its mailboxes and keys.
func (s *Store) DeleteDomain(id int64) error {
	_, err := s.db.Exec(`DELETE FROM domains WHERE id=?`, id)
	return err
}

// IsLocalDomain reports whether the domain is active and local.
func (s *Store) IsLocalDomain(name string) bool {
	var n int
	_ = s.db.QueryRow(`SELECT COUNT(*) FROM domains WHERE name=? AND active=1`, strings.ToLower(name)).Scan(&n)
	return n > 0
}

// CreateMailbox creates a mailbox plus its default folders.
func (s *Store) CreateMailbox(address, password string, quota int64, isAdmin bool) (*Mailbox, error) {
	address = strings.ToLower(strings.TrimSpace(address))
	local, domainName, ok := splitAddress(address)
	if !ok {
		return nil, fmt.Errorf("invalid address %q", address)
	}
	dom, err := s.GetDomain(domainName)
	if err != nil {
		return nil, fmt.Errorf("domain %q: %w", domainName, err)
	}
	hash, err := auth.HashPassword(password)
	if err != nil {
		return nil, err
	}
	admin := 0
	if isAdmin {
		admin = 1
	}
	res, err := s.db.Exec(`INSERT INTO mailboxes(domain_id,local_part,address,password_hash,quota_bytes,used_bytes,is_admin,active,created_at)
		VALUES(?,?,?,?,?,0,?,1,?)`, dom.ID, local, address, hash, quota, admin, ts(s.now()))
	if err != nil {
		return nil, fmt.Errorf("insert mailbox: %w", err)
	}
	id, _ := res.LastInsertId()
	uidv := s.now().Unix()
	for _, f := range defaultFolders {
		if _, err := s.db.Exec(`INSERT INTO folders(mailbox_id,name,uidvalidity,uidnext,subscribed) VALUES(?,?,?,1,1)`,
			id, f, uidv); err != nil {
			return nil, fmt.Errorf("create folder %s: %w", f, err)
		}
	}
	return s.GetMailbox(address)
}

func scanMailbox(row interface{ Scan(...any) error }) (*Mailbox, error) {
	var m Mailbox
	var created string
	var admin, active int
	if err := row.Scan(&m.ID, &m.DomainID, &m.LocalPart, &m.Address, &m.PasswordHash,
		&m.QuotaBytes, &m.UsedBytes, &admin, &active, &created); err != nil {
		return nil, err
	}
	m.IsAdmin = admin == 1
	m.Active = active == 1
	m.CreatedAt = parseTS(created)
	return &m, nil
}

const mailboxCols = `id,domain_id,local_part,address,password_hash,quota_bytes,used_bytes,is_admin,active,created_at`

// GetMailbox looks up a mailbox by full address.
func (s *Store) GetMailbox(address string) (*Mailbox, error) {
	row := s.db.QueryRow(`SELECT `+mailboxCols+` FROM mailboxes WHERE address=?`, strings.ToLower(address))
	m, err := scanMailbox(row)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	return m, err
}

// ListMailboxes returns mailboxes for a domain (or all when domainID == 0).
func (s *Store) ListMailboxes(domainID int64) ([]Mailbox, error) {
	q := `SELECT ` + mailboxCols + ` FROM mailboxes`
	args := []any{}
	if domainID != 0 {
		q += ` WHERE domain_id=?`
		args = append(args, domainID)
	}
	q += ` ORDER BY address`
	rows, err := s.db.Query(q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Mailbox
	for rows.Next() {
		m, err := scanMailbox(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *m)
	}
	return out, rows.Err()
}

// DeleteMailbox removes a mailbox and its folders/messages (cascade).
func (s *Store) DeleteMailbox(id int64) error {
	_, err := s.db.Exec(`DELETE FROM mailboxes WHERE id=?`, id)
	return err
}

// SetPassword updates a mailbox password.
func (s *Store) SetPassword(address, password string) error {
	hash, err := auth.HashPassword(password)
	if err != nil {
		return err
	}
	res, err := s.db.Exec(`UPDATE mailboxes SET password_hash=? WHERE address=?`, hash, strings.ToLower(address))
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

// Authenticate verifies credentials and returns the mailbox on success.
func (s *Store) Authenticate(address, password string) (*Mailbox, bool) {
	m, err := s.GetMailbox(address)
	if err != nil || !m.Active {
		return nil, false
	}
	if !auth.VerifyPassword(m.PasswordHash, password) {
		return nil, false
	}
	return m, true
}

// CreateAlias adds an alias or catch-all (source "@domain" implies catch-all).
func (s *Store) CreateAlias(source, destination string, catchall bool) (*Alias, error) {
	source = strings.ToLower(strings.TrimSpace(source))
	destination = strings.ToLower(strings.TrimSpace(destination))
	domainName := source
	if i := strings.LastIndex(source, "@"); i >= 0 {
		domainName = source[i+1:]
	}
	dom, err := s.GetDomain(domainName)
	if err != nil {
		return nil, fmt.Errorf("domain %q: %w", domainName, err)
	}
	cc := 0
	if catchall {
		cc = 1
	}
	res, err := s.db.Exec(`INSERT INTO aliases(domain_id,source,destination,is_catchall,created_at) VALUES(?,?,?,?,?)`,
		dom.ID, source, destination, cc, ts(s.now()))
	if err != nil {
		return nil, fmt.Errorf("insert alias: %w", err)
	}
	id, _ := res.LastInsertId()
	return &Alias{ID: id, DomainID: dom.ID, Source: source, Destination: destination, IsCatchall: catchall}, nil
}

// ListAliases returns aliases for a domain (or all when domainID == 0).
func (s *Store) ListAliases(domainID int64) ([]Alias, error) {
	q := `SELECT id,domain_id,source,destination,is_catchall FROM aliases`
	args := []any{}
	if domainID != 0 {
		q += ` WHERE domain_id=?`
		args = append(args, domainID)
	}
	q += ` ORDER BY source`
	rows, err := s.db.Query(q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Alias
	for rows.Next() {
		var a Alias
		var cc int
		if err := rows.Scan(&a.ID, &a.DomainID, &a.Source, &a.Destination, &cc); err != nil {
			return nil, err
		}
		a.IsCatchall = cc == 1
		out = append(out, a)
	}
	return out, rows.Err()
}

// DeleteAlias removes an alias.
func (s *Store) DeleteAlias(id int64) error {
	_, err := s.db.Exec(`DELETE FROM aliases WHERE id=?`, id)
	return err
}

// ResolveRecipient expands a recipient address into concrete local mailbox
// addresses and external forward targets. ok is false when the address is not
// deliverable here (used by SMTP to reject with 550).
func (s *Store) ResolveRecipient(address string) (locals, externals []string, ok bool) {
	address = strings.ToLower(strings.TrimSpace(address))
	_, domainName, valid := splitAddress(address)
	if !valid || !s.IsLocalDomain(domainName) {
		return nil, nil, false
	}
	// Direct mailbox.
	if m, err := s.GetMailbox(address); err == nil && m.Active {
		return []string{address}, nil, true
	}
	// Explicit alias. Read all destinations first and close the cursor before
	// resolving each — never run a query while a result set is still open.
	var dests []string
	if rows, err := s.db.Query(`SELECT destination FROM aliases WHERE source=?`, address); err == nil {
		for rows.Next() {
			var dst string
			_ = rows.Scan(&dst)
			dests = append(dests, dst)
		}
		rows.Close()
	}
	for _, dst := range dests {
		if _, err := s.GetMailbox(dst); err == nil {
			locals = append(locals, dst)
		} else {
			externals = append(externals, dst)
		}
	}
	if len(locals)+len(externals) > 0 {
		return locals, externals, true
	}
	// Catch-all for the domain.
	var dst string
	err := s.db.QueryRow(`SELECT a.destination FROM aliases a JOIN domains d ON a.domain_id=d.id
		WHERE d.name=? AND a.is_catchall=1 LIMIT 1`, domainName).Scan(&dst)
	if err == nil {
		if _, e := s.GetMailbox(dst); e == nil {
			return []string{dst}, nil, true
		}
		return nil, []string{dst}, true
	}
	return nil, nil, false
}

// splitAddress splits local@domain, lowercasing both parts.
func splitAddress(addr string) (local, domain string, ok bool) {
	addr = strings.TrimSpace(strings.Trim(addr, "<>"))
	i := strings.LastIndex(addr, "@")
	if i <= 0 || i == len(addr)-1 {
		return "", "", false
	}
	return strings.ToLower(addr[:i]), strings.ToLower(addr[i+1:]), true
}

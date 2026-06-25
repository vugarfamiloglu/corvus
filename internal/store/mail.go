package store

import (
	"database/sql"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/vugarfamiloglu/corvus/internal/mailmsg"
)

func safeName(s string) string {
	return strings.Map(func(r rune) rune {
		if r == '/' || r == '\\' || r == '.' || r == ':' {
			return '_'
		}
		return r
	}, s)
}

func (s *Store) folderDir(address, folder string) (string, error) {
	local, domain, ok := splitAddress(address)
	if !ok {
		return "", fmt.Errorf("bad address %q", address)
	}
	dir := filepath.Join(s.maildir, safeName(domain), safeName(local), safeName(folder), "cur")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return "", err
	}
	return dir, nil
}

// ListFolders returns a mailbox's folders.
func (s *Store) ListFolders(mailboxID int64) ([]Folder, error) {
	rows, err := s.db.Query(`SELECT id,mailbox_id,name,uidvalidity,uidnext,subscribed FROM folders WHERE mailbox_id=? ORDER BY name`, mailboxID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Folder
	for rows.Next() {
		var f Folder
		var sub int
		if err := rows.Scan(&f.ID, &f.MailboxID, &f.Name, &f.UIDValidity, &f.UIDNext, &sub); err != nil {
			return nil, err
		}
		f.Subscribed = sub == 1
		out = append(out, f)
	}
	return out, rows.Err()
}

// GetFolder fetches a single folder by name (case-insensitive).
func (s *Store) GetFolder(mailboxID int64, name string) (*Folder, error) {
	row := s.db.QueryRow(`SELECT id,mailbox_id,name,uidvalidity,uidnext,subscribed FROM folders WHERE mailbox_id=? AND name=? COLLATE NOCASE`, mailboxID, name)
	var f Folder
	var sub int
	err := row.Scan(&f.ID, &f.MailboxID, &f.Name, &f.UIDValidity, &f.UIDNext, &sub)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	f.Subscribed = sub == 1
	return &f, nil
}

// CreateFolder creates a new IMAP folder.
func (s *Store) CreateFolder(mailboxID int64, name string) error {
	_, err := s.db.Exec(`INSERT INTO folders(mailbox_id,name,uidvalidity,uidnext,subscribed) VALUES(?,?,?,1,1)`,
		mailboxID, name, s.now().Unix())
	return err
}

// DeleteFolder removes a folder and its messages.
func (s *Store) DeleteFolder(mailboxID int64, name string) error {
	_, err := s.db.Exec(`DELETE FROM folders WHERE mailbox_id=? AND name=?`, mailboxID, name)
	return err
}

// nextUID atomically allocates the next UID for a folder.
func (s *Store) nextUID(folderID int64) (int64, error) {
	tx, err := s.db.Begin()
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()
	var uid int64
	if err := tx.QueryRow(`SELECT uidnext FROM folders WHERE id=?`, folderID).Scan(&uid); err != nil {
		return 0, err
	}
	if _, err := tx.Exec(`UPDATE folders SET uidnext=? WHERE id=?`, uid+1, folderID); err != nil {
		return 0, err
	}
	return uid, tx.Commit()
}

// DeliverLocal stores a raw message into a mailbox folder (INBOX by default),
// enforcing quota. It is the local delivery agent used by SMTP and APPEND.
func (s *Store) DeliverLocal(address string, raw []byte, flags, folderName string) error {
	if folderName == "" {
		folderName = "INBOX"
	}
	mb, err := s.GetMailbox(address)
	if err != nil {
		return fmt.Errorf("mailbox %q: %w", address, err)
	}
	if mb.QuotaBytes > 0 && mb.UsedBytes+int64(len(raw)) > mb.QuotaBytes {
		return fmt.Errorf("quota exceeded for %s", address)
	}
	folder, err := s.GetFolder(mb.ID, folderName)
	if err != nil {
		return fmt.Errorf("folder %q: %w", folderName, err)
	}
	uid, err := s.nextUID(folder.ID)
	if err != nil {
		return err
	}
	dir, err := s.folderDir(address, folder.Name)
	if err != nil {
		return err
	}
	path := filepath.Join(dir, fmt.Sprintf("%d.eml", uid))
	if err := os.WriteFile(path, raw, 0o644); err != nil {
		return fmt.Errorf("write message: %w", err)
	}
	sum := mailmsg.Summarize(raw)
	if _, err := s.db.Exec(`INSERT INTO messages(folder_id,uid,path,size,internaldate,flags,subject,from_addr,to_addr,message_id)
		VALUES(?,?,?,?,?,?,?,?,?,?)`,
		folder.ID, uid, path, len(raw), ts(s.now()), flags, sum.Subject, sum.From, sum.To, sum.MessageID); err != nil {
		return fmt.Errorf("index message: %w", err)
	}
	_, err = s.db.Exec(`UPDATE mailboxes SET used_bytes=used_bytes+? WHERE id=?`, len(raw), mb.ID)
	return err
}

func scanMessage(row interface{ Scan(...any) error }) (*Message, error) {
	var m Message
	var internal string
	if err := row.Scan(&m.ID, &m.FolderID, &m.UID, &m.Path, &m.Size, &internal,
		&m.Flags, &m.Subject, &m.From, &m.To, &m.MessageID); err != nil {
		return nil, err
	}
	m.InternalDate = parseTS(internal)
	return &m, nil
}

const messageCols = `id,folder_id,uid,path,size,internaldate,flags,subject,from_addr,to_addr,message_id`

// ListMessages returns a folder's messages ordered by UID.
func (s *Store) ListMessages(folderID int64) ([]Message, error) {
	rows, err := s.db.Query(`SELECT `+messageCols+` FROM messages WHERE folder_id=? ORDER BY uid`, folderID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Message
	for rows.Next() {
		m, err := scanMessage(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *m)
	}
	return out, rows.Err()
}

// GetMessage fetches one message row by id.
func (s *Store) GetMessage(id int64) (*Message, error) {
	row := s.db.QueryRow(`SELECT `+messageCols+` FROM messages WHERE id=?`, id)
	m, err := scanMessage(row)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	return m, err
}

// MessageBytes reads a message body from disk.
func (s *Store) MessageBytes(m *Message) ([]byte, error) {
	return os.ReadFile(m.Path)
}

// SetFlags replaces a message's flag string.
func (s *Store) SetFlags(msgID int64, flags string) error {
	_, err := s.db.Exec(`UPDATE messages SET flags=? WHERE id=?`, strings.TrimSpace(flags), msgID)
	return err
}

// ExpungeDeleted permanently removes \Deleted messages from a folder, deletes
// their files and returns the removed UIDs (for IMAP EXPUNGE responses).
func (s *Store) ExpungeDeleted(folderID int64) ([]int64, error) {
	rows, err := s.db.Query(`SELECT id,uid,path,size FROM messages WHERE folder_id=? AND flags LIKE '%\Deleted%' ESCAPE '\' ORDER BY uid`, folderID)
	if err != nil {
		return nil, err
	}
	type victim struct {
		id, uid, size int64
		path          string
	}
	var victims []victim
	for rows.Next() {
		var v victim
		if err := rows.Scan(&v.id, &v.uid, &v.path, &v.size); err != nil {
			rows.Close()
			return nil, err
		}
		victims = append(victims, v)
	}
	rows.Close()
	var uids []int64
	for _, v := range victims {
		_ = os.Remove(v.path)
		if _, err := s.db.Exec(`DELETE FROM messages WHERE id=?`, v.id); err != nil {
			return uids, err
		}
		_, _ = s.db.Exec(`UPDATE mailboxes SET used_bytes=MAX(0,used_bytes-?) WHERE id=(SELECT mailbox_id FROM folders WHERE id=?)`, v.size, folderID)
		uids = append(uids, v.uid)
	}
	return uids, nil
}

// FolderCounts returns total and unseen message counts for a folder.
func (s *Store) FolderCounts(folderID int64) (total, unseen int, err error) {
	err = s.db.QueryRow(`SELECT COUNT(*), SUM(CASE WHEN flags LIKE '%\Seen%' ESCAPE '\' THEN 0 ELSE 1 END) FROM messages WHERE folder_id=?`, folderID).
		Scan(&total, &unseenNullable{&unseen})
	return
}

// unseenNullable lets SUM() return NULL (no rows) as 0.
type unseenNullable struct{ v *int }

func (u unseenNullable) Scan(src any) error {
	switch t := src.(type) {
	case int64:
		*u.v = int(t)
	case nil:
		*u.v = 0
	}
	return nil
}

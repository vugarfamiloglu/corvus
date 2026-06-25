package store

import (
	"path/filepath"
	"testing"
	"time"
)

func newTestStore(t *testing.T) *Store {
	t.Helper()
	dir := t.TempDir()
	st, err := Open(dir, filepath.Join(dir, "test.db"), filepath.Join(dir, "mail"))
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	t.Cleanup(func() { st.Close() })
	return st
}

func TestMailboxLifecycle(t *testing.T) {
	st := newTestStore(t)
	if _, err := st.CreateDomain("example.com"); err != nil {
		t.Fatalf("CreateDomain: %v", err)
	}
	if !st.IsLocalDomain("example.com") {
		t.Fatal("domain should be local")
	}
	if _, err := st.CreateMailbox("alice@example.com", "secret", 0, false); err != nil {
		t.Fatalf("CreateMailbox: %v", err)
	}
	if _, ok := st.Authenticate("alice@example.com", "secret"); !ok {
		t.Fatal("auth should succeed")
	}
	if _, ok := st.Authenticate("alice@example.com", "wrong"); ok {
		t.Fatal("auth should fail for wrong password")
	}
	folders, _ := st.ListFolders(1)
	if len(folders) != len(defaultFolders) {
		t.Fatalf("got %d folders, want %d", len(folders), len(defaultFolders))
	}
}

func TestDeliverAndList(t *testing.T) {
	st := newTestStore(t)
	_, _ = st.CreateDomain("example.com")
	_, _ = st.CreateMailbox("bob@example.com", "pw", 0, false)
	raw := []byte("From: a@x.com\r\nSubject: Hi\r\n\r\nbody\r\n")
	if err := st.DeliverLocal("bob@example.com", raw, "", "INBOX"); err != nil {
		t.Fatalf("DeliverLocal: %v", err)
	}
	mb, _ := st.GetMailbox("bob@example.com")
	inbox, _ := st.GetFolder(mb.ID, "INBOX")
	msgs, _ := st.ListMessages(inbox.ID)
	if len(msgs) != 1 {
		t.Fatalf("got %d messages, want 1", len(msgs))
	}
	if msgs[0].Subject != "Hi" {
		t.Fatalf("subject = %q", msgs[0].Subject)
	}
	got, _ := st.MessageBytes(&msgs[0])
	if string(got) != string(raw) {
		t.Fatal("stored bytes differ from delivered")
	}
}

func TestResolveRecipient(t *testing.T) {
	st := newTestStore(t)
	_, _ = st.CreateDomain("example.com")
	_, _ = st.CreateMailbox("alice@example.com", "pw", 0, false)
	_, _ = st.CreateAlias("sales@example.com", "alice@example.com", false)

	if locals, _, ok := st.ResolveRecipient("alice@example.com"); !ok || len(locals) != 1 {
		t.Fatalf("direct mailbox: ok=%v locals=%v", ok, locals)
	}
	if locals, _, ok := st.ResolveRecipient("sales@example.com"); !ok || locals[0] != "alice@example.com" {
		t.Fatalf("alias: ok=%v locals=%v", ok, locals)
	}
	if _, _, ok := st.ResolveRecipient("ghost@example.com"); ok {
		t.Fatal("unknown recipient should not resolve")
	}
	if _, _, ok := st.ResolveRecipient("x@notlocal.com"); ok {
		t.Fatal("non-local domain should not resolve")
	}
}

func TestGreylist(t *testing.T) {
	st := newTestStore(t)
	base := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
	st.now = func() time.Time { return base }
	triplet := "1.2.3.4|a@x.com|b@example.com"
	if st.Greylist(triplet, time.Minute) {
		t.Fatal("first sighting should be deferred")
	}
	if st.Greylist(triplet, time.Minute) {
		t.Fatal("retry before delay should still be deferred")
	}
	st.now = func() time.Time { return base.Add(2 * time.Minute) }
	if !st.Greylist(triplet, time.Minute) {
		t.Fatal("retry after delay should pass")
	}
}

func TestDKIMProvisionedWithDomain(t *testing.T) {
	st := newTestStore(t)
	dom, err := st.CreateDomain("example.com")
	if err != nil {
		t.Fatalf("CreateDomain: %v", err)
	}
	key, err := st.GetDKIM(dom.ID)
	if err != nil {
		t.Fatalf("GetDKIM: %v", err)
	}
	if len(key.PrivateKey) == 0 || key.PublicKey == "" {
		t.Fatal("DKIM key not populated")
	}
}

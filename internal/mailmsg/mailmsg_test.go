package mailmsg

import (
	"strings"
	"testing"
)

const sample = "From: Alice <alice@example.com>\r\n" +
	"To: Bob <bob@example.com>\r\n" +
	"Subject: Quarterly report\r\n" +
	"Date: Mon, 01 Jan 2026 09:00:00 +0000\r\n" +
	"Message-ID: <abc@example.com>\r\n" +
	"\r\n" +
	"Body line one.\r\nBody line two.\r\n"

func TestSplitHeaderBody(t *testing.T) {
	h, b := SplitHeaderBody([]byte(sample))
	if !strings.Contains(string(h), "Subject: Quarterly report") {
		t.Fatal("header missing subject")
	}
	if !strings.HasPrefix(string(b), "Body line one.") {
		t.Fatalf("body = %q", string(b))
	}
}

func TestSummarize(t *testing.T) {
	s := Summarize([]byte(sample))
	if s.Subject != "Quarterly report" {
		t.Fatalf("subject = %q", s.Subject)
	}
	if s.MessageID != "abc@example.com" {
		t.Fatalf("message-id = %q", s.MessageID)
	}
}

func TestParseEnvelope(t *testing.T) {
	e := ParseEnvelope([]byte(sample))
	if len(e.From) != 1 || e.From[0].Mailbox != "alice" || e.From[0].Host != "example.com" {
		t.Fatalf("from = %+v", e.From)
	}
	if e.From[0].Name != "Alice" {
		t.Fatalf("from name = %q", e.From[0].Name)
	}
	if len(e.To) != 1 || e.To[0].Mailbox != "bob" {
		t.Fatalf("to = %+v", e.To)
	}
}

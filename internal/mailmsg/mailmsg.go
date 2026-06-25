// Package mailmsg parses RFC 5322 message headers for indexing and IMAP
// ENVELOPE construction, and builds trace (Received) headers. It deals with
// the message *format*, not the SMTP/IMAP wire protocols (those are written
// from scratch in their own packages).
package mailmsg

import (
	"bytes"
	"fmt"
	"mime"
	"net/mail"
	"strings"
	"time"
)

// Address is a parsed mailbox: "Name" <mailbox@host>.
type Address struct {
	Name    string
	Mailbox string
	Host    string
}

// Envelope is the subset of headers IMAP's FETCH ENVELOPE needs.
type Envelope struct {
	Date      string
	Subject   string
	From      []Address
	Sender    []Address
	ReplyTo   []Address
	To        []Address
	Cc        []Address
	Bcc       []Address
	InReplyTo string
	MessageID string
}

// Summary is the flat metadata Corvus indexes per message.
type Summary struct {
	Subject   string
	From      string
	To        string
	MessageID string
	Date      time.Time
}

// SplitHeaderBody splits a raw message at the first blank line. Both CRLF and
// LF separators are tolerated.
func SplitHeaderBody(raw []byte) (header, body []byte) {
	if i := bytes.Index(raw, []byte("\r\n\r\n")); i >= 0 {
		return raw[:i+2], raw[i+4:]
	}
	if i := bytes.Index(raw, []byte("\n\n")); i >= 0 {
		return raw[:i+1], raw[i+2:]
	}
	return raw, nil
}

func parseMessage(raw []byte) (*mail.Message, error) {
	// net/mail wants CRLF-free header folding to be valid; it is tolerant of LF.
	return mail.ReadMessage(bytes.NewReader(raw))
}

// Summarize extracts the indexable fields from a raw message.
func Summarize(raw []byte) Summary {
	s := Summary{Date: time.Now().UTC()}
	m, err := parseMessage(raw)
	if err != nil {
		return s
	}
	s.Subject = decodeHeader(m.Header.Get("Subject"))
	s.From = m.Header.Get("From")
	s.To = m.Header.Get("To")
	s.MessageID = strings.Trim(m.Header.Get("Message-ID"), "<>")
	if d, err := m.Header.Date(); err == nil {
		s.Date = d.UTC()
	}
	return s
}

// ParseEnvelope builds an IMAP ENVELOPE view of a raw message.
func ParseEnvelope(raw []byte) Envelope {
	e := Envelope{}
	m, err := parseMessage(raw)
	if err != nil {
		return e
	}
	h := m.Header
	e.Date = h.Get("Date")
	e.Subject = decodeHeader(h.Get("Subject"))
	e.From = addrs(h.Get("From"))
	e.Sender = addrs(h.Get("Sender"))
	e.ReplyTo = addrs(h.Get("Reply-To"))
	e.To = addrs(h.Get("To"))
	e.Cc = addrs(h.Get("Cc"))
	e.Bcc = addrs(h.Get("Bcc"))
	e.InReplyTo = h.Get("In-Reply-To")
	e.MessageID = h.Get("Message-ID")
	if len(e.Sender) == 0 {
		e.Sender = e.From
	}
	if len(e.ReplyTo) == 0 {
		e.ReplyTo = e.From
	}
	return e
}

func addrs(v string) []Address {
	if v == "" {
		return nil
	}
	list, err := mail.ParseAddressList(v)
	if err != nil {
		return nil
	}
	out := make([]Address, 0, len(list))
	for _, a := range list {
		mbox, host := a.Address, ""
		if i := strings.LastIndex(a.Address, "@"); i >= 0 {
			mbox, host = a.Address[:i], a.Address[i+1:]
		}
		out = append(out, Address{Name: a.Name, Mailbox: mbox, Host: host})
	}
	return out
}

// decodeHeader decodes RFC 2047 encoded-words ("=?utf-8?B?..?=").
func decodeHeader(v string) string {
	dec := new(mime.WordDecoder)
	out, err := dec.DecodeHeader(v)
	if err != nil {
		return v
	}
	return out
}

// BuildReceived returns a Received: trace header line (already CRLF-terminated).
func BuildReceived(fromHost, fromIP, byHost, proto, forAddr string, t time.Time) string {
	return fmt.Sprintf("Received: from %s (%s)\r\n\tby %s with %s\r\n\tfor <%s>; %s\r\n",
		fromHost, fromIP, byHost, proto, forAddr, t.UTC().Format(time.RFC1123Z))
}

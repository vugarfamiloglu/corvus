package imap

import (
	"bytes"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/vugarfamiloglu/corvus/internal/mailmsg"
	"github.com/vugarfamiloglu/corvus/internal/store"
)

type selMsg struct {
	seq int
	msg store.Message
}

// selectMessages resolves a sequence-set (by sequence number or UID).
func selectMessages(spec string, msgs []store.Message, byUID bool) []selMsg {
	spec = strings.TrimSpace(spec)
	var out []selMsg
	maxSeq := len(msgs)
	maxUID := int64(0)
	if maxSeq > 0 {
		maxUID = msgs[maxSeq-1].UID
	}
	inRange := func(val, lo, hi int64) bool { return val >= lo && val <= hi }
	for _, part := range strings.Split(spec, ",") {
		lo, hi := parseRange(part, int64(maxSeq), maxUID)
		for i, m := range msgs {
			key := int64(i + 1)
			if byUID {
				key = m.UID
			}
			if inRange(key, lo, hi) {
				out = append(out, selMsg{seq: i + 1, msg: m})
			}
		}
	}
	return out
}

func parseRange(part string, maxSeq, maxUID int64) (lo, hi int64) {
	star := maxSeq
	if maxUID > maxSeq {
		star = maxUID
	}
	conv := func(s string) int64 {
		if s == "*" {
			return star
		}
		n, _ := strconv.ParseInt(s, 10, 64)
		return n
	}
	if a, b, ok := strings.Cut(part, ":"); ok {
		lo, hi = conv(a), conv(b)
		if lo > hi {
			lo, hi = hi, lo
		}
		return
	}
	n := conv(part)
	return n, n
}

// splitItems splits a FETCH item list, keeping bracketed/parenthesised groups
// (e.g. BODY[HEADER.FIELDS (FROM TO)]) intact.
func splitItems(s string) []string {
	var items []string
	var b strings.Builder
	depth := 0
	for _, r := range s {
		switch r {
		case '[', '(':
			depth++
			b.WriteRune(r)
		case ']', ')':
			depth--
			b.WriteRune(r)
		case ' ':
			if depth == 0 {
				if b.Len() > 0 {
					items = append(items, b.String())
					b.Reset()
				}
				continue
			}
			b.WriteRune(r)
		default:
			b.WriteRune(r)
		}
	}
	if b.Len() > 0 {
		items = append(items, b.String())
	}
	return items
}

func (s *session) doFETCH(tag, args string, byUID bool) {
	if !s.requireSelected(tag) {
		return
	}
	spec, items, _ := strings.Cut(strings.TrimSpace(args), " ")
	items = strings.Trim(strings.TrimSpace(items), "()")
	msgs, _ := s.srv.st.ListMessages(s.folder.ID)
	itemList := splitItems(items)
	for _, sel := range selectMessages(spec, msgs, byUID) {
		s.conn.Write(s.buildFetch(sel.seq, sel.msg, itemList, byUID))
	}
	name := "FETCH"
	if byUID {
		name = "UID FETCH"
	}
	s.tagged(tag, "OK", name+" completed")
}

func (s *session) buildFetch(seq int, m store.Message, items []string, byUID bool) []byte {
	raw, _ := s.srv.st.MessageBytes(&m)
	header, body := mailmsg.SplitHeaderBody(raw)
	var parts []string
	markSeen := false
	ensureUID := byUID

	for _, it := range items {
		up := strings.ToUpper(it)
		switch {
		case up == "UID":
			parts = append(parts, "UID "+strconv.FormatInt(m.UID, 10))
			ensureUID = false
		case up == "FLAGS":
			parts = append(parts, "FLAGS ("+m.Flags+")")
		case up == "RFC822.SIZE":
			parts = append(parts, "RFC822.SIZE "+strconv.FormatInt(m.Size, 10))
		case up == "INTERNALDATE":
			parts = append(parts, `INTERNALDATE "`+m.InternalDate.Format("02-Jan-2006 15:04:05 -0700")+`"`)
		case up == "ENVELOPE":
			parts = append(parts, "ENVELOPE "+envelopeString(raw))
		case up == "BODYSTRUCTURE" || up == "BODY":
			parts = append(parts, "BODYSTRUCTURE "+bodyStructure(body))
		case up == "RFC822.HEADER" || strings.HasPrefix(up, "BODY[HEADER]") || strings.HasPrefix(up, "BODY.PEEK[HEADER]"):
			parts = append(parts, literalItem("BODY[HEADER]", header))
		case up == "BODY[TEXT]" || up == "BODY.PEEK[TEXT]":
			parts = append(parts, literalItem("BODY[TEXT]", body))
			if !strings.Contains(up, "PEEK") {
				markSeen = true
			}
		case up == "RFC822" || up == "BODY[]" || up == "BODY.PEEK[]":
			label := "BODY[]"
			if up == "RFC822" {
				label = "RFC822"
			}
			parts = append(parts, literalItem(label, raw))
			if !strings.Contains(up, "PEEK") {
				markSeen = true
			}
		case strings.HasPrefix(up, "BODY[HEADER.FIELDS"):
			parts = append(parts, literalItem("BODY[HEADER]", selectHeaderFields(header, it)))
		default:
			// Unknown item: ignore gracefully.
		}
	}

	if markSeen && !strings.Contains(m.Flags, `\Seen`) {
		newFlags := strings.TrimSpace(m.Flags + ` \Seen`)
		_ = s.srv.st.SetFlags(m.ID, newFlags)
		parts = append(parts, "FLAGS ("+newFlags+")")
	}
	if ensureUID {
		parts = append(parts, "UID "+strconv.FormatInt(m.UID, 10))
	}

	var buf bytes.Buffer
	fmt.Fprintf(&buf, "* %d FETCH (%s)\r\n", seq, strings.Join(parts, " "))
	return buf.Bytes()
}

// literalItem formats "NAME {n}\r\n<bytes>" for a BODY section response.
func literalItem(name string, data []byte) string {
	return fmt.Sprintf("%s {%d}\r\n%s", name, len(data), string(data))
}

func selectHeaderFields(header []byte, item string) []byte {
	lp := strings.Index(item, "(")
	rp := strings.Index(item, ")")
	if lp < 0 || rp < 0 {
		return header
	}
	wanted := map[string]bool{}
	for _, f := range strings.Fields(item[lp+1 : rp]) {
		wanted[strings.ToLower(strings.Trim(f, `"`))] = true
	}
	var out bytes.Buffer
	for _, line := range strings.Split(strings.ReplaceAll(string(header), "\r\n", "\n"), "\n") {
		name := line
		if c := strings.IndexByte(line, ':'); c >= 0 {
			name = line[:c]
		}
		if wanted[strings.ToLower(strings.TrimSpace(name))] {
			out.WriteString(line)
			out.WriteString("\r\n")
		}
	}
	out.WriteString("\r\n")
	return out.Bytes()
}

func (s *session) doSTORE(tag, args string, byUID bool) {
	if !s.requireSelected(tag) {
		return
	}
	spec, rest, _ := strings.Cut(strings.TrimSpace(args), " ")
	op, flagsRaw, _ := strings.Cut(strings.TrimSpace(rest), " ")
	silent := strings.Contains(strings.ToUpper(op), ".SILENT")
	mode := strings.ToUpper(strings.TrimSuffix(op, ".SILENT"))
	newFlags := parseFlagList(flagsRaw)
	msgs, _ := s.srv.st.ListMessages(s.folder.ID)
	for _, sel := range selectMessages(spec, msgs, byUID) {
		cur := flagSet(sel.msg.Flags)
		switch mode {
		case "FLAGS":
			cur = map[string]bool{}
			for _, f := range newFlags {
				cur[f] = true
			}
		case "+FLAGS":
			for _, f := range newFlags {
				cur[f] = true
			}
		case "-FLAGS":
			for _, f := range newFlags {
				delete(cur, f)
			}
		}
		joined := joinFlags(cur)
		_ = s.srv.st.SetFlags(sel.msg.ID, joined)
		if !silent {
			extra := ""
			if byUID {
				extra = fmt.Sprintf(" UID %d", sel.msg.UID)
			}
			s.untagged("%d FETCH (FLAGS (%s)%s)", sel.seq, joined, extra)
		}
	}
	s.tagged(tag, "OK", "STORE completed")
}

func (s *session) doSEARCH(tag, args string, byUID bool) {
	if !s.requireSelected(tag) {
		return
	}
	msgs, _ := s.srv.st.ListMessages(s.folder.ID)
	crit := strings.Fields(strings.TrimSpace(args))
	var hits []string
	for i, m := range msgs {
		if matchSearch(crit, m, s.srv.st) {
			if byUID {
				hits = append(hits, strconv.FormatInt(m.UID, 10))
			} else {
				hits = append(hits, strconv.Itoa(i+1))
			}
		}
	}
	s.untagged("SEARCH %s", strings.Join(hits, " "))
	name := "SEARCH"
	if byUID {
		name = "UID SEARCH"
	}
	s.tagged(tag, "OK", name+" completed")
}

func matchSearch(crit []string, m store.Message, st *store.Store) bool {
	if len(crit) == 0 {
		return true
	}
	for i := 0; i < len(crit); i++ {
		key := strings.ToUpper(crit[i])
		arg := func() string {
			if i+1 < len(crit) {
				i++
				return strings.Trim(crit[i], `"`)
			}
			return ""
		}
		switch key {
		case "ALL":
		case "UNSEEN":
			if strings.Contains(m.Flags, `\Seen`) {
				return false
			}
		case "SEEN":
			if !strings.Contains(m.Flags, `\Seen`) {
				return false
			}
		case "ANSWERED":
			if !strings.Contains(m.Flags, `\Answered`) {
				return false
			}
		case "FLAGGED":
			if !strings.Contains(m.Flags, `\Flagged`) {
				return false
			}
		case "DELETED":
			if !strings.Contains(m.Flags, `\Deleted`) {
				return false
			}
		case "FROM":
			if !strings.Contains(strings.ToLower(m.From), strings.ToLower(arg())) {
				return false
			}
		case "TO":
			if !strings.Contains(strings.ToLower(m.To), strings.ToLower(arg())) {
				return false
			}
		case "SUBJECT":
			if !strings.Contains(strings.ToLower(m.Subject), strings.ToLower(arg())) {
				return false
			}
		case "SINCE":
			if t, ok := parseSearchDate(arg()); ok && m.InternalDate.Before(t) {
				return false
			}
		case "BEFORE":
			if t, ok := parseSearchDate(arg()); ok && !m.InternalDate.Before(t) {
				return false
			}
		default:
			// Ignore unknown criteria / bare sequence sets (match-all).
		}
	}
	return true
}

func (s *session) doCOPY(tag, args string, byUID bool) {
	if !s.requireSelected(tag) {
		return
	}
	spec, target, _ := strings.Cut(strings.TrimSpace(args), " ")
	dst := unquote(target)
	if _, err := s.srv.st.GetFolder(s.mb.ID, dst); err != nil {
		s.tagged(tag, "NO", "[TRYCREATE] Destination does not exist")
		return
	}
	msgs, _ := s.srv.st.ListMessages(s.folder.ID)
	for _, sel := range selectMessages(spec, msgs, byUID) {
		raw, err := s.srv.st.MessageBytes(&sel.msg)
		if err == nil {
			_ = s.srv.st.DeliverLocal(s.mb.Address, raw, sel.msg.Flags, dst)
		}
	}
	s.tagged(tag, "OK", "COPY completed")
}

// --- flag + envelope helpers ----------------------------------------------

func parseFlagList(s string) []string {
	return strings.Fields(strings.Trim(strings.TrimSpace(s), "()"))
}

func flagSet(s string) map[string]bool {
	out := map[string]bool{}
	for _, f := range strings.Fields(s) {
		out[f] = true
	}
	return out
}

func joinFlags(set map[string]bool) string {
	var out []string
	for _, f := range []string{`\Seen`, `\Answered`, `\Flagged`, `\Deleted`, `\Draft`} {
		if set[f] {
			out = append(out, f)
		}
	}
	for f := range set {
		if !strings.HasPrefix(f, `\`) {
			out = append(out, f)
		}
	}
	return strings.Join(out, " ")
}

func normalizeFlags(raw string) string {
	return strings.Join(parseFlagList(raw), " ")
}

func parseSearchDate(s string) (time.Time, bool) {
	t, err := time.Parse("02-Jan-2006", s)
	if err != nil {
		return time.Time{}, false
	}
	return t, true
}

// envelopeString renders an IMAP ENVELOPE for a raw message.
func envelopeString(raw []byte) string {
	e := mailmsg.ParseEnvelope(raw)
	return fmt.Sprintf("(%s %s %s %s %s %s %s %s %s %s)",
		qStr(e.Date), qStr(e.Subject),
		addrList(e.From), addrList(e.Sender), addrList(e.ReplyTo),
		addrList(e.To), addrList(e.Cc), addrList(e.Bcc),
		qStr(e.InReplyTo), qStr(e.MessageID))
}

func addrList(as []mailmsg.Address) string {
	if len(as) == 0 {
		return "NIL"
	}
	var b strings.Builder
	b.WriteString("(")
	for _, a := range as {
		fmt.Fprintf(&b, "(%s NIL %s %s)", qStr(a.Name), qStr(a.Mailbox), qStr(a.Host))
	}
	b.WriteString(")")
	return b.String()
}

func qStr(s string) string {
	if s == "" {
		return "NIL"
	}
	s = strings.ReplaceAll(s, `\`, `\\`)
	s = strings.ReplaceAll(s, `"`, `\"`)
	return `"` + s + `"`
}

// bodyStructure renders a simplified single-part text/plain BODYSTRUCTURE.
func bodyStructure(body []byte) string {
	lines := strings.Count(string(body), "\n")
	return fmt.Sprintf(`("TEXT" "PLAIN" ("CHARSET" "UTF-8") NIL NIL "7BIT" %d %d)`, len(body), lines)
}

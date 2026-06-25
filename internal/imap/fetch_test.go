package imap

import (
	"testing"

	"github.com/vugarfamiloglu/corvus/internal/store"
)

func msgs(uids ...int64) []store.Message {
	out := make([]store.Message, len(uids))
	for i, u := range uids {
		out[i] = store.Message{UID: u}
	}
	return out
}

func TestSelectMessagesBySeq(t *testing.T) {
	m := msgs(10, 20, 30, 40)
	got := selectMessages("2:3", m, false)
	if len(got) != 2 || got[0].seq != 2 || got[1].seq != 3 {
		t.Fatalf("got %+v", got)
	}
}

func TestSelectMessagesByUID(t *testing.T) {
	m := msgs(10, 20, 30, 40)
	got := selectMessages("20:40", m, true)
	if len(got) != 3 {
		t.Fatalf("want 3 got %d", len(got))
	}
	got = selectMessages("30:*", m, true)
	if len(got) != 2 || got[0].msg.UID != 30 {
		t.Fatalf("star range wrong: %+v", got)
	}
}

func TestSelectMessagesList(t *testing.T) {
	m := msgs(1, 2, 3, 4, 5)
	got := selectMessages("1,3,5", m, false)
	if len(got) != 3 {
		t.Fatalf("want 3 got %d", len(got))
	}
}

func TestSplitItems(t *testing.T) {
	items := splitItems("FLAGS BODY.PEEK[HEADER.FIELDS (FROM TO)] RFC822.SIZE UID")
	want := []string{"FLAGS", "BODY.PEEK[HEADER.FIELDS (FROM TO)]", "RFC822.SIZE", "UID"}
	if len(items) != len(want) {
		t.Fatalf("got %v", items)
	}
	for i := range want {
		if items[i] != want[i] {
			t.Fatalf("item %d = %q, want %q", i, items[i], want[i])
		}
	}
}

func TestJoinFlagsOrder(t *testing.T) {
	got := joinFlags(map[string]bool{`\Flagged`: true, `\Seen`: true})
	if got != `\Seen \Flagged` {
		t.Fatalf("flag order = %q", got)
	}
}

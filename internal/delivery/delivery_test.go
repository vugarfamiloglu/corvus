package delivery

import (
	"strings"
	"testing"
	"time"
)

func TestBackoffIncreases(t *testing.T) {
	prev := time.Duration(-1)
	for i := 1; i <= 6; i++ {
		d := backoff(i)
		if d < prev {
			t.Fatalf("backoff not monotonic at %d: %v < %v", i, d, prev)
		}
		prev = d
	}
	if backoff(99) != 24*time.Hour {
		t.Fatalf("backoff cap = %v", backoff(99))
	}
}

func TestDotStuff(t *testing.T) {
	in := []byte("normal line\r\n.hidden command\r\n..two dots\r\n")
	out := string(dotStuff(in))
	if !strings.Contains(out, "\r\n..hidden command\r\n") {
		t.Fatalf("leading dot not stuffed: %q", out)
	}
	if !strings.HasSuffix(out, "\r\n") {
		t.Fatal("output must end with CRLF")
	}
}

func TestDomainOf(t *testing.T) {
	if domainOf("alice@Example.COM") != "example.com" {
		t.Fatalf("got %q", domainOf("alice@Example.COM"))
	}
	if domainOf("invalid") != "" {
		t.Fatal("bare local part should yield empty domain")
	}
}

package spf

import (
	"net"
	"testing"
)

func TestCIDRMatch(t *testing.T) {
	cases := []struct {
		ip, spec string
		want     bool
	}{
		{"192.0.2.5", "192.0.2.0/24", true},
		{"192.0.2.5", "192.0.2.5", true},
		{"198.51.100.1", "192.0.2.0/24", false},
		{"2001:db8::1", "2001:db8::/32", true},
	}
	for _, c := range cases {
		if got := cidrMatch(net.ParseIP(c.ip), c.spec); got != c.want {
			t.Errorf("cidrMatch(%s,%s)=%v want %v", c.ip, c.spec, got, c.want)
		}
	}
}

func TestQualify(t *testing.T) {
	cases := map[byte]Result{'+': Pass, '-': Fail, '~': SoftFail, '?': Neutral}
	for q, want := range cases {
		if got := qualify(q); got != want {
			t.Errorf("qualify(%c)=%v want %v", q, got, want)
		}
	}
}

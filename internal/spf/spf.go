// Package spf implements a pragmatic SPF (RFC 7208) evaluator used on the
// inbound path to classify the connecting IP against the envelope sender's
// published policy. It supports ip4/ip6/a/mx/include/all with a DNS-lookup
// budget; exotic macros are treated as neutral.
package spf

import (
	"fmt"
	"net"
	"strings"
)

// Result is an SPF evaluation outcome.
type Result string

const (
	Pass      Result = "pass"
	Fail      Result = "fail"
	SoftFail  Result = "softfail"
	Neutral   Result = "neutral"
	None      Result = "none"
	TempError Result = "temperror"
	PermError Result = "permerror"
)

const maxLookups = 10

// resolver abstracts DNS so tests can stub it.
type resolver interface {
	LookupTXT(string) ([]string, error)
	LookupIP(string) ([]net.IP, error)
	LookupMX(string) ([]*net.MX, error)
}

type netResolver struct{}

func (netResolver) LookupTXT(n string) ([]string, error) { return net.LookupTXT(n) }
func (netResolver) LookupIP(n string) ([]net.IP, error)  { return net.LookupIP(n) }
func (netResolver) LookupMX(n string) ([]*net.MX, error) { return net.LookupMX(n) }

// Check evaluates the SPF policy of mailFromDomain for the given client IP.
func Check(ip net.IP, mailFromDomain string) (Result, string) {
	if mailFromDomain == "" || ip == nil {
		return None, "no domain or ip"
	}
	e := &evaluator{r: netResolver{}}
	res := e.check(ip, mailFromDomain)
	return res, e.reason
}

type evaluator struct {
	r       resolver
	lookups int
	reason  string
}

func (e *evaluator) check(ip net.IP, domain string) Result {
	if e.lookups++; e.lookups > maxLookups {
		e.reason = "lookup limit exceeded"
		return PermError
	}
	txts, err := e.r.LookupTXT(domain)
	if err != nil {
		e.reason = "txt lookup failed: " + err.Error()
		return TempError
	}
	var record string
	for _, t := range txts {
		if strings.HasPrefix(strings.ToLower(t), "v=spf1") {
			record = t
			break
		}
	}
	if record == "" {
		e.reason = "no spf record for " + domain
		return None
	}
	for _, term := range strings.Fields(record)[1:] {
		qual := byte('+')
		switch term[0] {
		case '+', '-', '~', '?':
			qual = term[0]
			term = term[1:]
		}
		mech, arg, _ := strings.Cut(term, ":")
		switch strings.ToLower(mech) {
		case "all":
			e.reason = "matched all"
			return qualify(qual)
		case "ip4", "ip6":
			if cidrMatch(ip, arg) {
				e.reason = mech + " match " + arg
				return qualify(qual)
			}
		case "a":
			if e.aMatch(ip, orDomain(arg, domain)) {
				e.reason = "a match"
				return qualify(qual)
			}
		case "mx":
			if e.mxMatch(ip, orDomain(arg, domain)) {
				e.reason = "mx match"
				return qualify(qual)
			}
		case "include":
			if r := e.check(ip, arg); r == Pass {
				e.reason = "include " + arg + " pass"
				return qualify(qual)
			}
		case "redirect":
			return e.check(ip, arg)
		}
	}
	e.reason = "no mechanism matched (default neutral)"
	return Neutral
}

func qualify(q byte) Result {
	switch q {
	case '-':
		return Fail
	case '~':
		return SoftFail
	case '?':
		return Neutral
	default:
		return Pass
	}
}

func orDomain(arg, def string) string {
	if arg == "" {
		return def
	}
	return arg
}

func cidrMatch(ip net.IP, spec string) bool {
	if !strings.Contains(spec, "/") {
		return ip.Equal(net.ParseIP(spec))
	}
	_, n, err := net.ParseCIDR(spec)
	if err != nil {
		return false
	}
	return n.Contains(ip)
}

func (e *evaluator) aMatch(ip net.IP, host string) bool {
	e.lookups++
	ips, err := e.r.LookupIP(host)
	if err != nil {
		return false
	}
	for _, a := range ips {
		if a.Equal(ip) {
			return true
		}
	}
	return false
}

func (e *evaluator) mxMatch(ip net.IP, domain string) bool {
	e.lookups++
	mxs, err := e.r.LookupMX(domain)
	if err != nil {
		return false
	}
	for _, mx := range mxs {
		if e.aMatch(ip, strings.TrimSuffix(mx.Host, ".")) {
			return true
		}
	}
	return false
}

// AuthResults renders an Authentication-Results fragment for the header.
func AuthResults(host string, r Result, domain string) string {
	return fmt.Sprintf("%s; spf=%s smtp.mailfrom=%s", host, r, domain)
}

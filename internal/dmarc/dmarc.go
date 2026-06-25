// Package dmarc implements a minimal DMARC (RFC 7489) policy check: it fetches
// the _dmarc record for the From: domain and applies disposition based on SPF
// and DKIM alignment (relaxed mode).
package dmarc

import (
	"net"
	"strings"
)

// Disposition is the action DMARC recommends.
type Disposition string

const (
	None       Disposition = "none"
	Quarantine Disposition = "quarantine"
	Reject     Disposition = "reject"
)

// Result captures the DMARC evaluation.
type Result struct {
	Found       bool
	Policy      Disposition
	Aligned     bool
	SPFAligned  bool
	DKIMAligned bool
	Reason      string
}

// Evaluate applies the From-domain DMARC policy.
//
// spfPass/spfDomain come from the SPF check (envelope MAIL FROM domain);
// dkimPass/dkimDomain come from the verified DKIM signature (d= tag).
func Evaluate(fromDomain string, spfPass bool, spfDomain string, dkimPass bool, dkimDomain string) Result {
	res := Result{Policy: None}
	rec := lookup(fromDomain)
	if rec == "" {
		res.Reason = "no DMARC record"
		return res
	}
	res.Found = true
	tags := parseTags(rec)
	if p, ok := tags["p"]; ok {
		res.Policy = Disposition(p)
	}
	res.SPFAligned = spfPass && aligned(fromDomain, spfDomain)
	res.DKIMAligned = dkimPass && aligned(fromDomain, dkimDomain)
	res.Aligned = res.SPFAligned || res.DKIMAligned
	if res.Aligned {
		res.Reason = "aligned (spf=" + b(res.SPFAligned) + " dkim=" + b(res.DKIMAligned) + ")"
	} else {
		res.Reason = "no aligned authenticated identifier; policy " + string(res.Policy)
	}
	return res
}

// Disposition resolves the action to take for a message.
func (r Result) Disposition() Disposition {
	if !r.Found || r.Aligned {
		return None
	}
	return r.Policy
}

func lookup(domain string) string {
	txts, err := net.LookupTXT("_dmarc." + domain)
	if err != nil {
		return ""
	}
	for _, t := range txts {
		if strings.HasPrefix(strings.ToLower(t), "v=dmarc1") {
			return t
		}
	}
	return ""
}

// aligned implements relaxed alignment: equal or one is the organizational
// parent of the other (a simple registrable-domain suffix comparison).
func aligned(from, other string) bool {
	from, other = strings.ToLower(from), strings.ToLower(other)
	if from == other || other == "" {
		return from == other
	}
	return strings.HasSuffix(other, "."+from) || strings.HasSuffix(from, "."+other)
}

func parseTags(s string) map[string]string {
	out := map[string]string{}
	for _, part := range strings.Split(s, ";") {
		k, v, ok := strings.Cut(strings.TrimSpace(part), "=")
		if ok {
			out[strings.TrimSpace(k)] = strings.TrimSpace(v)
		}
	}
	return out
}

func b(v bool) string {
	if v {
		return "pass"
	}
	return "fail"
}

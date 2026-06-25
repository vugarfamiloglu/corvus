// Package spam scores inbound messages from authentication signals and a few
// lightweight content heuristics. A score at or above the threshold routes the
// message to the Junk folder / quarantine.
package spam

import (
	"regexp"
	"strings"
)

// Signals are the inputs gathered by the SMTP server for one message.
type Signals struct {
	SPFPass     bool
	SPFNone     bool
	DKIMValid   bool
	DMARCAlign  bool
	HasPTR      bool
	DNSBLHits   int
	Body        []byte
	SubjectUTF8 string
}

// Verdict is the scoring outcome.
type Verdict struct {
	Score   float64
	Reasons []string
	IsSpam  bool
}

var (
	reAllCaps  = regexp.MustCompile(`\b[A-Z]{6,}\b`)
	spamPhrases = []string{"viagra", "free money", "you won", "click here", "act now", "limited offer", "crypto giveaway", "wire transfer", "nigerian prince"}
)

// Score evaluates the signals against the threshold.
func Score(s Signals, threshold float64) Verdict {
	v := Verdict{}
	add := func(pts float64, why string) {
		v.Score += pts
		v.Reasons = append(v.Reasons, why)
	}
	if !s.SPFPass && !s.SPFNone {
		add(2.0, "SPF did not pass")
	}
	if !s.DKIMValid {
		add(1.5, "DKIM not valid")
	}
	if !s.DMARCAlign {
		add(1.0, "DMARC not aligned")
	}
	if !s.HasPTR {
		add(1.0, "no valid PTR/rDNS")
	}
	if s.DNSBLHits > 0 {
		add(float64(s.DNSBLHits)*3.0, "listed on DNSBL")
	}
	body := strings.ToLower(string(s.Body))
	for _, p := range spamPhrases {
		if strings.Contains(body, p) {
			add(1.5, "spam phrase: "+p)
		}
	}
	if reAllCaps.MatchString(s.SubjectUTF8) {
		add(0.5, "shouting subject")
	}
	v.IsSpam = v.Score >= threshold
	return v
}

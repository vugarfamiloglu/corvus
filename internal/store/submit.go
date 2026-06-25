package store

import (
	"crypto/sha256"

	"github.com/vugarfamiloglu/corvus/internal/dkim"
)

// Submit DKIM-signs a raw message and routes it: local recipients are delivered
// to their INBOX, external recipients are queued for outbound delivery, and a
// copy is filed in the sender's Sent folder. Used by the webmail composer.
func (s *Store) Submit(from string, recipients []string, raw []byte) error {
	_, domain, _ := splitAddress(from)
	signed := raw
	if key, err := s.GetDKIMByDomainName(domain); err == nil {
		if out, err := dkim.Sign(key.PrivateKey, domain, key.Selector, raw); err == nil {
			signed = out
		}
	}
	for _, rcpt := range recipients {
		locals, externals, ok := s.ResolveRecipient(rcpt)
		if ok && len(locals) > 0 {
			for _, l := range locals {
				_ = s.DeliverLocal(l, signed, "", "INBOX")
			}
			for _, e := range externals {
				_ = s.Enqueue(from, e, signed, true)
			}
		} else {
			_ = s.Enqueue(from, rcpt, signed, true)
		}
	}
	_ = s.DeliverLocal(from, signed, `\Seen`, "Sent")
	return nil
}

// HMACKey derives a stable key for signing web session cookies from the vault
// key, so sessions survive restarts without a separate secret.
func (s *Store) HMACKey() []byte {
	h := sha256.Sum256(append([]byte("corvus-web-session\x00"), s.vaultKey...))
	return h[:]
}

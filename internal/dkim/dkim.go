// Package dkim implements DKIM (RFC 6376) RSA-SHA256 signing and verification
// with relaxed/relaxed canonicalization, written from scratch on top of the Go
// standard crypto library.
package dkim

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"fmt"
	"net"
	"strings"
)

// DefaultSignedHeaders are the headers Corvus signs on outbound mail.
var DefaultSignedHeaders = []string{"from", "to", "cc", "subject", "date", "message-id", "mime-version", "content-type"}

// GenerateKey creates a 2048-bit RSA key, returning the private key as PKCS#1
// PEM and the public key as base64 DER (the value for the DNS TXT record).
func GenerateKey() (privPEM []byte, pubBase64 string, err error) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return nil, "", fmt.Errorf("generate rsa key: %w", err)
	}
	privPEM = pem.EncodeToMemory(&pem.Block{
		Type:  "RSA PRIVATE KEY",
		Bytes: x509.MarshalPKCS1PrivateKey(key),
	})
	pubDER, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if err != nil {
		return nil, "", err
	}
	return privPEM, base64.StdEncoding.EncodeToString(pubDER), nil
}

// DNSRecord returns the full TXT value to publish at selector._domainkey.<domain>.
func DNSRecord(pubBase64 string) string {
	return "v=DKIM1; k=rsa; p=" + pubBase64
}

func parsePrivateKey(privPEM []byte) (*rsa.PrivateKey, error) {
	block, _ := pem.Decode(privPEM)
	if block == nil {
		return nil, fmt.Errorf("invalid PEM")
	}
	return x509.ParsePKCS1PrivateKey(block.Bytes)
}

// header is a parsed raw header (original line, lowercase name).
type header struct {
	name string
	raw  string
}

// splitHeaders parses the header block into ordered headers, handling folding.
func splitHeaders(raw []byte) (headers []header, body []byte) {
	s := normalizeCRLF(string(raw))
	idx := strings.Index(s, "\r\n\r\n")
	headPart := s
	if idx >= 0 {
		headPart = s[:idx]
		body = []byte(s[idx+4:])
	}
	lines := strings.Split(headPart, "\r\n")
	var cur string
	flush := func() {
		if cur == "" {
			return
		}
		name := cur
		if c := strings.IndexByte(cur, ':'); c >= 0 {
			name = cur[:c]
		}
		headers = append(headers, header{name: strings.ToLower(strings.TrimSpace(name)), raw: cur})
		cur = ""
	}
	for _, ln := range lines {
		if len(ln) > 0 && (ln[0] == ' ' || ln[0] == '\t') {
			cur += "\r\n" + ln // keep folding for now
			continue
		}
		flush()
		cur = ln
	}
	flush()
	return headers, body
}

func normalizeCRLF(s string) string {
	s = strings.ReplaceAll(s, "\r\n", "\n")
	return strings.ReplaceAll(s, "\n", "\r\n")
}

// canonHeaderRelaxed canonicalizes one header per RFC 6376 §3.4.2.
func canonHeaderRelaxed(name, raw string) string {
	colon := strings.IndexByte(raw, ':')
	value := ""
	if colon >= 0 {
		value = raw[colon+1:]
	}
	value = strings.ReplaceAll(value, "\r\n", "") // unfold
	value = collapseWSP(value)
	value = strings.TrimSpace(value)
	return name + ":" + value
}

// canonBodyRelaxed canonicalizes the body per RFC 6376 §3.4.4.
func canonBodyRelaxed(body []byte) []byte {
	s := normalizeCRLF(string(body))
	lines := strings.Split(s, "\r\n")
	for i, ln := range lines {
		ln = strings.TrimRight(ln, " \t")
		lines[i] = collapseWSP(ln)
	}
	out := strings.Join(lines, "\r\n")
	out = strings.TrimRight(out, "\r\n")
	if out == "" {
		return []byte{}
	}
	return []byte(out + "\r\n")
}

func collapseWSP(s string) string {
	var b strings.Builder
	prevWSP := false
	for _, r := range s {
		if r == ' ' || r == '\t' {
			if !prevWSP {
				b.WriteByte(' ')
			}
			prevWSP = true
			continue
		}
		b.WriteRune(r)
		prevWSP = false
	}
	return b.String()
}

// Sign signs raw and returns the message with a DKIM-Signature header prepended.
func Sign(privPEM []byte, domain, selector string, raw []byte) ([]byte, error) {
	key, err := parsePrivateKey(privPEM)
	if err != nil {
		return nil, fmt.Errorf("parse dkim key: %w", err)
	}
	headers, body := splitHeaders(raw)

	bh := sha256.Sum256(canonBodyRelaxed(body))
	bhB64 := base64.StdEncoding.EncodeToString(bh[:])

	// Determine which signed headers are present (in order).
	var hList []string
	index := map[string]string{}
	for _, h := range headers {
		if _, seen := index[h.name]; !seen {
			index[h.name] = h.raw
		}
	}
	for _, want := range DefaultSignedHeaders {
		if _, ok := index[want]; ok {
			hList = append(hList, want)
		}
	}

	dkimHeader := fmt.Sprintf("v=1; a=rsa-sha256; c=relaxed/relaxed; d=%s; s=%s; h=%s; bh=%s; b=",
		domain, selector, strings.Join(hList, ":"), bhB64)

	// Build the canonical header block being signed.
	var canon strings.Builder
	for _, name := range hList {
		canon.WriteString(canonHeaderRelaxed(name, index[name]))
		canon.WriteString("\r\n")
	}
	// The DKIM-Signature header itself, with empty b=, no trailing CRLF.
	canon.WriteString(canonHeaderRelaxed("dkim-signature", "dkim-signature:"+dkimHeader))

	hashed := sha256.Sum256([]byte(canon.String()))
	sig, err := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, hashed[:])
	if err != nil {
		return nil, fmt.Errorf("sign: %w", err)
	}
	full := "DKIM-Signature: " + dkimHeader + base64.StdEncoding.EncodeToString(sig) + "\r\n"
	return append([]byte(full), normalizeBytesCRLF(raw)...), nil
}

func normalizeBytesCRLF(b []byte) []byte { return []byte(normalizeCRLF(string(b))) }

// VerifyWithKey verifies a signed message against a known RSA public key. It is
// used by tests and by the inbound path after the key is fetched from DNS.
func VerifyWithKey(pub *rsa.PublicKey, raw []byte) error {
	headers, body := splitHeaders(raw)
	var sigRaw string
	for _, h := range headers {
		if h.name == "dkim-signature" {
			sigRaw = h.raw
			break
		}
	}
	if sigRaw == "" {
		return fmt.Errorf("no DKIM-Signature header")
	}
	tags := parseTags(sigRaw)
	bh := sha256.Sum256(canonBodyRelaxed(body))
	if base64.StdEncoding.EncodeToString(bh[:]) != tags["bh"] {
		return fmt.Errorf("body hash mismatch")
	}
	signedNames := strings.Split(tags["h"], ":")
	index := map[string]string{}
	for _, h := range headers {
		if h.name == "dkim-signature" {
			continue
		}
		if _, seen := index[h.name]; !seen {
			index[h.name] = h.raw
		}
	}
	var canon strings.Builder
	for _, name := range signedNames {
		name = strings.ToLower(strings.TrimSpace(name))
		if raw, ok := index[name]; ok {
			canon.WriteString(canonHeaderRelaxed(name, raw))
			canon.WriteString("\r\n")
		}
	}
	stripped := stripBValue(sigRaw)
	canon.WriteString(canonHeaderRelaxed("dkim-signature", stripped))

	sig, err := base64.StdEncoding.DecodeString(strings.Join(strings.Fields(tags["b"]), ""))
	if err != nil {
		return fmt.Errorf("decode signature: %w", err)
	}
	hashed := sha256.Sum256([]byte(canon.String()))
	return rsa.VerifyPKCS1v15(pub, crypto.SHA256, hashed[:], sig)
}

// Verify checks a message's DKIM signature, fetching the public key from DNS.
func Verify(raw []byte) error {
	headers, _ := splitHeaders(raw)
	var sigRaw string
	for _, h := range headers {
		if h.name == "dkim-signature" {
			sigRaw = h.raw
			break
		}
	}
	if sigRaw == "" {
		return fmt.Errorf("no DKIM-Signature header")
	}
	tags := parseTags(sigRaw)
	pub, err := lookupKey(tags["s"], tags["d"])
	if err != nil {
		return fmt.Errorf("dns key lookup: %w", err)
	}
	return VerifyWithKey(pub, raw)
}

func lookupKey(selector, domain string) (*rsa.PublicKey, error) {
	if selector == "" || domain == "" {
		return nil, fmt.Errorf("missing selector/domain")
	}
	txts, err := net.LookupTXT(selector + "._domainkey." + domain)
	if err != nil {
		return nil, err
	}
	joined := strings.Join(txts, "")
	tags := parseTags(joined)
	der, err := base64.StdEncoding.DecodeString(tags["p"])
	if err != nil {
		return nil, err
	}
	pub, err := x509.ParsePKIXPublicKey(der)
	if err != nil {
		return nil, err
	}
	rp, ok := pub.(*rsa.PublicKey)
	if !ok {
		return nil, fmt.Errorf("not an RSA key")
	}
	return rp, nil
}

func parseTags(s string) map[string]string {
	if c := strings.IndexByte(s, ':'); c >= 0 && strings.HasPrefix(strings.ToLower(s), "dkim-signature") {
		s = s[c+1:]
	}
	out := map[string]string{}
	for _, part := range strings.Split(s, ";") {
		part = strings.TrimSpace(strings.ReplaceAll(part, "\r\n", ""))
		if eq := strings.IndexByte(part, '='); eq >= 0 {
			k := strings.TrimSpace(part[:eq])
			v := strings.TrimSpace(part[eq+1:])
			out[k] = v
		}
	}
	return out
}

// stripBValue blanks the b= tag value (keeping the tag) for signature canon.
func stripBValue(sigRaw string) string {
	colon := strings.IndexByte(sigRaw, ':')
	body := sigRaw
	if colon >= 0 {
		body = sigRaw[colon+1:]
	}
	parts := strings.Split(body, ";")
	for i, p := range parts {
		trimmed := strings.TrimSpace(strings.ReplaceAll(p, "\r\n", ""))
		if strings.HasPrefix(trimmed, "b=") {
			parts[i] = " b="
		}
	}
	return "dkim-signature:" + strings.Join(parts, ";")
}

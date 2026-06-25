package dkim

import (
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"testing"
)

func TestSignAndVerifyRoundTrip(t *testing.T) {
	priv, pubB64, err := GenerateKey()
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	der, err := base64.StdEncoding.DecodeString(pubB64)
	if err != nil {
		t.Fatalf("decode pub: %v", err)
	}
	pub, err := x509.ParsePKIXPublicKey(der)
	if err != nil {
		t.Fatalf("parse pub: %v", err)
	}
	raw := []byte("From: Alice <alice@example.com>\r\n" +
		"To: Bob <bob@example.com>\r\n" +
		"Subject: Hello\r\n" +
		"Date: Mon, 01 Jan 2026 09:00:00 +0000\r\n" +
		"Message-ID: <1@example.com>\r\n" +
		"\r\n" +
		"Hello, world.\r\nSecond line.\r\n")

	signed, err := Sign(priv, "example.com", "cv1", raw)
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}
	if err := VerifyWithKey(pub.(*rsa.PublicKey), signed); err != nil {
		t.Fatalf("VerifyWithKey: %v", err)
	}
}

func TestVerifyFailsOnTamper(t *testing.T) {
	priv, pubB64, _ := GenerateKey()
	der, _ := base64.StdEncoding.DecodeString(pubB64)
	pub, _ := x509.ParsePKIXPublicKey(der)
	raw := []byte("From: a@example.com\r\nSubject: x\r\n\r\nbody\r\n")
	signed, _ := Sign(priv, "example.com", "cv1", raw)
	tampered := append([]byte{}, signed...)
	tampered = append(tampered, []byte("injected\r\n")...)
	if err := VerifyWithKey(pub.(*rsa.PublicKey), tampered); err == nil {
		t.Fatal("expected verification to fail on tampered body")
	}
}

func TestCanonBodyRelaxed(t *testing.T) {
	got := string(canonBodyRelaxed([]byte("a  b \r\nc\r\n\r\n\r\n")))
	want := "a b\r\nc\r\n"
	if got != want {
		t.Fatalf("canonBodyRelaxed = %q, want %q", got, want)
	}
}

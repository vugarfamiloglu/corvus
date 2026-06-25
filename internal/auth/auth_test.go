package auth

import (
	"encoding/base64"
	"testing"
)

func TestHashAndVerify(t *testing.T) {
	hash, err := HashPassword("Corvus2026!")
	if err != nil {
		t.Fatalf("HashPassword: %v", err)
	}
	if !VerifyPassword(hash, "Corvus2026!") {
		t.Fatal("correct password rejected")
	}
	if VerifyPassword(hash, "wrong") {
		t.Fatal("wrong password accepted")
	}
}

func TestVerifyRejectsMalformed(t *testing.T) {
	if VerifyPassword("not-a-hash", "x") {
		t.Fatal("malformed hash accepted")
	}
}

func TestDecodePlain(t *testing.T) {
	token := base64.StdEncoding.EncodeToString([]byte("\x00alice@example.com\x00secret"))
	login, pass, err := DecodePlain(token)
	if err != nil {
		t.Fatalf("DecodePlain: %v", err)
	}
	if login != "alice@example.com" || pass != "secret" {
		t.Fatalf("got %q/%q", login, pass)
	}
	if _, _, err := DecodePlain("###"); err == nil {
		t.Fatal("expected error on bad base64")
	}
}

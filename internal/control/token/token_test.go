package token

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestSignVerifyAndErrors(t *testing.T) {
	pub, priv, err := GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	s, err := NewSigner(priv)
	if err != nil {
		t.Fatal(err)
	}
	v, err := NewVerifier(pub)
	if err != nil {
		t.Fatal(err)
	}
	tok, err := s.Sign(Claims{
		Type: TypeSandbox, Tenant: "t1", SandboxID: "sb1", Scopes: []string{ScopeExec},
		IssuedAt: time.Now().Unix(), ExpiresAt: time.Now().Add(time.Minute).Unix(),
	})
	if err != nil {
		t.Fatal(err)
	}
	got, err := v.Verify(tok)
	if err != nil {
		t.Fatalf("Verify: %v", err)
	}
	if got.Type != TypeSandbox || got.Tenant != "t1" || got.SandboxID != "sb1" || !got.HasScope(ScopeExec) || got.ID == "" {
		t.Fatalf("claims mismatch: %+v", got)
	}
	if got.HasScope(ScopeAdmin) {
		t.Error("unexpected admin scope")
	}
	// Tampered payload.
	tampered := tok[:len(tok)-2] + "aa"
	if _, err := v.Verify(tampered); !errors.Is(err, ErrInvalid) {
		t.Errorf("tampered err=%v, want ErrInvalid", err)
	}
	// Wrong key.
	_, priv2, _ := GenerateKey()
	s2, _ := NewSigner(priv2)
	tok2, _ := s2.Sign(Claims{Type: TypeSandbox, ExpiresAt: time.Now().Add(time.Minute).Unix()})
	if _, err := v.Verify(tok2); !errors.Is(err, ErrInvalid) {
		t.Errorf("wrong key err=%v, want ErrInvalid", err)
	}
	// Expired.
	exp, _ := s.Sign(Claims{Type: TypeSandbox, ExpiresAt: time.Now().Add(-time.Second).Unix()})
	if _, err := v.Verify(exp); !errors.Is(err, ErrExpired) {
		t.Errorf("expired err=%v, want ErrExpired", err)
	}
	// malformed
	for _, bad := range []string{"", "a.b", "a.b.c.d", "notbase64.xxx.yyy"} {
		if _, err := v.Verify(bad); err == nil {
			t.Errorf("Verify(%q) succeeded", bad)
		}
	}
	// Issued-at far in the future (beyond clock skew) is rejected.
	futureIat, err := s.Sign(Claims{Type: TypeSandbox, IssuedAt: time.Now().Add(10 * time.Minute).Unix(), ExpiresAt: time.Now().Add(time.Hour).Unix()})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := v.Verify(futureIat); !errors.Is(err, ErrInvalid) {
		t.Errorf("future iat err=%v, want ErrInvalid", err)
	}
	// Not-before in the future is rejected.
	futureNbf, err := s.Sign(Claims{Type: TypeSandbox, NotBefore: time.Now().Add(10 * time.Minute).Unix(), ExpiresAt: time.Now().Add(time.Hour).Unix()})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := v.Verify(futureNbf); !errors.Is(err, ErrInvalid) {
		t.Errorf("future nbf err=%v, want ErrInvalid", err)
	}
	// Missing type/exp on sign.
	if _, err := s.Sign(Claims{Type: TypeSandbox}); err == nil {
		t.Error("Sign without exp should fail")
	}
	if _, err := s.Sign(Claims{ExpiresAt: time.Now().Add(time.Minute).Unix()}); err == nil {
		t.Error("Sign without typ should fail")
	}
}

func TestPublicKeyEncoding(t *testing.T) {
	pub, _, _ := GenerateKey()
	enc := PublicKeyBase64(pub)
	got, err := ParsePublicKeyBase64(enc)
	if err != nil || string(got) != string(pub) {
		t.Fatalf("roundtrip err=%v", err)
	}
	if _, err := ParsePublicKeyBase64("short"); err == nil {
		t.Error("invalid key should fail")
	}
}

func TestLoadOrGenerateSignerPersistsKey(t *testing.T) {
	path := filepath.Join(t.TempDir(), "keys", "jwt.pem")
	s1, err := LoadOrGenerateSigner(path)
	if err != nil {
		t.Fatal(err)
	}
	fi, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Perm()&0o077 != 0 {
		t.Errorf("private key permissions = %o, want 0600", fi.Mode().Perm())
	}
	s2, err := LoadOrGenerateSigner(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(s1.PublicKey()) != string(s2.PublicKey()) {
		t.Error("reloaded key differs")
	}
	// Token signed by s1 verifies with s2.
	tok, _ := s1.Sign(Claims{Type: TypeWorker, WorkerID: "w1", ExpiresAt: time.Now().Add(time.Minute).Unix()})
	if _, err := s2.Verifier().Verify(tok); err != nil {
		t.Errorf("verify with reloaded key: %v", err)
	}
	// Ephemeral signer works.
	if _, err := LoadOrGenerateSigner(""); err != nil {
		t.Errorf("ephemeral signer: %v", err)
	}
}

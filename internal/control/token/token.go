// Package token implements the Ed25519 JWT tokens used for short-lived
// sandbox tokens, CP->worker internal tokens and worker agent tokens.
package token

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
)

const (
	TypeSandbox  = "sandbox"
	TypeInternal = "internal"
	TypeWorker   = "worker"

	ScopeExec        = "exec"
	ScopeSandboxRW   = "sandbox:rw"
	ScopePolicyWrite = "policy:write"
	ScopeAdmin       = "admin"
	ScopeWorker      = "worker"
	ScopeInternal    = "internal"
)

var (
	ErrInvalid = errors.New("token: invalid")
	ErrExpired = errors.New("token: expired")
)

// Claims is the JWT payload.
type Claims struct {
	Type      string   `json:"typ"`
	Tenant    string   `json:"tenant,omitempty"`
	SandboxID string   `json:"sandbox_id,omitempty"`
	Subject   string   `json:"sub,omitempty"`
	WorkerID  string   `json:"worker_id,omitempty"`
	Scopes    []string `json:"scopes,omitempty"`
	IssuedAt  int64    `json:"iat"`
	NotBefore int64    `json:"nbf,omitempty"`
	ExpiresAt int64    `json:"exp"`
	ID        string   `json:"jti,omitempty"`
}

func (c Claims) HasScope(scope string) bool {
	for _, s := range c.Scopes {
		if s == scope || s == ScopeAdmin {
			return true
		}
	}
	return false
}

type jwtHeader struct {
	Alg string `json:"alg"`
	Typ string `json:"typ"`
}

// Signer signs JWTs with an Ed25519 private key.
type Signer struct {
	priv ed25519.PrivateKey
	pub  ed25519.PublicKey
}

// Verifier verifies JWTs with an Ed25519 public key.
type Verifier struct {
	pub ed25519.PublicKey
}

// GenerateKey returns a fresh Ed25519 key pair.
func GenerateKey() (ed25519.PublicKey, ed25519.PrivateKey, error) {
	return ed25519.GenerateKey(rand.Reader)
}

// NewSigner wraps a private key.
func NewSigner(priv ed25519.PrivateKey) (*Signer, error) {
	if len(priv) != ed25519.PrivateKeySize {
		return nil, fmt.Errorf("token: invalid private key length %d", len(priv))
	}
	pub := priv.Public().(ed25519.PublicKey)
	return &Signer{priv: priv, pub: pub}, nil
}

// NewVerifier wraps a public key.
func NewVerifier(pub ed25519.PublicKey) (*Verifier, error) {
	if len(pub) != ed25519.PublicKeySize {
		return nil, fmt.Errorf("token: invalid public key length %d", len(pub))
	}
	return &Verifier{pub: pub}, nil
}

// PublicKey returns the signer's public key.
func (s *Signer) PublicKey() ed25519.PublicKey { return s.pub }

// Verifier returns a Verifier for the signer's public key.
func (s *Signer) Verifier() *Verifier { return &Verifier{pub: s.pub} }

// PublicKeyBase64 encodes a public key for registration responses/config.
func PublicKeyBase64(pub ed25519.PublicKey) string {
	return base64.RawStdEncoding.EncodeToString(pub)
}

// ParsePublicKeyBase64 decodes a base64 (raw or padded) public key.
func ParsePublicKeyBase64(s string) (ed25519.PublicKey, error) {
	s = strings.TrimSpace(s)
	if b, err := base64.RawStdEncoding.DecodeString(s); err == nil && len(b) == ed25519.PublicKeySize {
		return ed25519.PublicKey(b), nil
	}
	b, err := base64.StdEncoding.DecodeString(s)
	if err != nil || len(b) != ed25519.PublicKeySize {
		return nil, fmt.Errorf("token: invalid public key encoding")
	}
	return ed25519.PublicKey(b), nil
}

func b64(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

// Sign encodes and signs claims. If ID is empty a random jti is generated.
func (s *Signer) Sign(c Claims) (string, error) {
	if c.Type == "" {
		return "", errors.New("token: claims missing typ")
	}
	now := time.Now().Unix()
	if c.IssuedAt == 0 {
		c.IssuedAt = now
	}
	if c.ExpiresAt == 0 {
		return "", errors.New("token: claims missing exp")
	}
	if c.ID == "" {
		var b [8]byte
		if _, err := rand.Read(b[:]); err != nil {
			return "", err
		}
		c.ID = hex.EncodeToString(b[:])
	}
	hdr, _ := json.Marshal(jwtHeader{Alg: "EdDSA", Typ: "JWT"})
	payload, err := json.Marshal(c)
	if err != nil {
		return "", err
	}
	signingInput := b64(hdr) + "." + b64(payload)
	sig := ed25519.Sign(s.priv, []byte(signingInput))
	return signingInput + "." + b64(sig), nil
}

// Verify checks signature, algorithm and expiration.
func (v *Verifier) Verify(tok string) (Claims, error) {
	var c Claims
	parts := strings.Split(tok, ".")
	if len(parts) != 3 {
		return c, ErrInvalid
	}
	hdrRaw, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return c, ErrInvalid
	}
	var hdr jwtHeader
	if err := json.Unmarshal(hdrRaw, &hdr); err != nil || hdr.Alg != "EdDSA" {
		return c, ErrInvalid
	}
	sig, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil || len(sig) != ed25519.SignatureSize {
		return c, ErrInvalid
	}
	if !ed25519.Verify(v.pub, []byte(parts[0]+"."+parts[1]), sig) {
		return c, ErrInvalid
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return c, ErrInvalid
	}
	if err := json.Unmarshal(payload, &c); err != nil {
		return c, ErrInvalid
	}
	if c.Type == "" || c.ExpiresAt == 0 {
		return c, ErrInvalid
	}
	now := time.Now().Unix()
	const clockSkew = 60 // seconds of tolerated clock skew
	if c.IssuedAt == 0 || c.IssuedAt > now+clockSkew {
		return c, ErrInvalid
	}
	if c.NotBefore > now+clockSkew {
		return c, ErrInvalid
	}
	if now >= c.ExpiresAt {
		return c, ErrExpired
	}
	if c.ExpiresAt <= c.IssuedAt {
		return c, ErrInvalid
	}
	return c, nil
}

// SavePrivateKeyPEM writes an Ed25519 private key in PKCS#8 PEM format (0600).
func SavePrivateKeyPEM(path string, priv ed25519.PrivateKey) error {
	der, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		return err
	}
	data := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// LoadPrivateKeyPEM reads an Ed25519 private key from a PKCS#8 PEM file.
func LoadPrivateKeyPEM(path string) (ed25519.PrivateKey, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	block, _ := pem.Decode(data)
	if block == nil {
		return nil, errors.New("token: invalid PEM")
	}
	key, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, err
	}
	priv, ok := key.(ed25519.PrivateKey)
	if !ok {
		return nil, errors.New("token: PEM key is not Ed25519")
	}
	return priv, nil
}

// LoadOrGenerateSigner loads the PKCS#8 PEM key at path or generates and
// persists one if the file does not exist. An empty path generates an
// ephemeral key.
func LoadOrGenerateSigner(path string) (*Signer, error) {
	if path == "" {
		_, priv, err := GenerateKey()
		if err != nil {
			return nil, err
		}
		return NewSigner(priv)
	}
	if _, err := os.Stat(path); err == nil {
		priv, err := LoadPrivateKeyPEM(path)
		if err != nil {
			return nil, err
		}
		return NewSigner(priv)
	} else if !os.IsNotExist(err) {
		return nil, err
	}
	_, priv, err := GenerateKey()
	if err != nil {
		return nil, err
	}
	if err := SavePrivateKeyPEM(path, priv); err != nil {
		return nil, err
	}
	return NewSigner(priv)
}

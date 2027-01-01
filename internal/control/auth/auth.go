// Package auth resolves API keys to tenant principals and enforces scopes.
package auth

import (
	"context"
	"errors"
	"net/http"
	"strings"

	"github.com/axliupore/airlock/internal/control/store"
	"github.com/axliupore/airlock/internal/control/token"
)

var ErrUnauthorized = errors.New("auth: invalid or missing api key")

// Authenticator validates Bearer API keys against hashed keys in the store.
type Authenticator struct {
	Store *store.Store
}

// Bearer extracts a Bearer token from the Authorization header.
func Bearer(r *http.Request) string {
	h := r.Header.Get("Authorization")
	if h == "" {
		return ""
	}
	parts := strings.SplitN(h, " ", 2)
	if len(parts) != 2 || !strings.EqualFold(parts[0], "Bearer") {
		return ""
	}
	return strings.TrimSpace(parts[1])
}

// AuthenticateRequest resolves the request's API key to a Principal.
func (a *Authenticator) AuthenticateRequest(ctx context.Context, r *http.Request) (store.Principal, error) {
	key := Bearer(r)
	if key == "" {
		return store.Principal{}, ErrUnauthorized
	}
	p, err := a.Store.Authenticate(ctx, key)
	if err != nil {
		if errors.Is(err, store.ErrUnauthorized) {
			return store.Principal{}, ErrUnauthorized
		}
		return store.Principal{}, err
	}
	return p, nil
}

// HasScope reports whether p carries scope (admin implies all).
func HasScope(p store.Principal, scope string) bool {
	return p.HasScope(scope)
}

// Scopes supported by API keys.
var (
	ScopeSandboxRW     = token.ScopeSandboxRW
	ScopeApprovalWrite = "approval:write"
	ScopeAuditRead     = "audit:read"
	ScopePolicyWrite   = token.ScopePolicyWrite
	ScopeAdmin         = token.ScopeAdmin
)

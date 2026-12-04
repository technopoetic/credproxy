package resolver

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"

	"github.com/technopoetic/credproxy/internal/config"
	"github.com/technopoetic/credproxy/internal/providers"
)

// dbCredProvider claims the real op:// scheme so lazy database resolution
// exercises the actual credentialURISchemes allowlist rather than a
// test-only scheme the allowlist would (correctly) reject.
type dbCredProvider struct {
	resolved map[string]string
	calls    atomic.Int32
	fail     atomic.Bool
}

func (p *dbCredProvider) Resolve(_ context.Context, uri string) (string, error) {
	p.calls.Add(1)
	if p.fail.Load() {
		return "", errors.New("approval prompt timed out")
	}
	if v, ok := p.resolved[uri]; ok {
		return v, nil
	}
	return "", &providers.UnknownSchemeError{URI: uri}
}

func (p *dbCredProvider) Schemes() []string { return []string{"op"} }

func newDbCredResolver(resolved map[string]string) (*Resolver, *dbCredProvider) {
	cfg := &config.Config{Hosts: map[string]config.HostConfig{"api.trello.com": {}}}
	cfg.SetDefaults()
	p := &dbCredProvider{resolved: resolved}
	reg := providers.NewRegistry()
	reg.Register(p)
	return New(cfg, reg), p
}

// TestResolveDatabaseCredentialPassesThroughPlainPasswords pins that a
// [databases.*] password without a provider URI scheme is returned as-is:
// ordinary fixed passwords must not become failed resolve attempts.
func TestResolveDatabaseCredentialPassesThroughPlainPasswords(t *testing.T) {
	r, p := newDbCredResolver(nil)

	got, err := r.ResolveDatabaseCredential(context.Background(), "fixed-password")
	if err != nil {
		t.Fatalf("plain password must pass through: %v", err)
	}
	if got != "fixed-password" {
		t.Fatalf("got %q, want %q", got, "fixed-password")
	}
	if p.calls.Load() != 0 {
		t.Fatalf("provider called for a plain password (%d times)", p.calls.Load())
	}
}

// TestResolveDatabaseCredentialUsesCache pins that lazy database resolution
// goes through the URI-keyed credential cache: repeated reads within
// cache_ttl hit the provider once, so one 1Password approval covers the
// session.
func TestResolveDatabaseCredentialUsesCache(t *testing.T) {
	r, p := newDbCredResolver(map[string]string{"op://vault/db": "REAL"})

	for i := 0; i < 2; i++ {
		got, err := r.ResolveDatabaseCredential(context.Background(), "op://vault/db")
		if err != nil {
			t.Fatalf("call %d: %v", i+1, err)
		}
		if got != "REAL" {
			t.Fatalf("call %d: got %q, want %q", i+1, got, "REAL")
		}
	}
	if p.calls.Load() != 1 {
		t.Fatalf("provider calls = %d, want 1 (cache bypassed)", p.calls.Load())
	}
}

// TestResolveDatabaseCredentialErrorNotCached pins that a failed lazy
// resolution (e.g. an unapproved 1Password prompt timing out) is not cached:
// the next connection retries the provider instead of failing forever.
func TestResolveDatabaseCredentialErrorNotCached(t *testing.T) {
	r, p := newDbCredResolver(map[string]string{"op://vault/db": "REAL"})

	p.fail.Store(true)
	if _, err := r.ResolveDatabaseCredential(context.Background(), "op://vault/db"); err == nil {
		t.Fatal("expected first resolution to fail")
	}
	p.fail.Store(false)
	got, err := r.ResolveDatabaseCredential(context.Background(), "op://vault/db")
	if err != nil {
		t.Fatalf("second resolution must retry after failure: %v", err)
	}
	if got != "REAL" {
		t.Fatalf("got %q, want %q", got, "REAL")
	}
	if p.calls.Load() != 2 {
		t.Fatalf("provider calls = %d, want 2", p.calls.Load())
	}
}

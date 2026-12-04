package dbrelay

import (
	"context"
	"encoding/binary"
	"io"
	"net"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/technopoetic/credproxy/internal/config"
)

// countingResolver returns a CredentialResolver that counts calls and
// returns the fixed value; fail controls resolution failure.
type countingResolver struct {
	calls atomic.Int32
	fail  atomic.Bool
	value string
}

func (c *countingResolver) resolve(_ context.Context, _ string) (string, error) {
	c.calls.Add(1)
	if c.fail.Load() {
		return "", context.DeadlineExceeded
	}
	return c.value, nil
}

// TestManagerResolvesCredentialsLazily pins the lazy-approval contract:
// starting the manager never resolves credentials (no 1Password prompt at
// wrap startup); the provider is hit only when an authenticated child
// connection first needs the backend, and the resolved value is reused for
// later connections.
func TestManagerResolvesCredentialsLazily(t *testing.T) {
	cfg := &config.Config{
		Databases: map[string]config.DatabaseConfig{
			// Backend port is intentionally unreachable: the point is that
			// resolution fires during the connection attempt, before dialing.
			"mydb": {Engine: "postgres", Host: "127.0.0.1", Port: 59999, User: "u", Password: "op://vault/db", Database: "d", Env: "DATABASE_URL"},
		},
	}
	res := &countingResolver{value: "REAL"}
	m := NewManager(cfg, testLogger(), res.resolve)
	if err := m.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	defer m.Stop()

	if got := res.calls.Load(); got != 0 {
		t.Fatalf("resolver called %d times at Start; resolution must be lazy", got)
	}

	conn, err := net.DialTimeout("tcp", dialAddr(m.Env["DATABASE_URL"]), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	pgHandshake(t, conn, urlPassword(m.Env["DATABASE_URL"]))
	if body := pgExpectError(t, conn); !strings.Contains(body, "upstream connection failed") {
		t.Fatalf("expected sanitized backend error, got %q", body)
	}
	if got := res.calls.Load(); got != 1 {
		t.Fatalf("resolver calls = %d after first connection, want 1", got)
	}

	// Second connection reuses the cached credential: one approval covers
	// the session (within cache_ttl).
	conn2, err := net.DialTimeout("tcp", dialAddr(m.Env["DATABASE_URL"]), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn2.Close()
	pgHandshake(t, conn2, urlPassword(m.Env["DATABASE_URL"]))
	pgExpectError(t, conn2) // backend still unreachable
	if got := res.calls.Load(); got != 1 {
		t.Fatalf("resolver calls = %d after second connection, want 1 (cache broken)", got)
	}
}

// TestManagerResolutionFailureRetries pins that a failed lazy resolution
// (e.g. nobody approved the 1Password prompt in time) fails that child
// connection visibly but is not cached: the next connection retries.
func TestManagerResolutionFailureRetries(t *testing.T) {
	cfg := &config.Config{
		Databases: map[string]config.DatabaseConfig{
			"mydb": {Engine: "postgres", Host: "127.0.0.1", Port: 59999, User: "u", Password: "op://vault/db", Database: "d", Env: "DATABASE_URL"},
		},
	}
	res := &countingResolver{value: "REAL"}
	res.fail.Store(true)
	m := NewManager(cfg, testLogger(), res.resolve)
	if err := m.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	defer m.Stop()

	for i := 0; i < 2; i++ {
		conn, err := net.DialTimeout("tcp", dialAddr(m.Env["DATABASE_URL"]), time.Second)
		if err != nil {
			t.Fatal(err)
		}
		pgHandshake(t, conn, urlPassword(m.Env["DATABASE_URL"]))
		if body := pgExpectError(t, conn); !strings.Contains(body, "upstream connection failed") {
			t.Fatalf("connection %d: expected sanitized backend error, got %q", i+1, body)
		}
		conn.Close()
	}
	if got := res.calls.Load(); got != 2 {
		t.Fatalf("resolver calls = %d, want 2 (failure must not be cached)", got)
	}
}

// pgHandshake drives the relay-side cleartext password handshake: startup
// message, AuthenticationCleartextPassword request, PasswordMessage with the
// session password. Enough to make the relay proceed to backend work.
func pgHandshake(t *testing.T, conn net.Conn, sessionPassword string) {
	t.Helper()
	conn.SetDeadline(time.Now().Add(5 * time.Second))

	startup := binary.BigEndian.AppendUint32(nil, 196608)
	startup = append(startup, "user\x00u\x00database\x00d\x00"...)
	msg := binary.BigEndian.AppendUint32(nil, uint32(len(startup)+4))
	msg = append(msg, startup...)
	if _, err := conn.Write(msg); err != nil {
		t.Fatal(err)
	}

	typ, body := pgReadMessage(t, conn)
	if typ != 'R' || len(body) < 4 || binary.BigEndian.Uint32(body) != 3 {
		t.Fatalf("expected cleartext auth request, got %c", typ)
	}

	pwBody := []byte(sessionPassword)
	pw := append([]byte{'p'}, binary.BigEndian.AppendUint32(nil, uint32(len(pwBody)+4))...)
	pw = append(pw, pwBody...)
	if _, err := conn.Write(pw); err != nil {
		t.Fatal(err)
	}
	conn.SetDeadline(time.Time{})
}

// pgExpectError reads one message and asserts it is a Postgres ErrorResponse,
// returning its text.
func pgExpectError(t *testing.T, conn net.Conn) string {
	t.Helper()
	conn.SetDeadline(time.Now().Add(5 * time.Second))
	typ, body := pgReadMessage(t, conn)
	if typ != 'E' {
		t.Fatalf("expected ErrorResponse ('E'), got %c", typ)
	}
	return string(body)
}

func pgReadMessage(t *testing.T, conn net.Conn) (byte, []byte) {
	t.Helper()
	var hdr [5]byte
	if _, err := io.ReadFull(conn, hdr[:]); err != nil {
		t.Fatal(err)
	}
	n := binary.BigEndian.Uint32(hdr[1:])
	if n < 4 || n > 1<<20 {
		t.Fatalf("bad message length %d", n)
	}
	body := make([]byte, n-4)
	if _, err := io.ReadFull(conn, body); err != nil {
		t.Fatal(err)
	}
	return hdr[0], body
}

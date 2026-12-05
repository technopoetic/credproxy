# credproxy — Advanced Configuration and Internals

Everything beyond the [README](README.md) quickstart: how credproxy works internally, and every configuration surface (profiles, env injection, database relays, security model).

## How It Works

```
$ credproxy opencode
    │
    ├─ Load global config (~/.config/credproxy/config.toml)
    ├─ Load project config (.credproxy.toml from cwd)
    ├─ Start MITM proxy on random port
    ├─ Set HTTPS_PROXY, NO_PROXY, SSL_CERT_FILE, CREDPROXY_TOKEN in child env
    ├─ Strip OP_SERVICE_ACCOUNT_TOKEN, op, bw from child env/PATH
    ├─ Exec child process (opencode)
    │
    │   Agent makes HTTP call to api.unsplash.com
    │   with ?client_id=CREDPROXY_TOKEN
    │       ↓ HTTPS through CONNECT tunnel
    │   credproxy MITM proxy
    │       ↓ terminates TLS, reads plaintext
    │       ↓ matches on host → looks up credential from 1Password
    │       ↓ swaps CREDPROXY_TOKEN → real key
    │       ↓ re-encrypts, forwards to upstream
    │
    └─ When child exits, proxy shuts down
```

credproxy is the parent process. It loads config, starts the proxy, configures the child's environment, runs the agent, and cleans up on exit. No manual env vars, no port management. When the child exits, the proxy dies with it — real credentials only exist in credproxy's memory, for the lifetime of the session.

The sentinel is substituted in headers, query strings, and request bodies. The agent never sees credential *values*. When a host needs a single credential, credproxy resolves the right secret based on the target host and the agent uses `CREDPROXY_TOKEN` for everything. Disambiguating between multiple credentials on one host is the one thing it must be told.

When one host needs more than one secret in a session, declare named credentials alongside the default and reference them with `CREDPROXY_TOKEN:<name>`:

```toml
[hosts."api.trello.com"]
credential = "op://Personal/trello-key/value"          # bare CREDPROXY_TOKEN

[hosts."api.trello.com".credentials]
token       = "op://Personal/trello-token/value"       # CREDPROXY_TOKEN:token
agent-token = "op://Work/trello-agent-token/value"     # CREDPROXY_TOKEN:agent-token
```

Names are `[A-Za-z0-9_-]+` and case-sensitive. Credentials are resolved on first use, so an unused named credential never triggers a 1Password prompt.

How a `:word` after the sentinel is read depends on whether the host has named credentials:

- **Host has named credentials:** `:word` must match a configured name. An unmatched name (a typo, or a name dropped by a config overlay) fails the request with a 502, and nothing is sent upstream. The default credential is never substituted in its place.
- **Host has no named credentials:** `:word` is literal text after the default credential. This keeps Basic auth with a fixed password working (`CREDPROXY_TOKEN:x-oauth-basic` becomes `<default>:x-oauth-basic`). If the host has no default credential either, the request fails with a 502.

#### Named sentinel warnings

- **Typos fail closed.** `CREDPROXY_TOKEN:agent_tokn` on a host with named credentials returns a 502 naming the unconfigured credential. Check `credproxy.log` for the name. This also catches a project overlay that redefines the host without repeating a named credential (see the cascade note below).
- **Percent-encoded colons are not recognized.** Only a literal `:` selects a name. Clients that URL-encode query parameters or form bodies (Python `requests` with `params=` or `data=` dicts, `URLSearchParams`, `curl --data-urlencode`) turn `CREDPROXY_TOKEN:token` into `CREDPROXY_TOKEN%3Atoken`, which credproxy reads as the bare sentinel: the default credential is sent with `%3Atoken` appended. Build the query string or body by hand so the colon stays literal, or put named credentials in headers.
- **Fixed Basic-auth passwords and named credentials don't mix.** On a host with named credentials, `CREDPROXY_TOKEN:x-oauth-basic` fails closed unless `x-oauth-basic` is a configured name, and if it is, the suffix selects that credential instead of passing through as the password. Keep fixed-password hosts free of named credentials.
- **Longest name wins.** The name is everything after the colon that matches `[A-Za-z0-9_-]+`. With only `token` configured, `CREDPROXY_TOKEN:token2` is not a reference to `token`; it is an unmatched name and fails closed. Separate the sentinel from following text with a character outside that set.
- **Resolved values are not encoded.** The secret is inserted exactly as stored. A secret containing `&`, `=`, `+`, `#`, `%` or spaces will corrupt a query string or form body. Store such secrets only for header use, or store them already encoded.
- **The agent must be told the names.** The bare sentinel still needs no explanation, but the agent has no way to discover named credentials. List the names it may use (not the `op://` references) in its instructions.

Note on config cascades: `[hosts.*]` entries are whole-entry replacements during cascading merges (global config + the nearest `.credproxy.toml`). A project-level overlay that adds one named credential to a host configured globally replaces that host's entire entry from global config — dropping the global default credential and any other named credentials for that host unless they are also declared in the project overlay. If a dropped default is referenced, the bare sentinel returns a 502 error ("no default credential configured").

### Credential cache and prefetch

Resolved credentials are cached in the proxy's memory, for 5 minutes by default. After that the next request reads the secret again, which can trigger a fresh 1Password prompt. For a long-running wrapped process such as a daemon, keep them for the life of the proxy instead:

```toml
cache_ttl = "session"   # or a duration such as "30m"; default is "5m"
```

With `session`, each credential is read once on first use and never refreshed, so a rotated secret is picked up only after you restart credproxy.

To move the prompts to startup, add `--prefetch`:

```
credproxy --prefetch ./start_daemon.sh
```

credproxy then resolves every configured credential — hosts (default and named) and `[databases.*]` passwords — one at a time before starting the child, and exits with an error if any fails. Prefetch warns if `cache_ttl` is a short finite duration (less than 1 hour), because prefetched values would expire mid-run. `[env]` values are already resolved at startup.

Prefetch warnings:

- **It reads every host in the merged config**, not only the ones this run will call. Global hosts you never use in this project still cost a prompt, and one missing or renamed 1Password item stops startup. Keep prefetch for wraps whose config matches what they use (a project `.credproxy.toml` or a `--profile`).
- **`[env]` values do not share the credential cache.** A secret referenced both in `[env]` and in a host entry is read twice, so you see two prompts even with `--prefetch` and `cache_ttl = "session"`.
- **Empty values are skipped silently.** `credentials.foo = ""` passes config validation and is skipped by prefetch; the failure only appears later, mid-run, when `CREDPROXY_TOKEN:foo` is used.
- **`session` never refreshes.** A secret rotated during the run keeps failing upstream until credproxy restarts.

## Configuration

### Config files

- **Global:** `~/.config/credproxy/config.toml`
- **Project:** `.credproxy.toml` at the project root (or any parent directory up to `~`)

Project config overlays global. Same host in both → project wins.

```toml
# ~/.config/credproxy/config.toml
[hosts."api.github.com"]
credential = "op://Personal/github-pat/token"

[hosts."api.stripe.com"]
credential = "op://Business/stripe-live/key"
```

```toml
# .credproxy.toml (project)
[hosts."api.unsplash.com"]
credential = "op://shipstops/Unsplash app creds/Access Key"
```

The host key must be the exact hostname as it appears in the URL — full FQDN, no scheme, no port, no path. For a URL like `https://my-cluster.region.provider.example.com`, the key is `my-cluster.region.provider.example.com`.

### Credential URIs

| Scheme | Provider | Example |
|--------|----------|---------|
| `op://` | 1Password CLI | `op://Vault/item/field` |
| `bw://` | Bitwarden CLI | `bw://password/item-name`, `bw://item/item-name/custom-field-name` |

#### Bitwarden CLI (`bw://`)

Unlike `op`, the `bw` CLI has no passwordless unlock path (no OS biometric/keychain integration, no service-account token that substitutes for the vault's master password at decrypt time). A vault session must already be unlocked, with the session key present in `BW_SESSION` in credproxy's own environment *before it starts* -- credproxy never runs `bw unlock` itself and never holds your master password. Resolution fails fast with a clear error if `BW_SESSION` is absent.

```bash
BW_SESSION=$(bw unlock --raw <<< "$PASSWORD") credproxy opencode
```

This feeds the master password to `bw unlock` via stdin (not a CLI arg, so it never appears in `ps`), captures the raw session key via command substitution, and sets `BW_SESSION` only for that one invocation -- it does not linger in your shell's exported environment afterward.

Two URI shapes, mapped directly onto `bw get <object> <item>` rather than always going through `bw get item` + JSON parsing:

- `bw://<object>/<item>` for `password`, `username`, `uri`, `totp`, or `notes` -- e.g. `bw://totp/github` runs `bw get totp github`. This matters most for `totp`: the live code is computed by the `bw` CLI itself from the stored seed, so this form reuses that rather than reimplementing TOTP.
- `bw://item/<item>/<field-name>` for a custom field, which has no dedicated `get` verb -- this one does fetch `bw get item <item>` as JSON and look up the named field.

**Known limitation:** if the vault auto-locks mid-session (idle timeout, policy-driven), every subsequent resolution fails until you re-run `bw unlock` and restart credproxy with a fresh `BW_SESSION` -- there is no automatic re-unlock.

### CLI flags

```
--config <path>          Override global config path
--profile <name>         Select config profile (staging, production, etc.)
--sentinel <string>      Sentinel string to substitute (default: CREDPROXY_TOKEN)
--prefetch               Resolve all configured credentials (hosts and databases) at startup (best with cache_ttl = "session")
--open-proxy             Allow all hosts (not recommended)
--version                Print version and exit
```

The version string comes from Go's embedded build info: installs via `go install ...@vX.Y.Z` report the tag; `go build` from a checkout reports `devel` plus the commit.

## Auth Compatibility

credproxy substitutes a sentinel string in headers, query strings, and request bodies. This works for any auth scheme where the credential is a static value injected into a request. It does not work for schemes that compute a signature or require a challenge-response handshake.

| Auth scheme | Status | Notes |
|-------------|--------|-------|
| Bearer token | Works | `Authorization: Bearer CREDPROXY_TOKEN` |
| API key in header | Works | `X-Api-Key: CREDPROXY_TOKEN` |
| API key in query string | Works | `?api_key=CREDPROXY_TOKEN` |
| Basic auth | Works | credproxy decodes, substitutes, re-encodes; see below |
| AWS SigV4 | Won't work | Signature covers headers, body, and timestamp — must be computed pre-flight |
| Digest auth | Won't work | Challenge-response: server nonce must be hashed with credentials |
| NTLM / Kerberos | Won't work | Multi-round-trip handshake |
| mTLS | Won't work | credproxy doesn't attach client certificates to upstream connections |
| Two-secret APIs | Works | Use named credentials (`CREDPROXY_TOKEN:<name>`) for the second secret; see the named credential warnings above |

### Basic auth

Most HTTP clients encode Basic auth credentials automatically — `curl -u`, Python `requests`, and similar tools base64-encode the credentials before sending. credproxy detects `Authorization: Basic <encoded>` headers, decodes the credential, substitutes the sentinel in the decoded string, and re-encodes. Store the raw credential in your secret store; no manual encoding required.

**Example — Atlassian (Confluence / Jira):**

```toml
[hosts."your-domain.atlassian.net"]
credential = "op://Vault/Atlassian/api-token"
```

The credential stored in 1Password is the raw API token (e.g. `myapitoken`). The agent puts the email in the username slot and the sentinel in the password slot:

```bash
curl -u "user@example.com:CREDPROXY_TOKEN" https://your-domain.atlassian.net/rest/api/3/myself
```

credproxy sees `Basic dXNlckBleGFtcGxlLmNvbTpDUkVEUFJPWFlfVE9LRU4=`, decodes to `user@example.com:CREDPROXY_TOKEN`, substitutes, and re-encodes with the real token.

**API key as username (empty password).** Some APIs (legacy Stripe, some Jenkins configs) treat the API key as the Basic auth username with no password. Use `CREDPROXY_TOKEN:` (empty password) as the curl `-u` argument — the sentinel will be substituted in the username position.

**API key as username, fixed password.** Some APIs expect the key as the username and a fixed word as the password, for example GitHub's legacy `TOKEN:x-oauth-basic` or Freshdesk's `APIKEY:X`. Use `curl -u "CREDPROXY_TOKEN:x-oauth-basic"`. On a host with no named credentials, `x-oauth-basic` passes through as the literal password. If the host has named credentials, the unmatched suffix fails closed instead (see [Named sentinel warnings](#named-sentinel-warnings)).

**Named credential in Basic auth.** `curl -u "user@example.com:CREDPROXY_TOKEN:token"` substitutes the `token` credential in the password slot. The name is matched after base64 decoding, so the encoded header needs no special handling.

## CA Certificate Trust

credproxy generates a self-signed CA on first run at `~/.config/credproxy/ca.pem`. Trusting it once in the OS store (per the README) is the reliable path.

credproxy also sets `SSL_CERT_FILE`, `REQUESTS_CA_BUNDLE`, `NODE_EXTRA_CA_CERTS`, and `CURL_CA_BUNDLE` in the child's environment. These point at a `trust-bundle.pem` that combines credproxy's CA with the standard public root bundle, so tools that treat those variables as a full trust-store replacement (gcloud, uv, Hugging Face Hub) still verify real, non-intercepted TLS connections correctly. This covers Python, Node.js, and curl without requiring system-level trust — but some runtimes still need the system cert store.

## Profiles

Profiles let the same hostname resolve to different credentials depending on environment — staging vs production, for example. Selected at startup with `--profile <name>`, immutable for the session.

```toml
# Default credential (no profile active)
[hosts."api.stripe.com"]
credential = "op://Business/stripe-test/key"

# Staging profile
[profiles.staging.hosts."api.stripe.com"]
credential = "op://Business/stripe-test/key"

[profiles.staging.env]
RAILS_ENV = "staging"
PORT = "3000"

# Production profile
[profiles.production.hosts."api.stripe.com"]
credential = "op://Business/stripe-live/key"

[profiles.production.env]
RAILS_ENV = "production"
PORT = "443"
```

```bash
credproxy --profile staging opencode
credproxy --profile production opencode
```

## Env Var Injection

credproxy injects non-secret environment variables from config into the child process. This replaces tools like direnv/dotenv for environment switching.

```toml
[env]
TERM = "xterm-256color"
EDITOR = "nvim"
```

To pass the sentinel as an env var value (for tools/SDKs that read API keys from the environment):

```toml
[env]
MINIMAX_API_KEY = "CREDPROXY_TOKEN"
STRIPE_SECRET_KEY = "CREDPROXY_TOKEN"
```

The child process sees `MINIMAX_API_KEY=CREDPROXY_TOKEN`. When the agent uses that value in an HTTP request to a configured host, credproxy substitutes the real credential at the network layer.

### Resolving `op://` URIs in env vars

Env values starting with `op://` are resolved at startup via 1Password and the resolved value is written into the child env. Use this when you're comfortable with the wrapped tool reading the real credential directly:

```toml
[env]
DATABASE_URL = "op://Business/prod-db/password"
SOPS_AGE_KEY = "AGE-SECRET-KEY-..."
```

> **Security caveat:** Unlike the host-based MITM flow, this path puts the real credential in the child process's environment. Any process spawned by the wrapped tool — or any code that reads env vars — can see it. The MITM flow keeps the agent blind; this one hands it the key. Use it for tools/SDKs that need a real secret at startup and that you trust not to exfiltrate it. Failure to resolve aborts startup.

Resolution is concurrent (one `op read` per env var, all running in parallel) with a 30s per-call timeout. Resolved values persist for the lifetime of the child process.

### Overlay cascade

Final child env = parent env ∪ global `[env]` ∪ profile `[profiles.<name>.env]`. Profile wins on conflict. Proxy-injected vars (`HTTPS_PROXY`, `NO_PROXY`, `PATH`, CA cert vars, `CREDPROXY_TOKEN`) always override config env vars.

## Database Credential Isolation

`[databases.*]` entries keep real database passwords out of the wrapped process. At session start credproxy opens a local relay per database — it authenticates the child with a random per-session password, opens the backend connection with the real credential, and relays bytes transparently. The child receives a localhost-only connection string via the env var you name in `env`:

```toml
[databases.mydb]
engine = "postgres"              # or "mysql"
host = "db.example.com"
port = 5432
user = "app_user"
password = "op://Private/mydb/password"
database = "appdb"
params = "sslmode=require"       # optional backend TLS: sslmode (both engines) or mysql use_ssl
env = "DATABASE_URL"
```

The child sees `DATABASE_URL=postgres://app_user:<random>@127.0.0.1:<port>/mydb?sslmode=disable` and every driver/ORM works unchanged — prepared statements included, because the relay never interprets post-auth traffic. No sentinel convention to learn. Inherited `DATABASE_URL`, `PGPASSWORD`, and `MYSQL_PWD` are stripped from the child env, so a real connection string in your shell cannot silently bypass the relay. This is the safe alternative to putting a resolved `DATABASE_URL` in `[env]` (see the security caveat above).

**Security property:** the real password exists only inside credproxy's memory — never in the child env, never on disk. The child's session password is random, valid only against the local relay, and dies with the session. Supported backend auth: Postgres SCRAM-SHA-256 / md5 / cleartext-over-TLS; MySQL caching_sha2 (fast-auth, and full-auth with RSA key exchange) and mysql_native_password.

**Lazy credential resolution:** `op://`/`bw://` database passwords are resolved at the *first backend connection*, not at startup — credproxy only asks 1Password (or Bitwarden) for databases the child actually uses. The resolved value is cached per entry for the session (subject to `cache_ttl`), so one approval covers it; a failed resolution (e.g. nobody approved the prompt in time) is not cached and the next connection retries. Two consequences: an unauthenticated dial to a relay port never triggers a provider prompt (resolution happens only after the child authenticates with the session password), and a broken `op://` URI fails the child's first query with a sanitized `upstream connection failed` error (full detail in credproxy.log) rather than failing session startup. For an opt-in fail-fast config check, `--prefetch` resolves every configured credential — hosts *and* databases — at startup and exits on the first failure; with `cache_ttl = "session"` the prefetched database credentials also suppress the first-connection prompt entirely.

**Requirements: none beyond credproxy itself.** No pooler binaries, no containers.

## Security

### What credproxy prevents

- **Casual credential exfiltration** — the agent only has `CREDPROXY_TOKEN` in its context. Env dumps, config file reads, and header logs all yield the sentinel.
- **Silent secret-store access** — `OP_SERVICE_ACCOUNT_TOKEN` and `BW_SESSION` are stripped from the child env, and `op`/`bw` are replaced with shims that exit 1. The shims survive macOS `path_helper` in nested non-interactive shells (via `BASH_ENV`); shells invoked directly as login shells inside the child are not covered. The agent cannot silently resolve credentials.
- **Lateral host access** — only configured hosts are MITM'd. Unconfigured hosts are tunneled through without interception.

### What credproxy does NOT prevent

- **Authenticated actions on your behalf** — credproxy prevents credential theft, not credential misuse. A compromised agent can still make authenticated API calls to configured hosts. Limit credential scope (read-only tokens, restricted API keys) to reduce blast radius.
- **Full OS access** — the agent can still read files, execute commands, and access the network. For execution isolation, use microVMs, gVisor, or similar.
- **Determined attacker with known paths** — if the agent knows the absolute path to `op` and the `OP_SERVICE_ACCOUNT_TOKEN`, it can bypass credproxy. credproxy strips both.
- **1Password app integration** — if the 1Password desktop app is running with biometric auth, `op read` surfaces an authorization prompt. This is a user-visible backstop, not a bypass.

### Same-host LLM conflict

When the LLM provider host and a configured credential host are the same (e.g., your project uses `api.minimax.io` as both the LLM API and a third-party service API), credproxy will MITM the LLM requests too. The sentinel substitution is indiscriminate — it replaces `CREDPROXY_TOKEN` everywhere in the request body, including the system prompt. The LLM will receive your agent instructions with the real credential value substituted where the sentinel appeared.

This is not a bug — the resolver is doing exactly what it's designed to do. But it means the agent will see the real credential value in its system prompt, violating the core isolation guarantee.

**Mitigation:** Use a different LLM provider than the one configured as a credential host. If your project calls `api.minimax.io` as a third-party API, don't use MiniMax as your LLM provider in the same credproxy session.

### Zero introspection surface

credproxy has no management API, no status endpoints, no CLI output containing real secrets, and no `/resolve` endpoint. The agent can send traffic through credproxy, but it cannot *ask* credproxy for secrets.

### Provider environment sanitation

When resolving `op://` URIs, credproxy executes the `op` CLI with a sanitized environment that strips proxy variables (`HTTPS_PROXY`, `HTTP_PROXY`, `ALL_PROXY`, `NO_PROXY`) and custom CA certificate bundles (`SSL_CERT_FILE`, `SSL_CERT_DIR`, `REQUESTS_CA_BUNDLE`, `NODE_EXTRA_CA_CERTS`, `CURL_CA_BUNDLE`). This ensures that 1Password CLI API traffic routes directly to 1Password rather than passing through an active proxy or trusting custom certificates.

*Tradeoff:* Stripping `SSL_CERT_FILE` will cause `op` to fail TLS verification if it must operate behind an enterprise TLS-inspecting proxy that requires a corporate root certificate.

## Project Structure

```
cmd/credproxy/main.go        Entrypoint
internal/ca/ca.go             Self-signed CA + per-host leaf cert minting
internal/config/config.go     Host-keyed config with cascading merge
internal/mitm/mitm.go         MITM proxy (CONNECT + TLS termination + forwarding)
internal/providers/            Credential providers (1Password CLI)
internal/resolver/resolver.go  Sentinel detection and substitution
internal/dbrelay/              Session relay lifecycle and child env computation
internal/dbproxy/              Postgres and MySQL auth-split relays
```

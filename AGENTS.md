# credproxy — AGENTS.md

## Workflow

All changes go through a PR, even small ones -- never push directly to `main`. See CONTRIBUTING.md. No branch protection enforces this technically; it's a team convention. (Learned the hard way 2026-11-05: the Bitwarden provider work was pushed straight to main before this was documented anywhere.)

## Project State

v2 core implementation complete and live-tested. Tagged v0.1.0:
- Host-based sentinel matching (CREDPROXY_TOKEN)
- Wrap mode (`credproxy opencode`)
- Cascading config (global + project)
- Profiles (`--profile <name>`) for per-environment credential and env var selection
- Env var injection from config (`[env]` and `[profiles.<name>.env]`)
- `op://` URI resolution in env values at startup (resolves concurrently, 30s per-call timeout, fail-fast on error)
- TLS tunneling for unconfigured hosts (CONNECT) and forward-proxy path (absolute URI) with HTTPS scheme preservation
- Query string, header, and body substitution
- CA cert env vars injected (SSL_CERT_FILE, REQUESTS_CA_BUNDLE, NODE_EXTRA_CA_CERTS, CURL_CA_BUNDLE), pointed at
  `trust-bundle.pem` — credproxy's CA cert followed by a vendored public root bundle (`internal/ca/mozilla-bundle.pem`),
  regenerated on every run via `Provider.WriteTrustBundle`. Fixes tools (gcloud, uv, HF Hub) that treat these vars as a
  full trust-store replacement rather than a merge — they'd otherwise fail TLS on any real, unconfigured-host
  connection, since only `ca.pem` (credproxy's own CA, no public roots) was exposed before. `ca.pem`/`ca-key.pem`
  themselves are untouched — still the stable, generate-once CA identity used for MITM leaf-cert signing.
- CREDPROXY_TOKEN env var set to literal sentinel in child env
- PATH shim approach (not directory stripping) for blocking op/bw, hardened for macOS login shells: the shim dir is
  written to a `path.sh` script exported via `BASH_ENV`, which every non-interactive bash in the child tree sources.
  This defeats `path_helper` (run by /etc/profile in login shells), which rebuilds PATH with system dirs first and
  leaves the shim dir present but behind `/usr/local/bin` — where the real `op` lives. `BW_SESSION` is also stripped
  from the child env so an unlocked Bitwarden session cannot leak through.
- First-run scaffolding: creates `~/.config/credproxy/`, writes example config if none exists, touches log file (fixes crash on fresh install where log OpenFile ran before dir existed)
- `--version` flag driven by `runtime/debug.ReadBuildInfo()` — tagged `go install` builds report the tag, local builds report a pseudo-version (`vX.Y.Z-0.<ts>-<sha>`, `+dirty` when applicable). No hardcoded version constant anywhere; cutting a new release is just tagging on a clean tree.
- Docs split: README.md is the simple entrypoint (what/why/quickstart/anti-patterns); ADVANCED.md holds internals + full configuration reference. User-facing doc changes to advanced features go in ADVANCED.md, not README.
- Named sentinels: `CREDPROXY_TOKEN:<name>` selects `[hosts."<host>".credentials].<name>`; names are `[A-Za-z0-9_-]+`, validated at startup by `Config.Validate()`. On a host with named credentials, an unmatched `:suffix` fails closed with a 502. On a host without named credentials, the suffix is literal text after the default credential (keeps Basic auth `TOKEN:x-oauth-basic` working); with no default credential either, the request fails closed.
- Credential cache keyed by `op://` URI (not host): `cache_ttl` (default `5m`, a duration, or `session` stored as a zero-time expiry). `--prefetch` resolves every configured credential — hosts and `[databases.*]` — sequentially at startup and exits on the first failure (opt-in fail-fast / config sanity check; prefetched database credentials also suppress the lazy first-connection prompt when `cache_ttl = "session"`).
- `op` provider runs with proxy and custom CA env vars (`HTTPS_PROXY`, `SSL_CERT_FILE`, etc.) stripped, so it does not route through credproxy or a stale trust bundle. Trade-off: `op` cannot use a corporate TLS-inspecting proxy that needs a custom root.
- Bitwarden provider (`bw://`): `internal/providers/bitwarden.go`. Two URI shapes -- `bw://<object>/<item>` maps
  directly onto `bw get <object> <item>` for object in {password, username, uri, totp, notes} (so `totp` reuses
  the CLI's own live-code computation rather than reimplementing TOTP from a stored seed); `bw://item/<item>/<field>`
  fetches `bw get item <item>` as JSON for a custom field, which has no dedicated `get` verb. Unlike `op`, `bw` has
  no passwordless unlock path (no OS biometric/keychain integration, no service-account token) -- Resolve requires
  `BW_SESSION` already present in the environment before wrap startup and fails fast if it is absent, rather than
  auto-unlocking (which would mean holding the master password). Shares `stripProxyEnv` with the `op` provider; does
  NOT rename argv[0] (no 1Password-style client-identity concept for `bw` to react to).
- `[env]`/`[databases.*]` URI resolution (`resolveURIs` in `internal/config/config.go`) checks a `credentialURISchemes`
  allowlist (`op://`, `bw://`), not "any value shaped like a URI": an ordinary config value like
  `CALDAV_URL = "https://dav.example.com"` must pass through untouched rather than fail as an unresolvable credential.
- DB credential isolation: `[databases.*]` config entries start embedded
  auth-split relays at wrap time (in-process, no external binaries or
  containers); child gets a localhost-only URL with a random per-session
  password, real `op://`-resolved credential stays in credproxy memory only —
  never on disk. `internal/dbrelay/` + `internal/dbproxy/{pg,mysql}/`.
  Handshakes are hand-rolled on documented framing (pg: pgproto-free, scram
  via xdg-go/scram; mysql: native + caching_sha2 incl. full-auth RSA).
  Database credentials resolve LAZILY at first backend connection (2026-12-04,
  issue syjzgw): no 1Password approval at wrap startup for unused databases;
  one approval per entry, cached per session (URI-keyed cache, cache_ttl
  applies), failures retried by the next connection. Resolution happens only
  after the child authenticates with the session password, so unauthenticated
  relay dials never trigger provider prompts. Tradeoff: a bad DB `op://` URI
  now fails the child's first query (sanitized `upstream connection failed`)
  instead of failing wrap startup.

## Remaining Work

- Cut daemon mode from code (YAGNI — wrap mode handles everything)
- Consider adding a fixed listen-port option: wrap mode binds an ephemeral port per session, so a long-lived child
  (e.g. `opencode serve --service`) can outlive the credproxy session and keep failing network calls against the dead
  proxy URL — hit 2026-09-28 when a Sep 25 service poisoned opencode's provider catalog fetches for days
- Consider adding `no_proxy_hosts` config to avoid routing LLM traffic through proxy
- Add `ca_file` option to `[databases.*]` wiring `RootCAs` for real TLS verification. Today mysql backend TLS encrypts without chain verification (InsecureSkipVerify mirrors go-sql-driver use_ssl=1 semantics), and mysql `verify_ca`/`verify_identity` are rejected at config validation so nobody accepts a silent downgrade (2026-10-02 review finding #2). PG `verify-full` IS genuinely implemented but needs the same ca_file to be usable against private CAs.
- (Investigated) TLS "bad record MAC" on first `op read`: `op` inheriting proxy and CA environment variables from the parent shell was identified as a plausible mechanism for TLS corruption or handshake timeouts; addressed by sanitizing proxy and CA env vars when executing `op` in `internal/providers/onepassword.go`.
- Add kernel-level egress enforcement of the wrapped child: Landlock (Linux; ABI v4 network filtering needs kernel 6.7+) and Seatbelt (macOS). Closes the documented gap where a child ignoring `HTTPS_PROXY` reaches a real host un-intercepted. Landlock ABI v4 filters by *port*, not destination — the kernel forces traffic through credproxy's port; host allowlisting stays in the MITM layer. macOS sharp edge: Go binaries (`gh`, `terraform`) ignore `SSL_CERT_FILE` and verify via `com.apple.trustd`, so MITM CA trust needs a keychain path (see nono's `--trust-proxy-ca`), not just env injection.
- (Decided 2026-10-29) Per-session rotating sentinel tokens evaluated and rejected — nono's phantom-token model is security theater against the prompt-injection threat model: the agent legitimately holds whatever string opens the injection route, so entropy/scoping buys nothing. The real boundary is destination allowlisting + inability to bypass the proxy. Revisit only if credproxy grows a localhost injection endpoint (other same-user processes could use it as an oracle) or a multi-agent mode (per-agent revocation/attribution).

## Known Issues

- op:// resolution fails at wrap startup whenever 1Password needs an approval
  for the renamed client and nobody approves in time: the provider renames
  `argv[0]` to "credproxy-op", which 1Password treats as a separate client
  identity — it shows an approval prompt on each cold authorization. If the
  human is away (or slow), the 30s per-call deadline expires first and
  startup dies with "context deadline exceeded". Real-identity `op` is
  pre-authorized and never prompts (~12ms). Reproduced 2026-10-02: a prompt
  was on screen, unapproved, while Richard was AFK. **DECIDED 2026-10-02: the
  rename stays.** A human knowing exactly when something accesses 1Password
  is part of the security promise; headless wraps are not in scope, so the
  approval-at-cold-start cost is the price of the prompt, paid once per
  cold start.
- op/bw shim does not cover shells invoked *as* login shells (`bash -l`, `bash -lc`) inside the wrapped child: those
  read profile files, not `BASH_ENV`, and `path_helper` puts the real `op` back ahead of the shim. The common case
  (agent tool calls spawning non-interactive `bash -c`, including nested under a login parent) is covered via
  `BASH_ENV`; a login shell running `which op` in the child still resolves `/usr/local/bin/op`.
- (Fixed) Real, unconfigured-host TLS connections used to fail `CERTIFICATE_VERIFY_FAILED` in any tool that treats
  `SSL_CERT_FILE`/`REQUESTS_CA_BUNDLE`/`CURL_CA_BUNDLE` as a full trust-store replacement — hit repeatedly (`uv`,
  abby-normal's HF Hub fallback, `gcloud auth`) before being tracked down and fixed at the root via `trust-bundle.pem`
  (see Project State above). If a similar cert failure resurfaces in a new tool, check `echo $SSL_CERT_FILE` resolves
  to `trust-bundle.pem` (not `ca.pem`) first — a stale/reinstalled `credproxy` binary predating this fix would still
  only write `ca.pem`.

- First `op read` call can cause TLS handshake timeout if 1Password auth prompt takes >30s. The credential caches after first resolution, so subsequent requests work.
- Bitwarden sessions do not auto-renew: if the vault auto-locks mid-wrap (idle timeout or org policy), every
  subsequent `bw://` resolution fails until the vault is unlocked again and the session is restarted with a fresh
  `BW_SESSION`. There is no re-unlock path analogous to 1Password's biometric/service-account flow by design (see
  Project State) -- adding one would mean credproxy holding the Bitwarden master password to call `bw unlock` itself.
- 1Password biometric prompt shows "tmux" (not "credproxy-op") when running inside tmux — 1Password reads the controlling terminal, not argv[0]
- Hosts with named credentials can't use a fixed Basic-auth password suffix (`TOKEN:x-oauth-basic`): the unmatched suffix fails closed. Fixed-password hosts must not configure named credentials.
- Percent-encoded colons (`CREDPROXY_TOKEN%3Aname`) are not matched as named sentinels; the default credential is substituted and `%3Aname` passes through. Clients that URL-encode query/form values hit this.
- Resolved values are inserted raw (no URL encoding); secrets with reserved characters corrupt query strings and form bodies.
- `--prefetch` resolves every configured credential in the merged config, including hosts and databases unused by this run; `[env]` resolution bypasses the credential cache, so a secret used in both is read twice.
- Logs go to `~/.config/credproxy/credproxy.log`, not stderr (avoids TUI ghosting)
- Same-host LLM conflict: when the LLM provider host is also a configured credential host, credproxy substitutes the sentinel in the system prompt body on its way to the LLM, exposing the real credential. Mitigation: use a different LLM provider than the credential host. Documented in README (short form) and ADVANCED.md (full explanation). README is the simple entrypoint; ADVANCED.md holds advanced configuration and internals.

## How to Build & Test

```bash
go build ./...          # build all
go test ./...           # run tests
go install ./cmd/credproxy/  # install to ~/go/bin/credproxy
# On a fresh machine (no repo checkout):
#   go install github.com/technopoetic/credproxy/cmd/credproxy@latest
```

## Architecture

- `internal/config/` — Host-keyed config with cascading merge. Merge is exactly two layers: global + the single NEAREST `.credproxy.toml` walking up from cwd (no directory-chain cascade). `[env]` merges per-key; `[hosts.*]` and `[databases.*]` entries are whole-entry replacement (nearer scope wins the entire entry, fields never mix — enforced by validation requiring all fields)
- `internal/resolver/` — Sentinel and named-sentinel matching in headers (incl. base64 Basic auth), body, and query strings; URI-keyed credential cache and prefetch
- `internal/mitm/` — MITM proxy for configured hosts, plain tunnel for unconfigured hosts, forward-proxy for absolute-URI requests
- `internal/providers/` — 1Password (`op read`) and Bitwarden (`bw get`) CLI providers
- `internal/dbrelay/` — Session relay lifecycle and child env computation
- `internal/dbproxy/` — Embedded auth-split relay: shared byte pipe, Postgres and MySQL handshakes
- `internal/ca/` — Self-signed CA + per-host leaf cert minting
- `cmd/credproxy/` — Wrap mode entrypoint

## Config Locations

- Global: `~/.config/credproxy/config.toml`
- Project: `.credproxy.toml` (walked up from cwd)
- Logs: `~/.config/credproxy/credproxy.log`

## Sentinel

Default: `CREDPROXY_TOKEN`. No markdown syntax characters. Configurable via `--sentinel` flag. Optional `:<name>` suffix selects a named credential when `<name>` is configured for the host. An unmatched suffix fails closed on hosts with named credentials and is literal text on hosts without them.

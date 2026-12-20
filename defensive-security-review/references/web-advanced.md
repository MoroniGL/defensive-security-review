# Advanced Web & API Defense Catalog

The classes here are the ones autonomous red-team agents reach for once the
classic injections are closed: logic, concurrency, identity protocols,
infrastructure parsing, and newer API styles. Scanners find few of them — most
are found by reading the code's *intent* and asking "what if two requests
arrive at once / a field I didn't expect is sent / the proxy and the app
disagree?". Shape: **Source → Sink · Detect · Fix · Validate.**

**Contents**
1. Unrestricted file upload · 2. Race conditions · 3. Mass assignment ·
4. Broken function-level authorization (BFLA) · 5. JWT implementation flaws ·
6. OAuth 2.0 / OpenID Connect · 7. SAML · 8. MFA bypass · 9. Host header &
CRLF injection · 10. Web cache poisoning & deception · 11. Request smuggling &
reverse-proxy misconfiguration · 12. GraphQL · 13. WebSocket · 14. Business
logic, verb tampering & parameter pollution · 15. Cryptography misuse ·
16. Other injection sinks · 17. Loose comparison / type juggling ·
18. Client-side issues

---

## 1. Unrestricted file upload (CWE-434)

**Source → Sink:** a user-supplied file — its name, bytes, and declared type —
stored where the web server will execute it, parsed by a risky library
(ImageMagick, PDF, archive, XML/SVG), or served back to other users.
**What attackers try:** web shells (`shell.php`, `.phtml`, `.php5`), extension
tricks (`shell.php.jpg`, `SHELL.PhP`, trailing dot/space, null byte), a spoofed
`Content-Type`, uploading `.htaccess` to make images executable, SVG/HTML with
script (stored XSS), polyglot files, Zip-Slip archives, decompression bombs,
and filenames with `../`.
**Detect:**
```bash
grep -rnE 'multer|formidable|busboy|UploadFile|request\.files|FileField|MultipartFile|move_uploaded_file|\$_FILES|upload' . | grep -v test
```
**Fix:**
- Store uploads outside the web root (or in object storage) with no execute
  permission, and serve them through a handler that sets a fixed safe
  `Content-Type`, `X-Content-Type-Options: nosniff`, and
  `Content-Disposition: attachment` — ideally from a separate, cookieless
  domain so an uploaded HTML/SVG can't run in your origin.
- Generate the stored name server-side (random ID); never build paths from the
  client filename.
- Allowlist extensions **and** verify the content (magic bytes). The
  `Content-Type` header is attacker-controlled and proves nothing.
- Re-encode images (drops metadata and polyglot payloads); sanitize or refuse
  SVG; scan with antivirus if the risk profile warrants.
- Enforce size limits at the proxy and the app, cap decompression ratio, and
  check every archive entry against Zip-Slip before extraction.
- Disable per-directory overrides (`AllowOverride None`) so `.htaccess` uploads
  do nothing.
**Validate:** uploading `shell.php`, `shell.php.jpg`, `.htaccess`, an SVG with
an inline script, and an oversized/zip-bomb file is rejected or stored inert —
never executed, and served only as an attachment.

---

## 2. Race conditions / TOCTOU (CWE-362, CWE-367)

**Source → Sink:** concurrent requests hitting a *check-then-act* sequence on
shared state — balance, coupon, gift card, invite, stock, vote, rate-limit or
OTP attempt counter.
**What attackers try:** send 20–100 identical requests in the same instant
(single-packet / last-byte synchronization) so all pass the check before any
write lands: double spend, redeem a coupon many times, exceed a limit, skip an
attempt counter.
**Detect:** read-then-write on the same record in separate statements without a
lock or transaction; app-memory counters; `get_or_create`; handlers named
`redeem|withdraw|transfer|apply_coupon|claim|vote|invite|verify_otp`.
**Fix:**
- Make check and update one atomic operation:
  `UPDATE accounts SET balance = balance - :amt WHERE id = :id AND balance >= :amt`
  and treat "0 rows affected" as failure.
- Let the database enforce invariants: `UNIQUE (user_id, coupon_id)`, check
  constraints, `SELECT … FOR UPDATE` inside a transaction, or serializable
  isolation where needed.
- Idempotency keys for payment-like operations.
- Counters via atomic primitives (`INCR` + expiry), never read-modify-write.
- Distributed locks only when the database can't do it, with TTLs and fencing
  tokens.
**Validate:** a test that fires 50 parallel requests at the same operation sees
exactly one success and a consistent final state. Run it several times — races
are probabilistic, and one clean run proves little.

---

## 3. Mass assignment (CWE-915)

**Source → Sink:** a request body bound straight onto a model —
`Model(**request.json)`, `user.update(req.body)`, `@ModelAttribute`, Rails
`permit!`, DRF `fields = "__all__"`.
**What attackers try:** add fields the form doesn't show: `role`, `isAdmin`,
`is_verified`, `email_verified`, `balance`, `price`, `owner_id`, `org_id`.
The response side leaks too: serializing the whole model returns password
hashes, tokens, and internal flags.
**Detect:**
```bash
grep -rnE '\*\*request\.(json|data|form)|Object\.assign\([^)]*req\.body|\.(update|create)\(req\.body|permit!|__all__|@ModelAttribute|ShouldBind|BindJSON' .
```
**Fix:** an explicit allowlist of writable fields per endpoint (input DTOs,
serializers with explicit `fields` and `read_only_fields`, strong params,
Pydantic input models without privileged fields). Privileged fields change only
through separate, authorized admin paths. Use output DTOs so responses never
carry secrets.
**Validate:** a profile update carrying `{"role":"admin","is_verified":true}`
leaves both unchanged (or returns 400); the response contains no hash or
internal field.

---

## 4. Broken function-level authorization — BFLA (CWE-285, OWASP API5)

**Source → Sink:** a privileged *function* — admin endpoint, role change,
export, bulk delete, internal API — reachable by a lower-privileged or
anonymous caller because authorization lives in the UI, in hidden URLs, or on
only some routes.
**What attackers try:** replay an admin request with a user token; switch the
HTTP method (GET vs POST vs PUT); try path variants (`/api/v1/` vs `/api/v2/`,
trailing slash, case, `;` or encoded segments); send `X-HTTP-Method-Override`;
call the same action as a GraphQL mutation or WebSocket message.
**Detect:** list every route with its middleware/decorators and look for
privileged handlers without an authorization check, or routers where auth is
applied per-route rather than to the whole group (`@PreAuthorize`,
`permission_required`, `authorize(`, `requireRole`).
**Fix:** deny-by-default authorization middleware at the router level, plus a
role/permission check in every privileged handler; the same policy across HTTP
methods, API versions, and transports (REST, GraphQL, WebSocket); one central
policy (RBAC/ABAC) instead of scattered `if` checks; method-override headers
disabled unless required.
**Validate:** an actor × action test matrix — anonymous, user, admin × each
privileged endpoint × each method — where only the authorized cells succeed.

---

## 5. JWT implementation flaws (CWE-347)

**What attackers try:** `alg: none`; RS256 → HS256 confusion (signing with the
server's *public* key as an HMAC secret); `kid` header injection (path
traversal or SQL injection in the key lookup); `jku`/`x5u` pointing at an
attacker-hosted key set; an embedded `jwk` header; brute-forcing a weak HMAC
secret; libraries that decode without verifying; missing `exp`/`aud`/`iss`
checks; tokens that can't be revoked.
**Detect:**
```bash
grep -rnE 'jwt\.decode\(|verify_signature.*False|algorithms\s*=|jwt\.verify\(|ignoreExpiration|\bkid\b|\bjku\b|\bx5u\b' .
```
**Fix:** a maintained library; always verify; pin the allowed algorithm(s)
server-side — never let the token's `alg` choose how it's verified; resolve
`kid` only against a fixed server-side key set (never as a path or query);
ignore `jku`/`x5u`/`jwk` unless strictly allowlisted; ≥256-bit random HMAC
secrets or asymmetric keys; validate `exp`, `nbf`, `iss`, `aud`; short
lifetimes with refresh-token rotation and a revocation path.
**Validate:** `alg:none`, HS256-signed-with-public-key, tampered-payload,
expired, and wrong-audience tokens are all rejected.

---

## 6. OAuth 2.0 / OpenID Connect

**What attackers try:** `redirect_uri` bypasses (prefix/suffix matching,
subdomains, chaining an open redirect); missing or unbound `state` (login
CSRF); PKCE downgrade; authorization-code replay; the code leaking via
`Referer`; scope escalation; implicit-flow token leakage; client confusion;
account linking or pre-account takeover via an unverified email.
**Fix:** exact-match registered redirect URIs (no wildcards or prefixes);
`state` bound to the user's session and PKCE (S256) for every client;
single-use, short-lived codes bound to `client_id` and `redirect_uri`; the
authorization-code flow (not implicit); `nonce` plus full ID-token validation
(signature, `iss`, `aud`, `exp`) for OIDC; `Referrer-Policy: no-referrer` on
the callback; link accounts only on a verified email from a trusted provider,
after re-authentication; least scope.
**Validate:** a modified `redirect_uri`, a missing or wrong `state`, a replayed
code, and a request without PKCE are each rejected.

---

## 7. SAML

**What attackers try:** XML signature wrapping (the signed assertion isn't the
one the app reads), signature exclusion, comment injection in `NameID`
(`user@victim.com<!---->.evil.com`), XXE in the SAML parser, assertion replay,
and missing audience/recipient checks.
**Fix:** a maintained, patched SAML library; require signed assertions and
verify the signature over the exact element you consume (reject responses with
more than one assertion); DTDs disabled (XXE, `web-vulnerabilities.md` §5);
validate `Audience`, `Recipient`, `Destination`, `InResponseTo`, and the
validity window; remember assertion IDs to block replay.
**Validate:** tampered, unsigned, replayed, and wrong-audience assertions are
rejected.

---

## 8. MFA bypass

**What attackers try:** calling post-login endpoints right after the password
step; flipping a client-side `"mfa_required": false`; brute-forcing OTPs;
reusing an OTP; disabling MFA or changing email without re-authentication;
password reset that skips MFA; forging a "remember this device" token.
**Fix:** model login as a server-side state machine — after the password step
the session is *pending-MFA* and can only reach the verify endpoint; rate-limit
and lock out OTP attempts; single-use, short-lived OTPs; re-authentication plus
MFA to change MFA settings, email, or password; resets that don't bypass MFA;
device tokens bound to user and device, and revocable.
**Validate:** after the password step alone, any protected endpoint returns
401; a thousand OTP guesses are throttled; a used OTP is rejected.

---

## 9. Host header & CRLF / header injection (CWE-113, CWE-644)

**What attackers try:** `Host: evil.com` on a password-reset request so the
emailed link points at them (token theft); host-header cache poisoning; CR/LF
in a header value to split the response or set cookies; spoofed
`X-Forwarded-For` to dodge rate limits or IP allowlists; filename injection in
`Content-Disposition`.
**Detect:**
```bash
grep -rnE 'request\.host|req\.headers\.host|get_host\(|HTTP_HOST|X-Forwarded-(Host|For)|_external=True|build_absolute_uri|setHeader\(|add_header' .
```
**Fix:** build absolute URLs from a configured canonical base URL, never from
`Host`/`X-Forwarded-Host`; validate `Host` against an allowlist (Django
`ALLOWED_HOSTS` and equivalents); reject CR/LF in anything placed in a header
(modern frameworks do — don't bypass them with raw writes); trust
`X-Forwarded-*` only from your own proxies (configure the trusted hop count);
encode `Content-Disposition` filenames (RFC 6266 `filename*`).
**Validate:** a reset request with `Host: evil.com` still emails a link on the
canonical domain; a header value containing `%0d%0a` is rejected or encoded.

---

## 10. Web cache poisoning & cache deception

**Poisoning:** an *unkeyed* input (a header such as `X-Forwarded-Host`, a
cookie, a cloaked parameter) changes a response that the cache then serves to
everyone — stored XSS or a forced redirect at scale.
**Deception:** a victim is lured to `/account/profile/x.css`; the app ignores
the extra segment and returns the private page, and the cache — keying on the
`.css` extension — stores it for the attacker to fetch.
**Fix:** cache only explicitly public, static responses; key on every input
that affects the response, or strip unkeyed headers at the edge; send
`Cache-Control: no-store, private` on authenticated and dynamic responses; make
the router reject unexpected trailing segments and extensions (that URL should
404, not render the profile); align path normalization between CDN and origin;
never decide cacheability by file extension alone.
**Validate:** `/account/x.css` returns 404 or `no-store`; a response requested
with `X-Forwarded-Host: evil.com` neither reflects it nor gets cached.

---

## 11. Request smuggling & reverse-proxy misconfiguration (CWE-444)

**Smuggling:** the front-end and back-end disagree on where a request ends
(`Content-Length` vs `Transfer-Encoding`, obfuscated `TE` headers, HTTP/2 → 1.1
downgrade, CL.0), so an attacker prefixes the *next* user's request — bypassing
front-end controls, poisoning caches, capturing other users' requests.
**Proxy misconfig:** path-normalization mismatches (`/admin/..;/`, encoded
slashes) that skip front-end access rules; the nginx `alias` off-by-slash
(`location /static { alias /srv/static/; }` exposes `/static../`); honoring
`X-Original-URL` / `X-Rewrite-URL` override headers; admin consoles reachable
through the proxy.
**Fix:** this lives in proxy/LB/CDN config, so review nginx, HAProxy, Envoy,
and CDN settings, not just app code. Prefer HTTP/2 end-to-end; make the
front-end reject requests with both `CL` and `TE` or a malformed `TE`; keep
proxies patched; normalize paths once at the edge and enforce access rules on
the normalized path; match `location` and `alias` trailing slashes; strip URL
override headers at the edge.
**Validate:** in staging, a vetted desync-detection tool finds no desync;
requests with both `CL` and `TE` get 400; `/static../` and `/admin/..;/` don't
reach protected content.

---

## 12. GraphQL

**What attackers try:** introspection to dump the schema; queries and mutations
whose resolvers skip authorization (IDOR/BFLA through the graph); alias or
batch abuse (hundreds of login attempts in one HTTP request, slipping past
per-request rate limits); deep or recursive queries for DoS; injection inside
resolvers; field suggestions leaking names; CSRF over GET or form-encoded POST.
**Fix:** authorization in the resolver/business layer, per object and per field
— a gateway check alone misses nested access; introspection and suggestions off
in production (defense in depth, not a control); depth, complexity/cost, alias,
and batch limits plus timeouts; rate limits by operation cost, not HTTP
request; persisted/allowlisted operations for first-party clients;
parameterized queries inside resolvers; accept only POST with
`application/json`.
**Validate:** fetching another user's node by ID is denied; a request with 100
aliased login mutations is rejected or limited; an over-deep query hits the
depth limit.

---

## 13. WebSocket (CWE-1385)

**What attackers try:** Cross-Site WebSocket Hijacking — no `Origin` check plus
cookie auth lets any page open a socket as the victim; missing per-message
authorization; message-type confusion; `ws://` downgrade; hidden RPC actions;
injection through message fields.
**Fix:** check `Origin` against an allowlist at the handshake; authenticate the
handshake with a token rather than ambient cookies alone (or use `SameSite`
cookies plus a CSRF token); authorize every message server-side with the same
rules as HTTP; validate message schemas; `wss://` only; size- and rate-limit
messages; treat message fields as untrusted input for every sink in
`web-vulnerabilities.md`.
**Validate:** a handshake with `Origin: https://evil.example` is refused; user
A sending an action on B's resource is denied.

---

## 14. Business logic, verb tampering & parameter pollution (CWE-840, CWE-650, CWE-235)

**What attackers try:** privilege fields in POST bodies; negative quantities or
prices; rounding and currency tricks; skipping workflow steps (confirm an order
before paying, step 3 before step 2); replaying one-time actions; trusted-
looking headers such as `X-Admin: true`; switching to HEAD/GET to bypass checks
written for POST; duplicated parameters (`?amount=1&amount=1000`) parsed
differently by each layer.
**Fix:** enforce business invariants server-side (quantity > 0; prices from the
server catalog, never the client; totals recomputed server-side); an explicit
server-side workflow state machine where each step checks the previous ones;
one-time tokens for single-use actions; ignore client-sent trust headers;
authorization applied per route for every method; reject duplicate parameters
or parse them one canonical way everywhere.
**Validate:** negative quantity → 400; a tampered price → the server price is
charged; "confirm" before "pay" → rejected; a duplicated parameter → rejected
or parsed consistently.

---

## 15. Cryptography misuse (CWE-327, CWE-916, CWE-330, CWE-321, CWE-329)

**What attackers try:** padding oracles (CBC without a MAC, with
distinguishable padding errors); CBC bit-flipping to edit encrypted cookies or
tokens; ECB pattern leakage and cut-and-paste; hash length extension against
`hash(secret || data)` used as a MAC; keys hardcoded in source or shipped in
front-end bundles; predictable tokens from non-cryptographic RNGs.
**Detect:**
```bash
grep -rnE 'MODE_ECB|MODE_CBC|createCipheriv\([^)]*(ecb|cbc)|\bDES\b|RC4|hashlib\.(md5|sha1)\(|md5\(|sha1\(|Math\.random|random\.random\(|new Random\(' .
grep -rnE '(sha256|sha1|md5)\([^)]*pass' .          # fast hash on passwords
grep -rnE 'verify\s*=\s*False|rejectUnauthorized\s*:\s*false|InsecureSkipVerify' .   # TLS checks off
```
**Fix:**
- Authenticated encryption (AES-GCM, ChaCha20-Poly1305) through a high-level
  library (libsodium, Tink, `cryptography`'s Fernet/AEAD) — never raw CBC/ECB —
  with a unique nonce per message.
- HMAC for integrity, never `hash(secret || data)`; constant-time comparison.
- Passwords: Argon2id (or scrypt/bcrypt); never a fast hash.
- A CSPRNG for every token and ID (`secrets`, `crypto.randomBytes`,
  `SecureRandom`).
- Keys from a KMS or secret manager, rotated — never in code or bundles.
- TLS 1.2+ with certificate verification always on.
- One uniform error for every decryption/MAC failure, so there's no oracle.
**Validate:** a tampered ciphertext yields the same generic failure as any other
bad input; stored passwords are Argon2/bcrypt hashes; the secret scan is clean.

---

## 16. Other injection sinks

| Sink | Dangerous | Safe |
|---|---|---|
| LDAP (CWE-90) | `"(uid=" + user + ")"` | escape per RFC 4515, or the library's filter builder |
| XPath (CWE-643) | string-built XPath | parameterized XPath variables / precompiled expressions |
| XSLT | user-supplied stylesheets | never accept them; disable extension functions |
| Email headers (CWE-93) | CR/LF in `To`/`Subject` | a mail library that rejects newlines |
| CSV / spreadsheet (CWE-1236) | exported cells starting `= + - @` | prefix with `'` or neutralize on export |
| Logs (CWE-117) | raw CR/LF in log lines | structured logging; encode control characters |

NoSQL operator injection is in `web-vulnerabilities.md` §1.

---

## 17. Loose comparison / type juggling (CWE-697)

**What attackers try:** PHP `==` with "magic hashes" (`"0e123…" == "0e456…"` is
true), `strcmp()` returning `null` when passed an array, JSON booleans or
arrays where a string was expected; the same family exists with JavaScript
`==`.
**Fix:** strict comparison (`===`); `hash_equals()` for secrets and
`password_verify()` for passwords; validate input types before comparing.
**Validate:** sending `true`, `[]`, or `0` where a token or password string is
expected fails.

---

## 18. Client-side issues

- **DOM clobbering:** injected markup with `id`/`name` attributes overriding
  globals that scripts trust. Don't rely on implicit `window.x` globals; keep
  DOMPurify's DOM-clobbering protection (`SANITIZE_DOM`) on.
- **postMessage:** check `event.origin` against an allowlist on receive; send
  with an exact `targetOrigin`, never `*`, when data is sensitive.
- **Clickjacking (CWE-1021):** `Content-Security-Policy: frame-ancestors 'none'`
  (or `'self'`) plus `X-Frame-Options: DENY`.
- **XS-Leaks:** cross-site inference through timing, frame counting, or error
  events. Use `SameSite` cookies, `Cross-Origin-Opener-Policy`,
  `Cross-Origin-Resource-Policy`, and a Fetch Metadata (`Sec-Fetch-Site`)
  resource-isolation policy.
- Client-side prototype pollution and open redirects are in
  `web-vulnerabilities.md` §7 and §14.

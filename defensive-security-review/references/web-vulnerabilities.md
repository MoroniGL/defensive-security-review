# Web Vulnerability Defense Catalog

One entry per class. Shape: **Source → Sink · Safe vs. Dangerous API ·
Detect · Fix · Validate.** The "Dangerous" column is what an attacker greps
for; the "Safe" column is what your fix should look like.

The greps are review aids, not proofs: they are line-based, so they miss
multi-line constructs (that's what Semgrep is for) and every hit still needs
the source → sink trace before it becomes a finding.

**Contents**
1. SQL / NoSQL injection · 2. OS command injection · 3. SSRF · 4. SSTI ·
5. XXE · 6. Path traversal · 7. Prototype pollution · 8. Insecure
deserialization · 9. IDOR · 10. Broken authentication · 11. XSS ·
12. ReDoS · 13. Sensitive information disclosure · 14. CSRF, CORS & open
redirect · 15. Vulnerable components · Quick source → sink reference

More classes (file upload, race conditions, mass assignment, BFLA, JWT/OAuth/
SAML/MFA, cache poisoning, smuggling, GraphQL, WebSocket, business logic,
crypto) are in `web-advanced.md`; CI/CD and dependency-supply-chain attacks are
in `cicd-and-supply-chain.md`.

---

## 1. SQL / NoSQL injection (CWE-89)

**Source → Sink:** any untrusted value (params, body, headers, cookies, JWT
claims, or a value previously stored in the DB — *second-order*) reaching a
query string.

| Lang | Safe | Dangerous |
|---|---|---|
| Python | `cursor.execute(sql, params)`; SQLAlchemy `text().bindparams` | f-string/`%`/`.format` into SQL; `text(f"...{x}")`; Django `.raw()`, `.extra(where=[...])` |
| Node | `pg.query(text, params)`; Prisma `$queryRaw\`...\`` | template literals with user data; `$queryRawUnsafe(x)` |
| Java | `PreparedStatement`; JPA criteria | `Statement.executeQuery(s + user)`; `createNativeQuery(user + sql)` |
| Go | `db.Query(text, args...)` | `fmt.Sprintf(...)` → `db.Query` |
| Ruby | `where("c = ?", x)` | `where("c = '#{x}'")`, `find_by_sql(interp)` |
| PHP | PDO prepared + bound params | `mysqli_query($c, $user . $sql)` |
| Mongo | `find({name: String(x)})` | `find({name: req.body.name})` (object injection: `{"$ne":null}`) |

**Detect:**
```bash
semgrep --config p/sql-injection .
grep -rnE 'ORDER BY.*\$|LIMIT.*\$|GROUP BY.*\$' .   # identifiers never parameterize
grep -rnE '\.raw\(|\.extra\(|queryRawUnsafe|executeQuery\(.*\+' .
# f-string, %-format, + concat, or .format() building the query string.
# (A parameterized call like execute("... %s", (x,)) correctly does NOT match.)
grep -rnE "execute\s*\(\s*(f[\"']|[\"'][^\"']*[\"']\s*(%|\+|\.format\())" .
```
**Fix:** Parameterized queries / bound params everywhere — *values are data,
never string-concatenated*. ORMs parameterize values but **not identifiers**
(table/column/`ORDER BY`): validate those against a fixed allowlist, never pass
them through. For Mongo, cast scalars (`String(x)`, `Number(x)`) so an object
can't smuggle operators. Second-order: treat DB reads of once-untrusted columns
as sources too.
**Validate:** send `1' AND SLEEP(5)-- -` / `{"$ne":null}` to your own test
instance and assert the value is bound literally (no delay, no auth bypass) and
a negative control (`1`) behaves identically.

---

## 2. OS command injection (CWE-78)

**Source → Sink:** untrusted input reaching `exec`, `system`, `popen`, shell
spawn, or a library that shells out.

| Lang | Safe | Dangerous |
|---|---|---|
| Python | `subprocess.run([bin, arg], shell=False)` | `os.system(s)`, `subprocess.run(s, shell=True)` |
| Node | `execFile(bin, [args])`, `spawn(bin,[args])` | `exec(cmd)`, `` child_process.exec(`...${x}`) `` |
| Java | `ProcessBuilder([bin, arg])` | `Runtime.exec(string)` |
| Go | `exec.Command(bin, args...)` | `exec.Command("sh","-c", s)` |
| Ruby | `system(bin, arg)` (array form) | `` system("cmd #{x}") ``, backticks |

**Detect:**
```bash
semgrep --config p/command-injection .
grep -rnE 'shell=True|os\.system|child_process|\bexec\(|Runtime\.exec|`.*\$' .
grep -rnE 'sh\s*-c|"/bin/sh"|popen\(' .
```
**Fix:** Pass args as an **argument vector**, never a shell string — no shell =
no metacharacter parsing. If a value must name a program/flag, allowlist it.
Avoid `shell=True`/`-c` entirely for untrusted input.
**Validate:** input `; id` / `$(id)` / `| whoami` lands as a literal filename
argument, not an executed command.

---

## 3. SSRF — server-side request forgery (CWE-918)

**Source → Sink:** user-controlled URL/host/port reaching an HTTP client,
webhook caller, URL-preview/fetcher, PDF/image renderer, or redirect follower.

**Detect:**
```bash
# The Semgrep registry has no SSRF-specific pack (p/ssrf does not exist): run the
# general packs, and rely on the grep below — SSRF is mostly a data-flow question.
semgrep scan --config p/default --config p/security-audit .
grep -rnE 'requests\.(get|post)\(|axios\(|fetch\(|urllib|http\.Get|HttpClient' . | grep -iE 'url|host|endpoint|callback|webhook'
```
**Fix:** Resolve the hostname, then **block private/link-local/loopback/
metadata ranges** (`127.0.0.0/8`, `10/8`, `172.16/12`, `192.168/16`,
`169.254.0.0/16` incl. `169.254.169.254`, `::1`, `fc00::/7`), re-check after
every redirect (TOCTOU / DNS-rebind — pin the resolved IP and connect to it),
restrict scheme to `http(s)`, prefer an **allowlist** of destinations, and send
outbound traffic through an egress proxy with no cloud-metadata access.
**Validate:** `http://169.254.169.254/`, `http://localhost:22`, and a
DNS-rebinding host are all rejected *after* redirect resolution.

---

## 4. SSTI — server-side template injection (CWE-1336)

**Source → Sink:** user input rendered as a template (Jinja2, Twig, Freemarker,
Velocity, ERB, Handlebars with helpers).
**Detect:**
```bash
grep -rnE 'render_template_string|Template\(|from_string|Environment\(|new Template' .
```
**Fix:** Never build a template from user input. Pass user data as **context
variables** to a static template (`render(template, name=user)`), not into the
template source. Use a sandboxed/logic-less engine (e.g. autoescaping
`SandboxedEnvironment`, Mustache) where templates may be user-authored.
**Validate:** `{{7*7}}` / `${7*7}` / `<%= 7*7 %>` renders literally as the
string, not `49`.

---

## 5. XXE — XML external entities (CWE-611)

**Source → Sink:** untrusted XML (SOAP, SVG, DOCX/XLSX, SAML, config uploads)
reaching an XML parser with entity expansion on.
**Detect:**
```bash
grep -rnE 'etree|lxml|SAXParser|DocumentBuilder|XMLReader|libxml|simplexml' .
```
**Fix:** Disable DTDs / external entities and entity expansion. Python: use
`defusedxml`. Java: `setFeature("disallow-doctype-decl", true)` and disable
external general/parameter entities. Prefer JSON over XML where possible.
**Validate:** an `<!ENTITY xxe SYSTEM "file:///etc/passwd">` payload parses
with the entity empty/rejected, not expanded; a "billion laughs" body is
refused.

---

## 6. Path traversal / arbitrary file access (CWE-22)

**Source → Sink:** untrusted filename/path reaching open/read/write/send-file/
archive-extract.
**Detect:**
```bash
# No path-traversal-specific pack exists in the registry (p/path-traversal does
# not resolve): run the general packs, then the grep below.
semgrep scan --config p/default --config p/security-audit .
grep -rnE 'open\(|readFile|sendFile|os\.path\.join\(.*req|path\.join\(.*req|ZipFile|extractall|Tar' .
```
**Fix:** Resolve to an absolute canonical path and assert it stays under the
intended base dir (`realpath(p).startswith(realpath(base) + sep)`) *after*
normalization — reject `..`, absolute paths, and symlink escapes. Prefer an
opaque ID → path map over accepting raw paths. For archives, guard every entry
(**Zip-Slip**) before writing.
**Validate:** `../../etc/passwd`, `..\\..\\`, URL-encoded `%2e%2e%2f`, and an
absolute path all resolve to a 403/404 inside the jail.

---

## 7. Prototype pollution (JS, CWE-1321)

**Source → Sink:** untrusted object deep-merged/cloned/assigned into another
object (`__proto__`, `constructor`, `prototype` keys).
**Detect:**
```bash
grep -rnE 'merge\(|deepMerge|extend\(|Object\.assign\(.*req|_\.(merge|set)\(|JSON\.parse' .
```
**Fix:** Reject/strip the keys `__proto__`, `constructor`, `prototype` on any
merge of untrusted data; use `Object.create(null)` for maps, `Map` over plain
objects, and `Object.freeze(Object.prototype)` as defense-in-depth. Keep
merge/clone libraries patched.
**Validate:** a body like `{"__proto__":{"isAdmin":true}}` does not add
`isAdmin` to other objects.

---

## 8. Insecure deserialization (CWE-502)

**Source → Sink:** untrusted bytes reaching a native deserializer.

| Stack | Dangerous | Safe |
|---|---|---|
| Python | `pickle.loads`, `yaml.load` (full), `jsonpickle` | `json.loads`; `yaml.safe_load` |
| Java | `ObjectInputStream.readObject` | JSON/DTO mappers; look-ahead allowlist |
| .NET | `BinaryFormatter`, `NetDataContractSerializer` | `System.Text.Json` |
| Ruby | `Marshal.load`, YAML `load` | `JSON.parse`, `YAML.safe_load` |
| PHP | `unserialize($user)` | `json_decode` |

**Detect:**
```bash
grep -rnE 'pickle\.loads|yaml\.load\(|readObject|BinaryFormatter|Marshal\.load|unserialize\(' .
```
**Fix:** Don't deserialize untrusted data into native objects. Use a data-only
format (JSON) with explicit schema/DTO validation. If a native format is
unavoidable, apply a strict class allowlist and sign the payload (HMAC) so only
your own serialized data is accepted.
**Validate:** a crafted gadget/marshal payload is rejected by schema/allowlist
before any constructor runs.

---

## 9. IDOR / broken object-level authorization (CWE-639 / OWASP A01)

**Source → Sink:** a user-supplied object id (`/orders/123`, `?account=…`,
a UUID in the body) used to fetch/modify a record **without an ownership
check**.
**Detect:**
```bash
grep -rnE 'findById|get_object_or_404|\.find\(|WHERE id ?=|params\[.id.\]|req\.(params|query|body)\.' . | grep -iE 'id|uuid|account|user|order|file'
```
Review every handler: does the query also constrain by the authenticated
principal (`WHERE id=? AND owner_id=?`), or is authorization only in the UI?
**Fix:** Enforce authorization **server-side, per object, on every request** —
scope queries to the current principal or check ownership/role after fetch.
Don't rely on unguessable IDs as the control (that's secrecy, not authz).
Default-deny.
**Validate:** authenticate as user A, request B's object id → 403/404, never
200 with B's data. Repeat for read **and** write/delete.

---

## 10. Broken authentication / auth bypass (CWE-287 / OWASP A07)

**Source → Sink:** the auth state machine — login, session, token validation,
password reset, MFA, "remember me".
**Review for:** missing/incorrect session checks on protected routes; JWTs
accepted with `alg:none` or without signature verification; secrets/keys not
rotated; predictable reset tokens; no rate-limit/lockout on login and OTP;
password compared non-constant-time; session fixation (id not regenerated on
login); overly long or non-revocable sessions; trusting client-set role/`isAdmin`.
**Detect:**
```bash
grep -rnE 'jwt\.(decode|verify)|verify=False|algorithms=|alg.*none|session\[|req\.session|isAdmin|role ?==' .
grep -rnE 'random\.|Math\.random|md5|sha1' . | grep -iE 'token|reset|session|nonce'
```
**Fix:** Verify JWT signature and pin the expected algorithm (reject `none`);
keep authz server-side; regenerate session id on privilege change; constant-time
secret comparison; rate-limit + lockout + MFA on auth endpoints; CSPRNG for all
tokens; short-lived, revocable sessions. Use a vetted auth library — don't
hand-roll crypto.
**Validate:** forged/`alg:none` token → rejected; brute force → throttled;
tampered role claim → ignored; session id changes after login.
Deeper JWT, OAuth/OIDC, SAML, and MFA attacks are in `web-advanced.md` §5–§8.

---

## 11. XSS / improper output handling (CWE-79)

**Source → Sink:** untrusted data reaching HTML/JS/DOM output (reflected,
stored, or DOM-based).

| Context | Safe | Dangerous |
|---|---|---|
| React/Vue | `{value}` (auto-escaped) | `dangerouslySetInnerHTML`, `v-html` |
| DOM | `el.textContent` | `el.innerHTML`, `document.write`, `eval` |
| Template | autoescaping on | `| safe`, `{{{ }}}`, `mark_safe`, `html.raw` |

**Detect:**
```bash
semgrep --config p/xss .
grep -rnE 'innerHTML|dangerouslySetInnerHTML|v-html|document\.write|\beval\(|mark_safe|\| ?safe|html\`' .
```
**Fix:** Contextual output encoding by default (let the framework escape). If
you must render HTML, sanitize with a maintained allowlist sanitizer
(DOMPurify, Bleach) — never a regex. Add a strict **Content-Security-Policy**
(no inline script, nonce/hash-based) as defense-in-depth, and `HttpOnly` +
`Secure` + `SameSite` cookies so stolen script can't read the session.
**Validate:** `<img src=x onerror=alert(1)>` and `"><script>` render as inert
text; CSP blocks inline execution.

---

## 12. ReDoS — regular-expression denial of service (CWE-1333)

**Source → Sink:** untrusted string matched against a regex with catastrophic
backtracking (nested quantifiers, overlapping alternations: `(a+)+`,
`(.*)*`, `(\w+\s?)+`).
**Detect:**
```bash
grep -rnE '\(\.\*\)\*|\(\.\+\)\+|\(\\w\+.*\)\+|\([^)]+\+\)\+' .
```
**Fix:** Rewrite to linear patterns, anchor and bound lengths, cap input size
before matching, or use a backtracking-free engine (RE2). Set a match timeout
where the runtime allows.
**Validate:** a pathological input (e.g. many `a`s + a failing char) completes
in bounded time, not seconds.

---

## 13. Sensitive information disclosure (CWE-200 / OWASP A01/A05)

**Review for:** secrets in source/history/env dumps; verbose stack traces and
debug mode in prod; `.git`, `.env`, backups, `/actuator`, Swagger, source maps
served publicly; PII/tokens in logs; detailed error messages distinguishing
"user exists" vs "wrong password".
**Detect:**
```bash
gitleaks dir .        # working tree   (gitleaks >= 8.19; older: gitleaks detect --no-git)
gitleaks git .        # full git history — a secret deleted later is still leaked
grep -rnE 'DEBUG ?= ?True|NODE_ENV.*dev|printStackTrace|console\.log\(.*(token|password|secret)' .
grep -rnE 'AKIA[0-9A-Z]{16}|-----BEGIN .*PRIVATE KEY|password ?=|api[_-]?key' .
```
**Fix:** Secrets from a vault/env (never committed); rotate anything leaked;
debug off in prod; generic error pages + server-side logging of detail;
uniform auth error messages and timing; block dotfiles/backups at the web
server; strip source maps from prod.
**Validate:** error responses carry no stack trace/version; `/.git/config`,
`/.env` return 404; secret scan on the repo is clean.

---

## 14. CSRF, CORS & open redirect — trust-boundary issues (CWE-352, CWE-942, CWE-601)

**Review for:** state-changing requests (POST/PUT/DELETE) without anti-CSRF
tokens or `SameSite` cookies; CORS reflecting `Origin` with
`Allow-Credentials: true`; trusting `X-Forwarded-For`/`Host` for authz; open
redirects (`?next=`/`?url=` to an off-site location).
**Detect:**
```bash
grep -rnE 'Access-Control-Allow-Origin|SameSite|csrf|X-Forwarded|redirect\(.*req|res\.redirect\(' .
```
**Fix:** CSRF tokens (or `SameSite=Lax/Strict` + custom-header checks) on all
mutating routes; CORS allowlist specific origins, never `*` with credentials;
derive identity from the session, not client headers; redirect only to
allowlisted/relative paths.
**Validate:** cross-site POST without token → rejected; `Origin: evil.com` →
not reflected; `?next=//evil.com` → not followed.
Host-header poisoning, CRLF injection, and `X-Forwarded-*` spoofing are in
`web-advanced.md` §9.

---

## 15. Vulnerable & outdated components / supply chain (OWASP A06)

**Review for:** dependencies with known CVEs; unpinned/floating versions;
lockfile drift; typosquatted or recently-hijacked packages; `postinstall`
scripts; unverified build/CI inputs.
**Detect:**
```bash
osv-scanner scan source -r .    # every ecosystem's lockfiles/manifests at once
npm audit --omit=dev            # Node (or: pnpm audit / yarn npm audit)
pip-audit -r requirements.txt   # Python — bare `pip-audit` audits the *current
                                #   environment*, not your project's dependencies
govulncheck ./...               # Go (reports only vulns your code can reach)
```
**Fix:** Pin versions and commit lockfiles; patch/upgrade known-vuln deps;
enable Dependabot/Renovate; verify integrity hashes; minimize dependency count;
review `postinstall` of new packages; use SBOM + scanning in CI; pin GitHub
Actions by commit SHA.
**Validate:** CI fails the build on a new high/critical advisory; lockfile is
committed and reproducible.
Dependency confusion, CI/CD pipeline attacks, and build provenance are in
`cicd-and-supply-chain.md`.

---

## Quick source → sink reference

| Sink | Classes | First-line fix |
|---|---|---|
| SQL/NoSQL query | 1 | parameterize; allowlist identifiers |
| Shell / exec | 2 | argument vector, no shell |
| HTTP client | 3 | allowlist + block private ranges, pin IP |
| Template engine | 4 | data as context, not source |
| XML parser | 5 | disable DTD/entities |
| Filesystem path | 6 | canonicalize + jail check |
| Object merge (JS) | 7 | strip `__proto__`/`constructor` |
| Deserializer | 8 | JSON + schema, no native formats |
| Object id lookup | 9 | per-object server-side authz |
| Auth / session / JWT | 10 | verify sig + algo, server-side authz |
| HTML/DOM output | 11 | contextual encoding + CSP |
| Regex | 12 | linear pattern, bound input |
| Errors / logs / static | 13 | secrets in vault, no debug in prod |
| Cross-origin / redirect | 14 | CSRF token, CORS allowlist |
| Dependency tree | 15 | pin, scan, patch |

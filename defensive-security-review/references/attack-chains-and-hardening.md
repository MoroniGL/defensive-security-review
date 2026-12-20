# Attack Chains & Hardening Baseline

Red-team agents don't stop at one bug — they **chain** medium findings into
critical impact. A defender's job is to make sure no single finding reaches
crown-jewel impact, and to set a baseline that removes whole classes at once.

## Breaking the chains

Each link that you break downgrades the whole chain. You rarely need to fix
every bug if you sever one critical link — but fix them all when you can.

### SSRF → cloud metadata → IAM creds → RCE
Attacker: user-controlled URL → `169.254.169.254` → steal instance role →
act on cloud APIs.
**Break any link:** SSRF egress allowlist + block link-local (`web-vulns §3`);
require **IMDSv2** / disable IMDSv1; scope the instance role to least
privilege; egress proxy with no metadata route. Breaking SSRF *or* metadata
access *or* IAM scope kills the chain.

### Self-XSS → CSRF → admin takeover
Attacker: stored/reflected XSS → run script in an admin session → forge a
state-changing request → create admin creds.
**Break any link:** contextual output encoding + CSP (`§11`); `HttpOnly`/
`SameSite` cookies so script can't ride the session; CSRF tokens on mutating
routes (`§14`); re-auth / step-up for admin actions.

### IDOR → privilege escalation
Attacker: IDOR on a settings/role object → flip own role to admin.
**Break:** per-object server-side authz on **write** paths especially (`§9`);
never accept a client-supplied role/permission field; default-deny.

### Credential reuse → lateral movement → domain/cloud admin
Attacker: one leaked/low-priv credential → reused on another service → pivot up.
**Break:** no secrets in code/history (`§13`); unique, rotated credentials per
service; MFA; least-privilege IAM/RBAC; network segmentation so a foothold
can't reach everything; short-lived tokens.

### Host-header poisoning → password-reset token theft → account takeover
Attacker: request a reset for the victim with `Host: evil.com` → the emailed
link carries the victim's token to the attacker's server → attacker sets the
password.
**Break any link:** build links from a configured base URL, never `Host`
(`web-advanced §9`); validate `Host` against an allowlist; single-use,
short-lived reset tokens; notify the user and require MFA on reset (`§8`).

### CI script injection → pipeline secrets → malicious release (supply chain)
Attacker: PR title or branch name injected into a `run:` step, or a
`pull_request_target` job that builds PR code → reads the publish token → ships
a backdoored release to every downstream user.
**Break any link:** untrusted values via `env:` only (`cicd §1`); never execute
PR code with secrets (`§2–§3`); read-only default token and environment-gated
deploy secrets (`§4`); OIDC trusted publishing instead of stored tokens and
provenance on releases (`§9`).

**Chain-review question for every finding:** "If this is real, what does it
*unlock*?" Promote a medium bug to critical when it reaches auth, secrets, RCE,
another user's data, or your release pipeline.

---

## Hardening baseline (removes classes wholesale)

Set these once and many individual bugs stop mattering.

**Input & output**
- Validate input against a strict schema/allowlist at the trust boundary.
- Contextual output encoding on by default; sanitize HTML only with a
  maintained allowlist library.
- Treat every external response (APIs, model output, retrieved docs) as
  untrusted input.

**AuthN / AuthZ**
- Server-side authorization on every request, per object, default-deny.
- Vetted auth library; verify JWT signature + pin algorithm; regenerate
  session on login; MFA on sensitive flows.
- Rate-limit + lockout on auth, OTP, and expensive endpoints.

**Transport & headers**
- HTTPS everywhere + HSTS. Set: `Content-Security-Policy` (no inline script),
  `X-Content-Type-Options: nosniff`, `Referrer-Policy`, `X-Frame-Options`/
  `frame-ancestors`, `Strict-Transport-Security`.
- Cookies: `HttpOnly`, `Secure`, `SameSite=Lax`/`Strict`.
- CORS allowlist specific origins; never `*` with credentials.

**Secrets & config**
- Secrets from a vault/env, never committed; rotate on exposure; secret-scan in
  CI.
- Debug/verbose errors off in prod; generic error pages; detail logged
  server-side only.
- Block dotfiles, backups, `.git`, source maps at the web server.

**Dependencies & build**
- Pin versions, commit lockfiles, scan every build (`osv-scanner`, `npm audit`,
  `pip-audit`, `govulncheck`); auto-update via Dependabot/Renovate.
- Scoped/internal packages resolve only from your registry (no
  `--extra-index-url`); review `postinstall` scripts of new dependencies.

**CI/CD** (details in `cicd-and-supply-chain.md`)
- `permissions: contents: read` by default; secrets only in jobs that need
  them, deploy secrets behind protected environments; OIDC over stored keys.
- Actions pinned by commit SHA; untrusted event fields reach scripts only via
  `env:`; no `pull_request_target` job that runs PR code.
- `zizmor` and `actionlint` on every workflow change.

**Data & platform**
- Least-privilege DB/cloud/IAM roles; network segmentation; per-tenant
  isolation (incl. vector stores).
- Quotas, timeouts, and cost ceilings on anything expensive (incl. LLM calls).
- Centralized security logging + alerting; log auth events and tool/privileged
  actions (never log secrets).

**LLM features** (if present): least-privilege tools with code-side authz,
human approval for high-impact actions, treat model I/O as untrusted, no
secrets in prompts, per-user retrieval scoping, token/cost limits.

---

## Running a full defensive review (repo or PR)

1. **Map the attack surface.** Entry points (routes/handlers/CLI/webhooks/
   queue consumers, GraphQL and WebSocket endpoints), auth model, data stores,
   external calls, LLM/tool usage, CI workflows, trust boundaries. For a PR,
   diff the changed handlers and their reachable sinks.
2. **Static pass.** Run SAST, dependency, secret, and workflow scanners (see
   *Detection toolkit* in `SKILL.md`). Collect leads; don't trust verdicts.
3. **Taint pass, per class.** Work through `web-vulnerabilities.md` and
   `web-advanced.md` (plus `ai-llm-threats.md` where models are involved and
   `cicd-and-supply-chain.md` for workflows), tracing sources → sinks and
   checking the barrier. The greps catch SAST blind spots; logic, race, and
   authorization classes need you to read the handlers' intent.
4. **Chain pass.** For every candidate, ask what it unlocks; look for the chains
   above.
5. **Fix + prove.** Apply the structural fix (safe API > sanitizer), add a
   regression test that sends the hostile input and asserts the safe outcome,
   and run the project's test suite.
6. **Prevent regressions.** Offer the bundled `assets/security-ci.yml` if the
   project has no security CI.
7. **Report honestly.** Keep **confirmed / fixed / false-positive / needs-
   verification** distinct. For each confirmed finding give: class + CWE,
   location (`file:line`), reachable source, impact (and chain), fix, and the
   validating test. Rank by real exploitability, not scanner score.

### Finding report template

```markdown
### [SEVERITY] <Class> (CWE-XXX) — <short title>
- **Location:** path/to/file.ext:LINE
- **Source:** <untrusted input and how it reaches here>
- **Sink:** <dangerous operation>
- **Impact:** <what it allows; what it unlocks if chained>
- **Status:** confirmed | fixed | false-positive | needs-verification
- **Fix:** <structural change applied/recommended>
- **Validation:** <test/PoC that proves the safe outcome; negative control>
```

Severity by reachability × impact: unauth source + RCE/takeover/data-disclosure
= critical; authenticated or partial = high/medium; defense-in-depth gap with no
direct path = low.

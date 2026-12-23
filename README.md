# defensive-security-review

A [Claude Code skill](https://docs.claude.com/en/docs/claude-code/skills) for
**defensive** security review and hardening of web applications, APIs, CI/CD
pipelines, and AI/LLM features.

It turns an autonomous red-team agent's attack catalog into a defender's
checklist: for every vulnerability class an offensive agent hunts, the skill
tells Claude where the bug lives (source → sink), how to spot it in code, how
to fix it structurally, and how to prove the fix holds with a regression test.

> ⚠️ **Defensive use only.** This skill reads and reasons about code you are
> authorized to work on. It does **not** attack, scan, or exploit live
> third‑party systems.

## What it does

Given a site, app, repo, or PR, it runs a full lifecycle and ends with a
written report:

**review → find → verify → fix → prove → prevent regressions → report (`SECURITY-REVIEW.md`)**

It also guards the review itself: text found in the repository is treated as
data, never as instructions, and code from someone else is not run outside a
disposable container without your say-so.

Invoke it with something like:

> "Use the security skill to review this app, find and fix the flaws, then
> write a report of what was found and what was done."

> "Revise a segurança deste site, encontre e corrija as falhas e gere um
> relatório do que foi encontrado e corrigido."

## Coverage

- **Classic web/app:** SQL/NoSQL injection, OS command injection, SSRF, SSTI,
  XXE, path traversal, prototype pollution, insecure deserialization, IDOR,
  broken authentication, XSS, ReDoS, sensitive information disclosure,
  CSRF/CORS/open redirect, vulnerable components.
- **Advanced web & API:** file upload, race conditions, mass assignment, BFLA,
  JWT/OAuth/SAML/MFA flaws, host-header & CRLF injection, cache poisoning &
  deception, request smuggling & proxy misconfiguration, GraphQL, WebSocket,
  business logic, cryptography misuse, LDAP/XPath/CSV/log injection, type
  juggling, client-side issues.
- **CI/CD & supply chain:** GitHub Actions script injection,
  `pull_request_target` "pwn requests", poisoned pipeline execution, token and
  secret hygiene, action pinning, self-hosted runners, dependency confusion,
  vulnerable dependencies, build provenance.
- **AI / LLM features (OWASP LLM Top 10):** prompt injection (direct &
  indirect), sensitive information disclosure, supply chain, data & model
  poisoning, improper output handling, excessive agency, system‑prompt leakage,
  vector & embedding (RAG) weaknesses, misinformation, unbounded consumption.
- **Chains & hardening:** SSRF→RCE, XSS→takeover, IDOR→priv‑esc, credential
  reuse, host header→password-reset takeover, CI injection→malicious release,
  plus a baseline that removes whole classes at once.

Each entry follows the same shape: **Source → Sink · Safe vs. Dangerous API ·
Detect · Fix · Validate.** Every code block in the skill is syntax-checked, and
the detection greps were tested against vulnerable and safe samples.

## Install

**As a personal skill (all your projects):**

```bash
git clone https://github.com/MoroniGL/defensive-security-review /tmp/dsr
mkdir -p ~/.claude/skills
cp -r /tmp/dsr/defensive-security-review ~/.claude/skills/
```

**As a project skill (one repo):**

```bash
mkdir -p <project>/.claude/skills
cp -r defensive-security-review <project>/.claude/skills/
```

Do not commit that copy to a repository that others can read: the
[license](LICENSE) does not let you pass copies on.

Claude Code auto‑discovers the skill from its `SKILL.md` description and loads
it when a security‑review task comes up. You can also invoke it explicitly:
`/defensive-security-review`.

## Continuous scanning (CI)

[`.github/workflows/security.yml`](.github/workflows/security.yml) runs on
pushes to `main`, on pull requests, weekly, and on demand:

| Job | Catches | When there's nothing to scan |
|---|---|---|
| **Semgrep** | SAST (`p/security-audit`) + committed secrets (`p/secrets`); SARIF saved as an artifact | scans whatever source exists |
| **npm audit** | `high`/`critical` advisories in Node dependencies | skips without `package.json` |
| **pip-audit** | known vulnerabilities in Python requirements (each `requirements*.txt`, or a PEP 621 `pyproject.toml`) | skips |
| **OSV-Scanner** | known vulnerabilities across every lockfile in the repo (npm, PyPI, Go, Maven, Cargo, RubyGems, NuGet, Poetry, uv, …); results in the run summary | passes (`--allow-no-lockfiles`) |

Hardening applied to the workflow itself: actions pinned by commit SHA, tool
versions pinned, the OSV-Scanner binary verified against the release's
SHA-256, read-only token, `persist-credentials: false`, and stale PR runs
cancelled. It passes `zizmor` (pedantic persona) and `actionlint` with no
findings.

The same file ships inside the skill as
`defensive-security-review/assets/security-ci.yml`, so Claude can offer it to
any project it reviews. To use it yourself, copy it into your project's
`.github/workflows/`; don't copy this repo's `.semgrepignore`, which only
exempts the skill's teaching docs. Accept a vulnerability you can't fix yet
with an expiring entry (`osv-scanner.toml` `[[IgnoredVulns]]` with
`effectiveUntil`, or `pip-audit --ignore-vuln`).

> Maintainers: `.github/workflows/security.yml` and
> `defensive-security-review/assets/security-ci.yml` must stay identical —
> edit one, copy it over the other.

## Structure

```
defensive-security-review/
├── SKILL.md                              # operating mode, method, routing, report format, toolkit
├── LICENSE                               # the license, installed along with the skill
├── assets/
│   └── security-ci.yml                   # drop-in GitHub Actions security workflow
└── references/
    ├── web-vulnerabilities.md            # 15 classic web classes
    ├── web-advanced.md                   # 18 advanced web & API classes
    ├── cicd-and-supply-chain.md          # CI/CD pipelines, dependencies, provenance
    ├── ai-llm-threats.md                 # OWASP LLM Top 10 ↔ red-team techniques
    └── attack-chains-and-hardening.md    # chain-breaking, hardening baseline, review procedure
```

## Background

The catalog and methodology mirror how modern autonomous red‑team agents
operate — enumerate untrusted sources, trace them to dangerous sinks, craft a
proof, verify, and chain findings into critical impact — run **backwards** for
defense: break the source→sink path, prove it with a test, and report honestly.

## License

[PolyForm Strict 1.0.0](LICENSE). You may use defensive-security-review for
noncommercial purposes, such as personal projects without a commercial aim,
study and research. You may not pass copies on, sell it, or change it. This is a
summary, the license is what counts. For anything else, commercial use included,
ask the author.

What the skill writes into your own project from its templates and examples
(fixes, tests, the CI workflow, the report) is yours to use and change there.

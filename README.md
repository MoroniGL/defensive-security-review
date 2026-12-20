# defensive-security-review

A [Claude Code skill](https://docs.claude.com/en/docs/claude-code/skills) for
**defensive** security review and hardening of web applications and AI/LLM
features.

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

**review → find → verify → fix → prove → report (`SECURITY-REVIEW.md`)**

Invoke it with something like:

> "Use the security skill to review this app, find and fix the flaws, then
> write a report of what was found and what was done."

## Coverage

- **Classic web/app classes:** SQL/NoSQL injection, OS command injection,
  SSRF, SSTI, XXE, path traversal, prototype pollution, insecure
  deserialization, IDOR / broken object‑level authz, broken auth / auth
  bypass, XSS (improper output handling), ReDoS, sensitive information
  disclosure, CSRF / trust‑boundary, vulnerable & outdated components.
- **AI / LLM features (OWASP LLM Top 10):** prompt injection (direct &
  indirect), sensitive information disclosure, supply chain, data & model
  poisoning, improper output handling, excessive agency, system‑prompt
  leakage, vector & embedding (RAG) weaknesses, misinformation, unbounded
  consumption.
- **Chains & hardening:** SSRF→RCE, XSS→takeover, IDOR→priv‑esc, credential
  reuse→lateral movement, plus a baseline that removes whole classes at once.

Each entry follows the same shape: **Source → Sink · Safe vs. Dangerous API ·
Detect (semgrep/grep) · Fix · Validate.**

## Install

**As a personal skill (all your projects):**

```bash
git clone <this-repo> /tmp/dsr
mkdir -p ~/.claude/skills
cp -r /tmp/dsr/defensive-security-review ~/.claude/skills/
```

**As a project skill (one repo):**

```bash
mkdir -p <project>/.claude/skills
cp -r defensive-security-review <project>/.claude/skills/
```

Claude Code auto‑discovers the skill from its `SKILL.md` description and loads
it when a security‑review task comes up. You can also invoke it explicitly:
`/defensive-security-review`.

## Continuous scanning (CI)

This repo ships a GitHub Actions workflow at
[`.github/workflows/security.yml`](.github/workflows/security.yml) that runs on
every push/PR (and weekly) and **doubles as a drop-in template** for your own
projects:

- **Semgrep** — SAST (`p/security-audit`) + secret scan (`p/secrets`); a finding
  fails the build. SARIF is uploaded as a build artifact.
- **npm audit** — fails on `high`/`critical` advisories; auto-skips when the repo
  has no `package.json`.

Actions are pinned by commit SHA (as the hardening baseline recommends). To use
it elsewhere, copy `security.yml` into your project's `.github/workflows/` and
delete this repo's `.semgrepignore` (it only exempts the skill's teaching docs).

## Structure

```
defensive-security-review/
├── SKILL.md                              # operating mode + method + routing + report format
└── references/
    ├── web-vulnerabilities.md            # 15 classic web classes
    ├── ai-llm-threats.md                 # OWASP LLM Top 10 ↔ red-team techniques
    └── attack-chains-and-hardening.md    # chain-breaking + hardening baseline + review workflow
```

## Background

The catalog and methodology mirror how modern autonomous red‑team agents
operate — enumerate untrusted sources, trace them to dangerous sinks, craft a
proof, verify, and chain findings into critical impact — run **backwards** for
defense: break the source→sink path, prove it with a test, and report honestly.

## License

MIT

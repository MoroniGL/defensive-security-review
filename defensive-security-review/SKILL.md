---
name: defensive-security-review
description: >-
  Defensive security review and hardening of web applications and AI/LLM
  features. Use when asked to security-review, audit, harden, or threat-model
  code, an endpoint, a PR, or a repo; to find or fix a vulnerability class
  (SQL/NoSQL injection, command injection, SSRF, SSTI, XXE, path traversal,
  prototype pollution, insecure deserialization, IDOR, broken auth, XSS /
  improper output handling, ReDoS, secrets exposure, supply chain); or to
  defend an LLM feature against prompt injection, system-prompt leakage,
  excessive agency, insecure output handling, RAG/embedding poisoning, model
  extraction, or cost/DoS abuse. Mirrors how an autonomous red-team agent
  hunts, inverted for finding and fixing. Does NOT attack live systems.
metadata:
  version: 1
  when_to_use: "security review audit harden threat model vulnerability owasp sqli ssrf xss idor auth prompt injection llm defense fix patch"
---

# Defensive Security Review

This skill turns an attacker's catalog into a defender's checklist. For each
vulnerability class an offensive red-team agent hunts, it tells you **where the
bug lives (source → sink), how to spot it in code, how to fix it, and how to
prove the fix holds.** It is for reviewing and hardening code you are
authorized to work on — it never probes or attacks a live third-party system.

## Operating mode — review → find → fix → report

When invoked on a site, app, repo, or PR ("use the security skill to review
this and fix the flaws"), run the full lifecycle and end with a written report:

1. **Scope & authorize.** Confirm you may review/modify this code. Identify the
   stack, entry points, and attack surface (see "Running a full defensive
   review" in `references/attack-chains-and-hardening.md`).
2. **Find.** Static pass (SAST + dep + secret scanners) → taint pass per
   vulnerability class → chain pass. Record each candidate as a finding.
3. **Verify.** Confirm the source is reachable and untrusted and the sink is
   really dangerous before calling a finding real. Keep **confirmed /
   false-positive / needs-verification** distinct — don't report noise as bugs.
4. **Fix.** Apply the structural fix (safe API > hand-rolled sanitizer) for each
   confirmed finding. Prefer the smallest change that removes the class.
5. **Prove.** Add a regression test that sends the hostile input and asserts the
   safe outcome, plus a negative control. A fix with no test is a draft.
6. **Report.** Produce `SECURITY-REVIEW.md` (format below) summarizing what was
   found, its severity and impact, what was fixed and how it was proven, and
   what remains (accepted risk / needs owner decision / out of scope).

Default to proposing fixes as a diff/PR the owner reviews; don't silently change
security-sensitive behavior. If something can't be fixed safely without a
product decision (e.g. removing a feature, breaking an API), flag it in the
report rather than guessing.

### The report deliverable — `SECURITY-REVIEW.md`

```markdown
# Security Review — <target> (<date>)

## Summary
<1–3 sentences: scope reviewed, N findings by severity, overall posture.>

| Sev | Class (CWE) | Location | Status |
|-----|-------------|----------|--------|
| Critical | SQLi (CWE-89) | api/search.py:42 | fixed |
| ...  | ...         | ...      | ... |

## Findings
<Per finding, use the template in references/attack-chains-and-hardening.md:
 class+CWE, location, source, sink, impact (+ chain), status, fix, validation.>

## What was fixed
<Each fix: the change made and the regression test that proves it.>

## Remaining / recommendations
<Not-fixed items with reason (accepted risk, needs decision, out of scope),
 plus baseline hardening gaps from the checklist.>

## Scope & method
<What was and wasn't reviewed; tools run; limitations.>
```

Rank by **reachability × impact**, not scanner score. Be honest: unverified
claims and defense-in-depth gaps are not the same as confirmed exploitable bugs.

## The method (same taint model the attackers use, run backwards)

An offensive agent traces untrusted input (a **source**) to a dangerous
operation (a **sink**), then crafts a payload. You break that path. For every
review, work the same four steps:

1. **Enumerate sources** — every place untrusted input enters: query params,
   path segments, request bodies, headers, cookies, JWT/claims, uploaded file
   contents, webhook payloads, message-queue messages, data read back from the
   DB (second-order), and — for LLM features — model output and retrieved
   documents. Untrusted input is anything you did not generate yourself.
2. **Trace to sinks** — follow each source to where it reaches a database
   query, shell, file path, HTTP client, template, deserializer, DOM, regex,
   or an LLM prompt / tool call.
3. **Check the barrier** — is there a parameterization, an allowlist, an
   authorization check, output encoding, or a sandbox *between* source and
   sink? Prefer a structurally safe API over escaping/sanitizing by hand.
4. **Prove it** — write or run a test that sends a hostile input and asserts
   the safe outcome (query errors out as data, not SQL; path stays in the
   jail; authz returns 403). A fix with no regression test is a draft.

Classify honestly, the way a good report does: **confirmed** vuln, **fixed**,
**false positive**, or **needs verification** — keep these distinct. Rank by
real impact (reachable from an unauthenticated source? leads to RCE, account
takeover, or data disclosure?), not by scanner severity alone.

## Routing — load the reference for your current lane

Don't load everything at once. Pick the file matching what you're reviewing.

| Reviewing… | Load |
|---|---|
| Classic web/app code (injection, SSRF, auth, access control, XSS, files, deps) | `references/web-vulnerabilities.md` |
| Any feature that calls an LLM, builds prompts, uses RAG/embeddings, or gives a model tools | `references/ai-llm-threats.md` |
| Combining several findings, or setting a baseline for a repo/PR | `references/attack-chains-and-hardening.md` |

Each class entry follows the same shape: **Source → Sink**, a **Safe vs.
Dangerous API** table, **Detect** (grep/semgrep patterns for the review),
**Fix**, and **Validate** (the test that proves it).

## Detection toolkit

Start with static analysis, then grep for the patterns scanners miss
(dynamic SQL identifiers, second-order flows, `.raw(`/`.extra(`, custom
sanitizers). Suggested baseline:

```bash
# Multi-language SAST (install: pip install semgrep)
semgrep --config p/default --config p/security-audit --sarif -o sast.sarif .
# Dependency / known-CVE scan
#   JS:  npm audit --omit=dev      Python: pip-audit      Go: govulncheck ./...
# Secret scan
#   gitleaks detect --no-git   (or trufflehog)
```

Treat SAST output as leads, not verdicts: confirm the source is actually
reachable and untrusted before filing, and confirm the sink is actually
dangerous before dismissing. The high-signal greps in each reference catch the
blind spots SAST misses.

## Scope and ethics

- Review and fix only systems you own or are explicitly authorized to work on.
- This skill reads code and reasons about weaknesses; it does **not** launch
  attacks, scan external hosts, or generate working exploits against live
  targets. A minimal proof-of-concept against your own test environment, to
  confirm a fix, is fine; weaponized payloads aimed at third parties are not.
- Never commit real secrets, tokens, or captured credentials into test files
  or reports.

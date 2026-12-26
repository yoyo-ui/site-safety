---
name: site-safety
description: Checks a website the user owns or manages for security problems, then fixes them in the code or writes a ready-to-paste fix prompt for a coding AI. Use for requests like "check my site security", "harden my website", "افحص الموقع", "اعمل تحديثات السيفتي", "اديني برومبت للأمان".
---

# Site safety

Reply in the user's language and dialect.

## 1. Scope
Only check sites the user owns or is allowed to test. Ask once if that is unclear. This is a light check of one page, not a penetration test: never attack, brute-force, fuzz or submit forms.

## 2. Scan
Run `python3 scripts/scan.py URL --pages 5` (add `--prompt` for the fix prompt, `--json` for data). Add `--own` only after the user confirms ownership; it also checks for exposed `/.env` and `/.git`.
If the script cannot reach the site, say so and ask for the response headers (`curl -sI URL`). Never invent findings.
If the code is available, also check: secrets committed in the repo, outdated dependencies (`npm audit` or the stack's equivalent), server-side input validation, authorization on every private route, rate limiting on login, and payment webhook signature verification.

## Easy mode
For a non-technical user, run `python3 scripts/app.py` and open http://127.0.0.1:8790/ : enter the link, press scan, copy the prompt.

## Backend and secrets
Run `python3 scripts/scan.py --path PROJECT_FOLDER` (can be combined with a URL). It checks .env files and git history, hard-coded secrets, CORS, eval, string-built SQL, client-set amounts and a missing Paymob HMAC check. These are pattern matches: confirm each in the code, then review by hand. Never print or paste secret values. Apps Script and Workers: keep secrets in Script Properties / Worker secrets.

## Full review (needs the code): OWASP Top 10:2025
The script sees only public pages. Go through every item and mark it checked, failed or not checked.
- A01 Broken Access Control: every private action checks the user and ownership on the server; no user-supplied URL is fetched blindly (SSRF).
- A02 Security Misconfiguration: debug off, no default passwords, strict CORS, security headers.
- A03 Software Supply Chain Failures: dependency audit, pinned versions, lock file, SRI.
- A04 Cryptographic Failures: HTTPS everywhere, passwords hashed with a slow salted hash, no secrets in the client or repo.
- A05 Injection: parameterised queries, output escaping, no eval of input, spreadsheet formula injection in exports.
- A06 Insecure Design: prices and stock decided on the server, no double spending of codes or coupons.
- A07 Authentication Failures: rate limits, 2FA for admins, session expiry and logout.
- A08 Software or Data Integrity Failures: verify webhook signatures (Paymob: HMAC-SHA512, current field order from official docs), reject repeats.
- A09 Security Logging and Alerting Failures: log logins, payments and admin actions without secrets; alert on anomalies.
- A10 Mishandling of Exceptional Conditions: fail closed, no stack traces to users, timeouts never count as payment success.
Source: https://owasp.org/Top10/2025/

The script also matches JavaScript libraries against the RetireJS database (downloaded at run time).

## 3. Pick a mode
**Fix mode** (you can edit the project):
1. Show the findings by severity and the planned changes.
2. Work on a branch or back up the files. Make the smallest change for each finding.
3. Ask before: deploying, rotating keys, changing DNS, or upgrading a major version.
4. Test that the site still works, then re-scan the running version. Report what is fixed and what is left.

**Prompt mode** (no code access): output one copyable block:

```
Context: [site URL, stack or host if known]
Task: fix only these security findings: [list with severity and suggested fix]
Rules: inspect the project first; smallest changes; keep current behaviour; CSP in Report-Only first; do not print secrets; ask before deploying, deleting or rotating keys.
Done when: each finding is fixed or explained, the site works, and a re-scan confirms it.
```

## 4. Report
Verdict first, then findings in plain language. A clean result means "nothing found by these checks", not "the site is secure".

Reference: OWASP HTTP Headers Cheat Sheet, https://cheatsheetseries.owasp.org/cheatsheets/HTTP_Headers_Cheat_Sheet.html

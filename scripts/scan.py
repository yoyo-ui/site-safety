#!/usr/bin/env python3
"""Light, read-only website security check (Python 3.8+, no packages).

Usage: python scan.py [URL] [--path FOLDER] [--own] [--pages N] [--prompt] [--json]
  --own      site is yours: also look for exposed /.env and /.git/HEAD
  --pages N  scan up to N pages under the given path (default 5)
  --prompt   print a ready-to-paste fix prompt for a coding AI
  --json     machine-readable output
"""
import argparse, json, os, re, socket, ssl, subprocess, time, urllib.request, urllib.error
from html.parser import HTMLParser
from pathlib import Path
from urllib.parse import urlsplit, urljoin, urldefrag

UA = {"User-Agent": "site-safety-check/2.0"}
ORDER = ["critical", "high", "medium", "low", "info"]
SECRETS = {
    "private key": r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----",
    "AWS access key": r"\bAKIA[0-9A-Z]{16}\b",
    "GitHub token": r"\bgh[pousr]_[A-Za-z0-9]{36,}\b",
    "live secret key": r"\bsk_live_[A-Za-z0-9]{16,}\b",
    "Telegram bot token": r"\b\d{8,10}:AA[A-Za-z0-9_-]{33}\b",
}
findings = {}

def add(severity, issue, fix, where):
    f = findings.setdefault(issue, {"severity": severity, "issue": issue, "fix": fix, "where": []})
    if where not in f["where"]:
        f["where"].append(where)

def get(url):
    try:
        r = urllib.request.urlopen(urllib.request.Request(url, headers=UA), timeout=15)
    except urllib.error.HTTPError as e:
        r = e
    return r.geturl(), r.getcode(), r.headers, r.read(2_000_000).decode("utf-8", "replace")

class Page(HTMLParser):
    def __init__(self):
        super().__init__()
        self.tags = []
    def handle_starttag(self, tag, attrs):
        self.tags.append((tag, {k: v or "" for k, v in attrs}))

def check_secrets(text, where):
    for name, pattern in SECRETS.items():
        if re.search(pattern, text):  # the value itself is never printed
            add("critical", f"Possible {name} in public code", "Revoke and replace it now, then remove it from the code and history", where)

def check_tls(p, url):
    if p.scheme != "https":
        add("high", "Page is served over plain HTTP", "Enable TLS and redirect HTTP to HTTPS", url)
        return
    try:
        ctx = ssl.create_default_context()
        with socket.create_connection((p.hostname, p.port or 443), timeout=15) as s:
            with ctx.wrap_socket(s, server_hostname=p.hostname) as t:
                end = ssl.cert_time_to_seconds(t.getpeercert()["notAfter"])
        days = int((end - time.time()) // 86400)
        if days < 21:
            add("high", f"Certificate expires in {days} days", "Renew and automate renewal", url)
    except Exception as e:
        add("info", "Certificate expiry not checked", str(e), url)
    try:
        landed = get("http://" + p.netloc + (p.path or "/"))[0]
        if urlsplit(landed).scheme != "https":
            add("high", "HTTP does not redirect to HTTPS", "Redirect HTTP to HTTPS (GitHub Pages: Settings > Pages > Enforce HTTPS)", url)
    except Exception as e:
        add("info", "HTTP redirect not checked", str(e), url)

RETIRE = "https://raw.githubusercontent.com/RetireJS/retire.js/master/repository/jsrepository.json"
VER = r"[0-9][0-9.a-z_\-]*?"

def load_db():
    try:
        with urllib.request.urlopen(urllib.request.Request(RETIRE, headers=UA), timeout=30) as r:
            return json.load(r)
    except Exception as e:
        add("info", "Library vulnerability database not loaded", str(e), RETIRE)
        return {}

def vkey(v):
    parts = re.split(r"[-+]", v, maxsplit=1)
    nums = [int(x) for x in re.findall(r"\d+", parts[0])]
    return (nums + [0, 0, 0, 0])[:4], 0 if len(parts) > 1 else 1

def detect(db, url, content=""):
    found = set()
    cdn = re.search(r"/(?:npm/)?((?:@[\w.-]+/)?[\w.-]+)@(\d[\w.-]*)/", url) or re.search(r"/ajax/libs/([\w.-]+)/(\d[\w.-]*)/", url)
    for name, entry in db.items():
        if name == "retire-example":
            continue
        if cdn and cdn[1].lower() in (name.lower(), str(entry.get("npmname", "")).lower()):
            found.add((name, cdn[2]))
        ex = entry.get("extractors", {})
        for kind, text in (("uri", url), ("filename", url.split("?")[0].rsplit("/", 1)[-1]), ("filecontent", content[:500000])):
            for pattern in ex.get(kind, []) if text else []:
                try:
                    m = re.search(pattern.replace("§§version§§", r"[0-9][0-9.a-z_\-]*" if kind == "filecontent" else VER), text)
                except re.error:
                    continue
                if m and m.groups() and m[1] and m[1][0].isdigit():
                    found.add((name, m[1]))
    if cdn and cdn[1].lower() == "xlsx":
        found.add(("xlsx", cdn[2]))
    return found

def check_libs(db, url, content=""):
    for name, version in detect(db, url, content):
        v = vkey(version)
        if name == "xlsx" and v < vkey("0.20.2"):
            add("high", f"xlsx {version} has known vulnerabilities (CVE-2023-30533, CVE-2024-22363)", "Use 0.20.3 or later from cdn.sheetjs.com", url)
            continue
        for vul in db.get(name, {}).get("vulnerabilities", []):
            if v < vkey(vul.get("below", "0")) and v >= vkey(vul.get("atOrAbove", "0")):
                ids = vul.get("identifiers", {})
                cve = ids.get("CVE") or ids.get("githubID") or ids.get("summary", "known issue")
                label = ", ".join(cve) if isinstance(cve, list) else str(cve)[:100]
                sev = vul.get("severity", "medium")
                add(sev if sev in ORDER else "medium", f"{name} {version}: {label}", "Move to a supported major version" if vul.get("below", "").startswith("2.999") else f"Upgrade to {vul.get('below', 'a fixed release')} or later", url)

def check_js(text, where):
    check_secrets(text, where)
    if where.endswith(".min.js"):
        return
    if re.search(r"\beval\s*\(|\bnew Function\s*\(|document\.write\s*\(|\.(?:inner|outer)HTML\s*\+?=(?!\s*(?:''|\"\"|``))", text):
        add("info", "Review: code writes raw HTML or evaluates strings", "Make sure no user or server data reaches it unescaped", where)
    if re.search(r"(?i)(?:local|session)Storage\.setItem\(\s*['\"][^'\"]*(?:password|token|secret)", text):
        add("medium", "Password or token kept in browser storage", "Prefer HttpOnly cookies set by the server", where)
    if re.search(r"(?i)\b(?:password|admin_?pass)\s*={2,3}\s*['\"][^'\"]{3,}['\"]", text):
        add("critical", "Password check in browser code", "Check passwords on the server only, then change this one", where)
    if "sourceMappingURL=" in text and ".map" in text:
        add("info", "Source map referenced", "Confirm publishing source code is intended", where)

def check_page(url, headers, body, tags):
    p = urlsplit(url)
    metas = [a for t, a in tags if t == "meta"]
    meta_csp = " ".join(a.get("content", "") for a in metas if a.get("http-equiv", "").lower() == "content-security-policy")
    header_csp = headers.get("Content-Security-Policy", "")
    pages_host = p.netloc.endswith(".github.io")
    note = " (GitHub Pages cannot send custom headers: needs a proxy/CDN, or accept the risk)" if pages_host else ""

    if p.scheme == "https" and not headers.get("Strict-Transport-Security"):
        add("medium", "Missing HSTS", "Strict-Transport-Security: max-age=31536000" + note, url)
    if not header_csp and not meta_csp:
        add("medium", "Missing Content-Security-Policy", 'Add <meta http-equiv="Content-Security-Policy"> or the header; test locally first', url)
    for policy in (header_csp, meta_csp):
        rules = dict((d.split()[0].lower(), d.split()[1:]) for d in policy.split(";") if d.split())
        scripts = rules.get("script-src", rules.get("default-src", []))
        if {"'unsafe-inline'", "'unsafe-eval'", "*"} & set(scripts):
            add("low", "CSP allows unsafe script sources", "Remove unsafe-inline, unsafe-eval and * from script-src", url)
    if "frame-ancestors" not in header_csp and not headers.get("X-Frame-Options"):
        add("low" if pages_host else "medium", "Page can be framed (clickjacking)", "Header: CSP frame-ancestors 'self'" + note, url)
    if headers.get("X-Content-Type-Options", "").lower() != "nosniff":
        add("low", "Missing nosniff", "Header: X-Content-Type-Options: nosniff" + note, url)
    if not headers.get("Referrer-Policy") and not any(a.get("name", "").lower() == "referrer" for a in metas):
        add("low", "Missing Referrer-Policy", '<meta name="referrer" content="strict-origin-when-cross-origin">', url)
    for c in headers.get_all("Set-Cookie") or []:
        attrs = [a.strip().lower().split("=")[0] for a in c.split(";")[1:]]
        missing = [f for f in ("Secure", "HttpOnly", "SameSite") if f.lower() not in attrs]
        if missing:
            add("medium", f"Cookie {c.split('=', 1)[0]} lacks {', '.join(missing)}", "Set the missing flags", url)

    for tag, a in tags:
        src = a.get("src", "")
        if p.scheme == "https" and tag in ("script", "img", "iframe", "audio", "video", "source") and src.startswith("http://"):
            add("medium", "Mixed content over HTTP", "Load every resource over HTTPS", url)
        if tag == "form" and a.get("action", "").startswith("http://"):
            add("high", "A form submits over HTTP", "Point the form to HTTPS", url)
        if tag == "script" and src:
            full = urljoin(url, src)
            if urlsplit(full).netloc != p.netloc and "integrity" not in a:
                add("low", f"Third-party script without integrity: {full}", "Pin the version and add SRI if the provider supports it", url)
    check_js(body, url)

SKIP = {".git", "node_modules", "dist", "build", "vendor", ".venv", "venv", "__pycache__", ".next"}
CODE = {".js", ".mjs", ".cjs", ".ts", ".jsx", ".tsx", ".gs", ".py", ".php", ".html", ".json", ".toml", ".yml", ".yaml", ".sql", ".txt", ".md"}
ASSIGN = r"(?i)\b[\w]*(?:secret|api_?key|token|password|passwd|hmac)[\w]*[\"']?\s*[:=]\s*[\"'][A-Za-z0-9_\-+/=.!@#$%^&*]{8,}[\"']"
RULES = [
    ("medium", r"Access-Control-Allow-Origin[\"']?\s*[,:]\s*[\"']\*|origin\s*:\s*[\"']\*[\"']", "CORS allows any origin", "Allow only your site's origin"),
    ("high", r"\beval\s*\(|\bnew Function\s*\(", "Code evaluates strings", "Remove eval; parse data instead"),
    ("high", r"(?i)\b(?:select|insert into|update|delete from)\b[^\n;]*(?:\$\{|[\"']\s*\+\s*\w)", "SQL built from strings (injection)", "Use parameterised queries"),
    ("high", r"(?i)rejectUnauthorized\s*:\s*false|verify\s*=\s*False", "TLS verification disabled", "Turn verification on"),
    ("medium", r"(?i)\bamount(?:_cents)?\s*[:=]\s*(?:e\.|req\.|request\.|body\.|data\.|payload\.|params\.)", "Payment amount may come from the client", "Calculate the price on the server from the product ID"),
    ("low", r"(?i)console\.log\([^)\n]*(?:secret|password|token|api_?key)|Logger\.log\([^)\n]*(?:secret|password|token|api_?key)", "Secrets may be logged", "Remove from logs"),
]

def git(root, *args):
    try:
        r = subprocess.run(["git", "-C", str(root), *args], capture_output=True, text=True, timeout=60)
        return r.stdout if r.returncode == 0 else None
    except (OSError, subprocess.TimeoutExpired):
        return None

def scan_folder(folder):
    root = Path(folder).resolve()
    if not root.is_dir():
        raise SystemExit(f"Not a folder: {folder}")
    tracked = git(root, "ls-files")
    tracked = None if tracked is None else set(tracked.splitlines())
    if tracked is None:
        add("info", "Not a git repository (or git missing): history not checked", "Check the real repository too", str(root))
    elif git(root, "log", "--all", "--oneline", "--", ".env", ".env.*", "*/.env", "*/.env.*", ":!*.example"):
        add("high", "An .env file appears in git history", "Rotate every value in it; deleting the file is not enough", str(root))
    count, payment, hmac_seen = 0, None, False
    for dirpath, dirs, files in os.walk(root):
        dirs[:] = [d for d in dirs if d not in SKIP]
        for name in files:
            f = Path(dirpath) / name
            rel = f.relative_to(root).as_posix()
            env = name == ".env" or name.startswith(".env.") or name == ".dev.vars"
            if env and not name.endswith((".example", ".sample")):
                if tracked and rel in tracked:
                    add("critical", "Secrets file is committed to git", "git rm --cached it, add to .gitignore, rotate every value", rel)
                elif tracked is not None and git(root, "check-ignore", rel) is None:
                    add("high", "Secrets file is not ignored by git", "Add .env* and .dev.vars to .gitignore", rel)
                continue
            if f.suffix.lower() not in CODE or name.endswith(".min.js") or name in ("package-lock.json", "scan.py") or f.stat().st_size > 1_000_000:
                continue
            text = f.read_text("utf-8", "replace")
            count += 1
            check_secrets(text, rel)
            if re.search(ASSIGN, text):
                add("high", "Possible hard-coded secret", "Move it to environment variables / Script Properties and rotate it", rel)
            if f.suffix.lower() in (".md", ".txt", ".json"):
                continue
            for sev, pattern, issue, fix in RULES:
                m = re.search(pattern, text)
                if m:
                    add(sev, issue, fix, f"{rel}:{text.count(chr(10), 0, m.start()) + 1}")
            if re.search(r"(?i)paymob|/v1/intention", text) and f.suffix.lower() != ".html":
                payment = payment or rel
            if re.search(r"(?i)hmac.{0,200}sha-?512|sha-?512.{0,200}hmac|HMAC_SHA_512|computeHmac\w*Sha(?:512)", text, re.S):
                hmac_seen = True
            if re.search(r"\bfunction\s+do(?:Get|Post)\s*\(", text):
                add("info", "Review: public Apps Script endpoint", "Every private action must verify the caller on the server", rel)
    if payment and not hmac_seen:
        add("high", "Paymob code found but no HMAC-SHA512 check seen", "Verify the callback HMAC before delivering anything", payment)
    if (root / "package.json").exists():
        add("info", "Dependencies not audited by this script", "Run: npm audit", "package.json")
    return count

def report(result, header, args, target):
    if args.json:
        print(json.dumps({"scanned": header, "findings": result}, indent=2))
    elif args.prompt:
        todo = [f for f in result if f["severity"] != "info"]
        if not todo:
            print("Nothing to fix from these checks.")
            return
        print(f"Fix these security findings in {target}:\n")
        for f in todo:
            print(f"- [{f['severity']}] {f['issue']}: {f['fix']} (at {', '.join(f['where'][:5])})")
        print("\nRules: confirm each finding in the code first; make the smallest changes; keep current behaviour; "
              "never print secret values; show the diff and ask before deploying, deleting, rewriting history or rotating keys. Re-run scan.py when done.")
    else:
        print(f"{header}, {len(result)} finding(s)\n")
        for f in result:
            print(f"[{f['severity'].upper()}] {f['issue']}\n  fix: {f['fix']}\n  seen on {len(f['where'])}: {', '.join(f['where'][:3])}\n")
        print("A clean result only means these checks found nothing.")

def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("url", nargs="?")
    ap.add_argument("--path", help="scan a local project folder (backend, .env, secrets)")
    ap.add_argument("--own", action="store_true")
    ap.add_argument("--pages", type=int, default=5)
    ap.add_argument("--prompt", action="store_true")
    ap.add_argument("--json", action="store_true")
    args = ap.parse_args()
    if not args.url and not args.path:
        ap.error("give a URL, --path FOLDER, or both")
    count = scan_folder(args.path) if args.path else 0
    if not args.url:
        result = sorted(findings.values(), key=lambda f: ORDER.index(f["severity"]))
        report(result, f"Scanned {count} file(s)", args, args.path)
        return
    start = args.url if "://" in args.url else "https://" + args.url

    try:
        first = get(start)
    except Exception as e:
        raise SystemExit(f"Could not load {start}: {e}")
    root = urlsplit(first[0])
    prefix = root.path.rsplit("/", 1)[0] + "/"
    check_tls(root, first[0])

    db = load_db()
    queue, seen, scripts, pages = [first], {first[0]}, set(), []
    while queue and len(pages) < max(args.pages, 1):
        item = queue.pop(0)
        if isinstance(item, str):
            try:
                item = get(item)
            except Exception as e:
                add("info", "Page not checked", str(e), item)
                continue
        url, status, headers, body = item
        if status >= 400:
            add("info", f"Page returned HTTP {status}", "Check the link", url)
            if pages:
                continue
        if "html" not in headers.get("Content-Type", ""):
            continue
        parser = Page()
        parser.feed(body)
        pages.append(url)
        check_page(url, headers, body, parser.tags)
        for tag, a in parser.tags:
            if tag == "a" and a.get("href"):
                link = urldefrag(urljoin(url, a["href"]))[0]
                q = urlsplit(link)
                if q.netloc == root.netloc and q.scheme == root.scheme and q.path.startswith(prefix) and not q.query and link not in seen:
                    seen.add(link)
                    queue.append(link)
            if tag == "script" and a.get("src"):
                full = urljoin(url, a["src"])
                check_libs(db, full)
                if urlsplit(full).netloc == root.netloc:
                    scripts.add(full)

    for js in sorted(scripts)[:20]:
        try:
            text = get(js)[3]
            check_js(text, js)
            check_libs(db, js, text)
        except Exception as e:
            add("info", "Script not checked", str(e), js)

    if args.own:
        origin = f"{root.scheme}://{root.netloc}"
        for base in {"/", prefix}:
            for path, sign in ((".env", r"(?m)^[A-Z_][A-Z0-9_]*\s*="), (".git/HEAD", r"^ref: refs/"),
                               (".env.local", r"(?m)^[A-Z_][A-Z0-9_]*\s*="), (".env.production", r"(?m)^[A-Z_][A-Z0-9_]*\s*="),
                               (".git/config", r"^\[core\]"), ("backup.sql", r"(?i)create table|insert into"),
                               ("wp-config.php.bak", r"DB_PASSWORD")):
                target = origin + base + path
                try:
                    _, code, _, text = get(target)
                    if code == 200 and re.search(sign, text):
                        add("critical", f"/{path} is publicly readable", "Block it now and rotate every exposed secret", target)
                except Exception as e:
                    add("info", "Exposed-file check failed", str(e), target)

    result = sorted(findings.values(), key=lambda f: ORDER.index(f["severity"]))
    header = f"Scanned {len(pages)} page(s)" + (f" and {count} file(s)" if args.path else "")
    report(result, header, args, first[0])

if __name__ == "__main__":
    main()

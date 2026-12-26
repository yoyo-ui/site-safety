#!/usr/bin/env python3
"""Friendly local UI for scan.py. Run: python app.py  (keep scan.py in the same folder)."""
import json, secrets, subprocess, sys, webbrowser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

PORT = 8790
TOKEN = secrets.token_urlsafe(16)
SCAN = Path(__file__).with_name("scan.py")

PAGE = """<!doctype html><html lang="ar" dir="rtl"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1"><title>فاحص المواقع</title><style>
:root{--bg:#f4f6f5;--card:#fff;--ink:#16211d;--mute:#5c6b65;--line:#d8e0dc;--go:#0f766e;color-scheme:light}
@media(prefers-color-scheme:dark){:root{--bg:#0f1513;--card:#18211e;--ink:#e6eeea;--mute:#9bada5;--line:#2c3a35;--go:#2dd4bf;color-scheme:dark}}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--ink);font:16px/1.7 system-ui,sans-serif}
main{max-width:640px;margin:auto;padding:20px}h1{margin:8px 0}p.s{color:var(--mute);margin:0 0 16px}
input[type=text]{width:100%;padding:12px;margin:4px 0 12px;border:1px solid var(--line);border-radius:10px;background:var(--card);color:var(--ink);direction:ltr}
button{width:100%;padding:13px;border:0;border-radius:10px;background:var(--go);color:var(--bg);font:inherit;font-weight:700}
button:disabled{opacity:.5}.c{background:var(--card);border:1px solid var(--line);border-inline-start:6px solid var(--line);border-radius:10px;padding:10px 14px;margin:10px 0}
.critical{border-inline-start-color:#dc2626}.high{border-inline-start-color:#ea580c}.medium{border-inline-start-color:#ca8a04}.low{border-inline-start-color:#2563eb}
.d{direction:ltr;text-align:left;color:var(--mute);font-size:14px;overflow-wrap:anywhere}
textarea{width:100%;height:240px;direction:ltr;background:var(--card);color:var(--ink);border:1px solid var(--line);border-radius:10px;padding:10px;margin:8px 0}
</style></head><body><main>
<h1>فاحص المواقع</h1><p class="s">حط لينك موقعك، وهيطلعلك المشاكل والبرومبت اللي يصلحها.</p>
<label>لينك الموقع<input type="text" id="url" placeholder="https://example.github.io/site/"></label>
<label>فولدر المشروع (اختياري، عشان الباك إند و .env)<input type="text" id="path" placeholder="~/CodeVerse"></label>
<p><label><input type="checkbox" id="own"> ده موقعي أو معايا إذن أفحصه</label></p>
<button id="go">افحص</button><div id="out" aria-live="polite"></div></main><script>
const $=id=>document.getElementById(id);
const NAMES={critical:"خطر جداً",high:"خطر",medium:"متوسط",low:"بسيط",info:"للمراجعة"};
function el(tag,text,cls){const e=document.createElement(tag);e.textContent=text||"";if(cls)e.className=cls;return e}
$("go").onclick=async()=>{
 const out=$("out");out.replaceChildren();
 if(!$("own").checked){out.append(el("p","علّم إن الموقع بتاعك أو معاك إذن الأول."));return}
 $("go").disabled=true;$("go").textContent="بفحص… ممكن ياخد دقيقة";
 try{
  const r=await fetch("/scan",{method:"POST",headers:{"X-Token":"__TOKEN__"},body:JSON.stringify({url:$("url").value.trim(),path:$("path").value.trim()})});
  const d=await r.json();
  if(d.error){out.append(el("p","الفحص ماكملش: "+d.error));return}
  const todo=d.findings.filter(f=>f.severity!=="info");
  out.append(el("h2",todo.length?"لقيت "+todo.length+" مشكلة":"مالقيتش مشاكل في الفحوصات دي (مش معناها آمن 100%)"));
  for(const f of d.findings){const c=el("div","","c "+f.severity);c.append(el("strong",NAMES[f.severity]),el("div",f.issue,"d"),el("div","Fix: "+f.fix,"d"),el("div",f.where.slice(0,3).join(", "),"d"));out.append(c)}
  if(todo.length){
   const t=el("textarea");t.value=d.prompt;const b=el("button","انسخ البرومبت");
   b.onclick=async()=>{try{await navigator.clipboard.writeText(t.value)}catch(e){t.select();document.execCommand("copy")}b.textContent="اتنسخ ✓"};
   out.append(el("h2","البرومبت"),t,b)}
 }catch(e){out.append(el("p","البرنامج مش رادّ. اتأكد إن app.py لسه شغال."))}
 finally{$("go").disabled=false;$("go").textContent="افحص"}
};
</script></body></html>"""

def make_prompt(target, findings):
    lines = [f"- [{f['severity']}] {f['issue']}: {f['fix']} (at {', '.join(f['where'][:5])})"
             for f in findings if f["severity"] != "info"]
    return (f"Fix these security findings in {target}:\n\n" + "\n".join(lines) +
            "\n\nRules: confirm each finding in the code first; make the smallest changes; keep current behaviour; "
            "never print secret values; show the diff and ask before deploying, deleting, rewriting history or rotating keys. "
            "Explain anything the hosting cannot fix.")

def run_scan(url, path):
    if not url and not path:
        return {"error": "اكتب لينك أو فولدر"}
    if url and "://" not in url:
        url = "https://" + url
    if url and not url.startswith(("http://", "https://")):
        return {"error": "اللينك لازم يبدأ بـ http أو https"}
    cmd = [sys.executable, str(SCAN), "--json", "--own"]
    if path:
        cmd.append("--path=" + str(Path(path).expanduser()))
    if url:
        cmd += ["--", url]
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=300)
        data = json.loads(r.stdout)
    except subprocess.TimeoutExpired:
        return {"error": "الفحص طوّل أكتر من 5 دقايق"}
    except ValueError:
        return {"error": (r.stderr.strip().splitlines() or ["unknown error"])[-1]}
    data["prompt"] = make_prompt(url or path, data["findings"])
    return data

class Handler(BaseHTTPRequestHandler):
    def send(self, code, body, kind):
        self.send_response(code)
        self.send_header("Content-Type", kind + "; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def local(self):
        return self.headers.get("Host") in (f"127.0.0.1:{PORT}", f"localhost:{PORT}")

    def do_GET(self):
        if not self.local() or self.path != "/":
            return self.send(404, b"not found", "text/plain")
        self.send(200, PAGE.replace("__TOKEN__", TOKEN).encode(), "text/html")

    def do_POST(self):
        if not self.local() or self.path != "/scan" or self.headers.get("X-Token") != TOKEN:
            return self.send(403, b"forbidden", "text/plain")
        try:
            req = json.loads(self.rfile.read(int(self.headers.get("Content-Length", 0))))
            result = run_scan(str(req.get("url", "")), str(req.get("path", "")))
        except Exception as e:
            result = {"error": str(e)}
        self.send(200, json.dumps(result).encode(), "application/json")

    def log_message(self, *args):
        pass

if __name__ == "__main__":
    address = f"http://127.0.0.1:{PORT}/"
    server = ThreadingHTTPServer(("127.0.0.1", PORT), Handler)
    print(f"Open {address}  (Ctrl+C to stop)")
    webbrowser.open(address)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
